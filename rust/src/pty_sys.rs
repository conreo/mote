//! Cross-platform PTY (server) and Raw TTY (client) abstraction.
//! - Linux & macOS (`#[cfg(unix)]`): native POSIX `openpty` + `fork`/`exec` + `termios` + `poll`.
//! - Windows (`#[cfg(windows)]`): native Windows ConPTY (`CreatePseudoConsole`) + Virtual Terminal console mode.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LineMode {
    CanonicalEcho,
    CanonicalNoEcho,
    Raw,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PtyExit {
    Code(u32),
    Signal(u32),
}

impl PtyExit {
    pub const fn to_exit_code(self) -> u32 {
        match self {
            Self::Code(c) => c,
            Self::Signal(s) => 128 + s,
        }
    }
}

#[cfg(unix)]
mod imp {
    use super::{LineMode, PtyExit};
    use std::ffi::CString;
    use std::io;
    use std::os::fd::RawFd;
    use std::time::Duration;

    pub struct PtyProcess {
        master_fd: RawFd,
        child_pid: libc::pid_t,
        eof: bool,
        reaped: bool,
        exit_status: Option<PtyExit>,
    }

    /// Atomically create a pipe with `O_CLOEXEC` set on both descriptors (`pipe2` on
    /// Linux/Android; `pipe` + `fcntl(FD_CLOEXEC)` on macOS/BSD).
    pub(crate) fn make_cloexec_pipe() -> io::Result<(i32, i32)> {
        let mut fds = [-1 as libc::c_int; 2];
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
                return Err(io::Error::last_os_error());
            }
        }
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        {
            if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
                return Err(io::Error::last_os_error());
            }
            unsafe {
                for fd in fds {
                    let fl = libc::fcntl(fd, libc::F_GETFD);
                    if fl >= 0 {
                        let _ = libc::fcntl(fd, libc::F_SETFD, fl | libc::FD_CLOEXEC);
                    }
                }
            }
        }
        Ok((fds[0], fds[1]))
    }

    /// Async-signal-safe, zero-allocation post-`fork()` sweep closing all file descriptors `>= 3`
    /// except those explicitly listed in `keep`.
    ///
    /// # Safety
    /// Intended for immediate post-`fork()` child cleanup before `exec*` / `_exit`.
    pub(crate) unsafe fn close_fds_except(keep: &[i32]) {
        let mut rlim: libc::rlimit = core::mem::zeroed();
        let mut limit: i32 = if libc::getrlimit(libc::RLIMIT_NOFILE, &mut rlim) == 0 {
            let cur = rlim.rlim_cur.min(4096) as i32;
            cur.max(256)
        } else {
            1024
        };
        for &k in keep {
            if k >= limit && k < i32::MAX {
                limit = k + 1;
            }
        }
        for fd in 3..limit {
            let mut should_keep = false;
            for &k in keep {
                if k == fd {
                    should_keep = true;
                    break;
                }
            }
            if !should_keep {
                let _ = libc::close(fd);
            }
        }
        #[cfg(all(
            any(target_os = "linux", target_os = "android"),
            any(target_arch = "x86_64", target_arch = "aarch64")
        ))]
        {
            // Unified Linux syscall number for `close_range(first, last, flags)` (Linux >= 5.9).
            // Older kernels return -1/ENOSYS, which is safely ignored after the 3..limit sweep.
            const SYS_CLOSE_RANGE: libc::c_long = 436;
            let _ = libc::syscall(
                SYS_CLOSE_RANGE,
                limit as libc::c_uint,
                libc::c_uint::MAX,
                0 as libc::c_uint,
            );
        }
    }

    /// Resolved Unix account credentials validated fail-closed prior to `fork()`.
    pub struct TargetUserCreds {
        pub uid: libc::uid_t,
        pub gid: libc::gid_t,
        pub needs_switch: bool,
        pub name: CString,
        pub home: CString,
        pub shell: CString,
    }

    fn lookup_pw_by_uid(uid: libc::uid_t) -> io::Result<Option<(String, String, String)>> {
        let mut pwd: libc::passwd = unsafe { core::mem::zeroed() };
        let mut res: *mut libc::passwd = core::ptr::null_mut();
        let mut buf = vec![0u8; 1024];
        loop {
            let rc = unsafe {
                libc::getpwuid_r(
                    uid,
                    &mut pwd,
                    buf.as_mut_ptr().cast(),
                    buf.len(),
                    &mut res,
                )
            };
            if rc == libc::ERANGE && buf.len() < 65_536 {
                buf.resize(buf.len() * 2, 0);
                continue;
            }
            if rc != 0 {
                return Err(io::Error::from_raw_os_error(rc));
            }
            break;
        }
        if res.is_null() || pwd.pw_name.is_null() {
            return Ok(None);
        }
        let name = unsafe { std::ffi::CStr::from_ptr(pwd.pw_name) }
            .to_string_lossy()
            .into_owned();
        let dir = if pwd.pw_dir.is_null() {
            String::new()
        } else {
            unsafe { std::ffi::CStr::from_ptr(pwd.pw_dir) }
                .to_string_lossy()
                .into_owned()
        };
        let sh = if pwd.pw_shell.is_null() {
            String::new()
        } else {
            unsafe { std::ffi::CStr::from_ptr(pwd.pw_shell) }
                .to_string_lossy()
                .into_owned()
        };
        Ok(Some((name, dir, sh)))
    }

    fn lookup_pw_by_name(
        cname: &std::ffi::CStr,
    ) -> io::Result<Option<(libc::uid_t, libc::gid_t, String, String)>> {
        let mut pwd: libc::passwd = unsafe { core::mem::zeroed() };
        let mut res: *mut libc::passwd = core::ptr::null_mut();
        let mut buf = vec![0u8; 1024];
        loop {
            let rc = unsafe {
                libc::getpwnam_r(
                    cname.as_ptr(),
                    &mut pwd,
                    buf.as_mut_ptr().cast(),
                    buf.len(),
                    &mut res,
                )
            };
            if rc == libc::ERANGE && buf.len() < 65_536 {
                buf.resize(buf.len() * 2, 0);
                continue;
            }
            if rc != 0 {
                return Err(io::Error::from_raw_os_error(rc));
            }
            break;
        }
        if res.is_null() {
            return Ok(None);
        }
        let dir = if pwd.pw_dir.is_null() {
            String::new()
        } else {
            unsafe { std::ffi::CStr::from_ptr(pwd.pw_dir) }
                .to_string_lossy()
                .into_owned()
        };
        let sh = if pwd.pw_shell.is_null() {
            String::new()
        } else {
            unsafe { std::ffi::CStr::from_ptr(pwd.pw_shell) }
                .to_string_lossy()
                .into_owned()
        };
        Ok(Some((pwd.pw_uid, pwd.pw_gid, dir, sh)))
    }

    /// Return the current effective OS username via `getpwuid_r(geteuid())`.
    pub fn current_os_username() -> Option<String> {
        let euid = unsafe { libc::geteuid() };
        lookup_pw_by_uid(euid).ok().flatten().map(|(name, _, _)| name)
    }

    /// Resolve and strictly authorize a `user=<target>` OS account before spawning a child.
    #[cold]
    #[inline(never)]
    pub fn resolve_target_user_creds(
        target_user: &str,
        allow_root: bool,
    ) -> io::Result<TargetUserCreds> {
        if !crate::openssh_compat::is_valid_os_username(target_user) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("invalid target user '{target_user}'"),
            ));
        }
        if target_user == "root" && !allow_root {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "target user 'root' requires --allow-root-users",
            ));
        }
        let cname = CString::new(target_user)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid target user"))?;
        let euid = unsafe { libc::geteuid() };
        if euid == 0 {
            let Some((uid, gid, dir, sh)) = lookup_pw_by_name(&cname)? else {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("unknown target user '{target_user}'"),
                ));
            };
            if uid == 0 && !allow_root {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!(
                        "target user '{target_user}' resolves to uid 0 (requires --allow-root-users)"
                    ),
                ));
            }
            let home = CString::new(if dir.is_empty() { "/" } else { dir.as_str() })
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid home dir"))?;
            let shell = CString::new(if sh.is_empty() {
                super::default_shell()
            } else {
                sh.as_str()
            })
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid shell"))?;
            Ok(TargetUserCreds {
                uid,
                gid,
                needs_switch: true,
                name: cname,
                home,
                shell,
            })
        } else {
            let cur = lookup_pw_by_uid(euid)?;
            match cur {
                Some((cur_name, dir, sh)) if cur_name == target_user => {
                    let egid = unsafe { libc::getegid() };
                    let home = CString::new(if dir.is_empty() { "/" } else { dir.as_str() })
                        .map_err(|_| {
                            io::Error::new(io::ErrorKind::InvalidInput, "invalid home dir")
                        })?;
                    let shell = CString::new(if sh.is_empty() {
                        super::default_shell()
                    } else {
                        sh.as_str()
                    })
                    .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid shell"))?;
                    Ok(TargetUserCreds {
                        uid: euid,
                        gid: egid,
                        needs_switch: false,
                        name: cname,
                        home,
                        shell,
                    })
                }
                _ => Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!(
                        "target user '{target_user}' requires root Monitor or matching daemon account"
                    ),
                )),
            }
        }
    }

    /// Apply resolved OS account credentials in a forked child process before `execvp`.
    /// Drops supplementary groups + GID + UID via `initgroups`/`setgid`/`setuid` when switching
    /// from root, verifies non-regainability, and sets clean `HOME`/`USER`/`LOGNAME`/`SHELL`.
    ///
    /// # Safety
    /// Must only be called in the forked child process immediately prior to `execvp` / `_exit`.
    pub unsafe fn apply_target_user_in_child(creds: &TargetUserCreds) -> Result<(), i32> {
        if creds.needs_switch {
            if libc::initgroups(creds.name.as_ptr(), creds.gid as _) != 0 {
                return Err(io::Error::last_os_error()
                    .raw_os_error()
                    .unwrap_or(libc::EPERM));
            }
            if libc::setgid(creds.gid) != 0 {
                return Err(io::Error::last_os_error()
                    .raw_os_error()
                    .unwrap_or(libc::EPERM));
            }
            if libc::setuid(creds.uid) != 0 {
                return Err(io::Error::last_os_error()
                    .raw_os_error()
                    .unwrap_or(libc::EPERM));
            }
            if libc::getuid() != creds.uid
                || libc::geteuid() != creds.uid
                || libc::getgid() != creds.gid
                || libc::getegid() != creds.gid
            {
                return Err(libc::EPERM);
            }
            if creds.uid != 0 && libc::seteuid(0) == 0 {
                return Err(libc::EPERM);
            }
            let _ = libc::setenv(c"HOME".as_ptr(), creds.home.as_ptr(), 1);
            let _ = libc::setenv(c"USER".as_ptr(), creds.name.as_ptr(), 1);
            let _ = libc::setenv(c"LOGNAME".as_ptr(), creds.name.as_ptr(), 1);
            let _ = libc::setenv(c"SHELL".as_ptr(), creds.shell.as_ptr(), 1);
        } else {
            let _ = libc::setenv(c"USER".as_ptr(), creds.name.as_ptr(), 1);
            let _ = libc::setenv(c"LOGNAME".as_ptr(), creds.name.as_ptr(), 1);
            let _ = libc::setenv(c"HOME".as_ptr(), creds.home.as_ptr(), 0);
            let _ = libc::setenv(c"SHELL".as_ptr(), creds.shell.as_ptr(), 0);
        }
        Ok(())
    }

    pub fn validate_target_user_access(target_user: &str, allow_root: bool) -> io::Result<()> {
        resolve_target_user_creds(target_user, allow_root).map(|_| ())
    }

    pub fn validate_in_process_target_user(target_user: &str, allow_root: bool) -> io::Result<()> {
        let creds = resolve_target_user_creds(target_user, allow_root)?;
        if creds.needs_switch {
            let cur = current_os_username();
            if cur.as_deref() != Some(target_user) {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!(
                        "target user '{target_user}' requires matching daemon account for in-process file transfer"
                    ),
                ));
            }
        }
        Ok(())
    }

    #[cfg(not(target_os = "android"))]
    fn open_pty_pair(ws: &mut libc::winsize) -> io::Result<(RawFd, RawFd)> {
        let mut master: RawFd = -1;
        let mut slave: RawFd = -1;
        // SAFETY: valid pointers to stack variables
        if unsafe {
            libc::openpty(
                &mut master,
                &mut slave,
                core::ptr::null_mut(),
                core::ptr::null_mut(),
                ws,
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok((master, slave))
    }

    #[cfg(target_os = "android")]
    fn open_pty_pair(ws: &mut libc::winsize) -> io::Result<(RawFd, RawFd)> {
        unsafe {
            let master = libc::posix_openpt(libc::O_RDWR | libc::O_NOCTTY);
            if master < 0 {
                return Err(io::Error::last_os_error());
            }
            if libc::grantpt(master) != 0 || libc::unlockpt(master) != 0 {
                let err = io::Error::last_os_error();
                libc::close(master);
                return Err(err);
            }
            let name = libc::ptsname(master);
            if name.is_null() {
                let err = io::Error::last_os_error();
                libc::close(master);
                return Err(err);
            }
            let slave = libc::open(name, libc::O_RDWR | libc::O_NOCTTY);
            if slave < 0 {
                let err = io::Error::last_os_error();
                libc::close(master);
                return Err(err);
            }
            let _ = libc::ioctl(master, libc::TIOCSWINSZ as _, ws);
            Ok((master, slave))
        }
    }

    impl PtyProcess {
        #[inline(never)]
        pub fn spawn(shell: &str, args: &[&str], rows: u16, cols: u16) -> io::Result<Self> {
            Self::spawn_as_user(shell, args, rows, cols, None, false)
        }

        #[inline(never)]
        pub fn spawn_as_user(
            shell: &str,
            args: &[&str],
            rows: u16,
            cols: u16,
            target_user: Option<&str>,
            allow_root: bool,
        ) -> io::Result<Self> {
            super::validate_root_exec_target(
                unsafe { libc::geteuid() },
                target_user,
                allow_root,
            )
            .map_err(|msg| io::Error::new(io::ErrorKind::PermissionDenied, msg))?;
            let user_creds = match target_user {
                Some(u) => Some(resolve_target_user_creds(u, allow_root)?),
                None => None,
            };

            let mut ws = libc::winsize {
                ws_row: rows,
                ws_col: cols,
                ws_xpixel: 0,
                ws_ypixel: 0,
            };
            let (master, slave) = open_pty_pair(&mut ws)?;
            unsafe {
                let mf = libc::fcntl(master, libc::F_GETFD);
                if mf >= 0 {
                    libc::fcntl(master, libc::F_SETFD, mf | libc::FD_CLOEXEC);
                }
                let sf = libc::fcntl(slave, libc::F_GETFD);
                if sf >= 0 {
                    libc::fcntl(slave, libc::F_SETFD, sf | libc::FD_CLOEXEC);
                }
                if let Some(ref creds) = user_creds {
                    if creds.needs_switch {
                        let _ = libc::fchown(slave, creds.uid, creds.gid);
                    }
                }
            }

            let c_shell = CString::new(shell)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid shell path"))?;
            let mut c_args = Vec::with_capacity(args.len() + 1);
            c_args.push(c_shell.clone());
            for a in args {
                c_args.push(
                    CString::new(*a)
                        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid arg"))?,
                );
            }
            let mut ptrs: Vec<*const libc::c_char> = c_args.iter().map(|s| s.as_ptr()).collect();
            ptrs.push(core::ptr::null());

            // SAFETY: fork + immediate child setup + optional privilege drop + execvp
            let pid = unsafe { libc::fork() };
            if pid < 0 {
                unsafe {
                    libc::close(master);
                    libc::close(slave);
                }
                return Err(io::Error::last_os_error());
            }
            if pid == 0 {
                unsafe {
                    libc::close(master);
                    libc::setsid();
                    #[cfg(target_os = "linux")]
                    libc::ioctl(slave, libc::TIOCSCTTY as _, 0);
                    #[cfg(target_os = "macos")]
                    libc::ioctl(slave, libc::TIOCSCTTY as _, 0);
                    if slave <= 2 {
                        let sf = libc::fcntl(slave, libc::F_GETFD);
                        if sf >= 0 {
                            libc::fcntl(slave, libc::F_SETFD, sf & !libc::FD_CLOEXEC);
                        }
                    }
                    libc::dup2(slave, 0);
                    libc::dup2(slave, 1);
                    libc::dup2(slave, 2);
                    if slave > 2 {
                        libc::close(slave);
                    }
                    close_fds_except(&[]);
                    libc::signal(libc::SIGPIPE, libc::SIG_DFL);
                    if let Some(ref creds) = user_creds {
                        if apply_target_user_in_child(creds).is_err() {
                            libc::_exit(126);
                        }
                    }
                    libc::execvp(c_shell.as_ptr(), ptrs.as_ptr());
                    libc::_exit(127);
                }
            }

            unsafe {
                libc::close(slave);
                let flags = libc::fcntl(master, libc::F_GETFL);
                if flags >= 0 {
                    libc::fcntl(master, libc::F_SETFL, flags | libc::O_NONBLOCK);
                }
            }
            Ok(Self {
                master_fd: master,
                child_pid: pid,
                eof: false,
                reaped: false,
                exit_status: None,
            })
        }

        pub fn raw_fd(&self) -> RawFd {
            self.master_fd
        }

        pub fn is_eof(&self) -> bool {
            self.eof
        }

        pub fn read_nonblocking(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let n = unsafe {
                libc::read(
                    self.master_fd,
                    buf.as_mut_ptr() as *mut libc::c_void,
                    buf.len(),
                )
            };
            if n > 0 {
                Ok(n as usize)
            } else if n == 0 {
                self.eof = true;
                Ok(0)
            } else {
                let err = io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::EIO) {
                    self.eof = true;
                    Ok(0)
                } else {
                    Err(err)
                }
            }
        }

        pub fn write_nonblocking(&mut self, bytes: &[u8]) -> io::Result<usize> {
            let n = unsafe {
                libc::write(
                    self.master_fd,
                    bytes.as_ptr() as *const libc::c_void,
                    bytes.len(),
                )
            };
            if n >= 0 {
                Ok(n as usize)
            } else {
                Err(io::Error::last_os_error())
            }
        }

        pub fn resize(&self, rows: u16, cols: u16) -> io::Result<()> {
            if self.reaped || self.child_pid <= 0 {
                return Ok(());
            }
            let ws = libc::winsize {
                ws_row: rows,
                ws_col: cols,
                ws_xpixel: 0,
                ws_ypixel: 0,
            };
            if unsafe { libc::ioctl(self.master_fd, libc::TIOCSWINSZ as _, &ws) } == 0 {
                let _ = unsafe { libc::kill(-self.child_pid, libc::SIGWINCH) };
                Ok(())
            } else {
                Err(io::Error::last_os_error())
            }
        }

        pub fn signal(&self, sig_code: u8) -> io::Result<()> {
            if self.reaped || self.child_pid <= 0 {
                return Ok(());
            }
            let sig = match sig_code {
                1 => libc::SIGHUP,
                2 => libc::SIGINT,
                3 => libc::SIGQUIT,
                9 => libc::SIGKILL,
                15 => libc::SIGTERM,
                _ => return Err(io::Error::new(io::ErrorKind::InvalidInput, "unknown signal")),
            };
            if unsafe { libc::kill(-self.child_pid, sig) } == 0 {
                Ok(())
            } else {
                Err(io::Error::last_os_error())
            }
        }

        pub fn line_mode(&self) -> LineMode {
            let mut tio: libc::termios = unsafe { core::mem::zeroed() };
            if unsafe { libc::tcgetattr(self.master_fd, &mut tio) } != 0 {
                return LineMode::Unknown;
            }
            let canon = (tio.c_lflag & libc::ICANON) != 0;
            let echo = (tio.c_lflag & libc::ECHO) != 0;
            match (canon, echo) {
                (true, true) => LineMode::CanonicalEcho,
                (true, false) => LineMode::CanonicalNoEcho,
                (false, _) => LineMode::Raw,
            }
        }

        pub fn try_wait(&mut self) -> Option<PtyExit> {
            if self.reaped {
                return self.exit_status;
            }
            let mut status: libc::c_int = 0;
            let r = unsafe { libc::waitpid(self.child_pid, &mut status, libc::WNOHANG) };
            if r > 0 {
                let ex = if libc::WIFEXITED(status) {
                    PtyExit::Code(libc::WEXITSTATUS(status) as u32)
                } else if libc::WIFSIGNALED(status) {
                    PtyExit::Signal(libc::WTERMSIG(status) as u32)
                } else {
                    PtyExit::Code(1)
                };
                self.reaped = true;
                self.exit_status = Some(ex);
                return self.exit_status;
            }
            None
        }
    }

    impl Drop for PtyProcess {
        #[inline(never)]
        fn drop(&mut self) {
            unsafe {
                libc::close(self.master_fd);
            }
            if !self.reaped && self.child_pid > 0 {
                unsafe {
                    libc::kill(-self.child_pid, libc::SIGHUP);
                    let mut st: libc::c_int = 0;
                    for _ in 0..15 {
                        let r = libc::waitpid(self.child_pid, &mut st, libc::WNOHANG);
                        if r > 0
                            || (r < 0
                                && io::Error::last_os_error().raw_os_error() == Some(libc::ECHILD))
                        {
                            return;
                        }
                        std::thread::sleep(Duration::from_millis(2));
                    }
                    libc::kill(-self.child_pid, libc::SIGKILL);
                    loop {
                        let r = libc::waitpid(self.child_pid, &mut st, 0);
                        if r >= 0
                            || io::Error::last_os_error().kind() != io::ErrorKind::Interrupted
                        {
                            break;
                        }
                    }
                }
            }
        }
    }

    /// Raw local TTY guard restoring original termios on drop.
    pub struct LocalTty {
        orig: Option<libc::termios>,
    }

    impl LocalTty {
        #[inline(never)]
        pub fn enter_raw() -> io::Result<Self> {
            let mut orig: libc::termios = unsafe { core::mem::zeroed() };
            let is_tty = unsafe { libc::isatty(0) } == 1;
            if !is_tty {
                return Ok(Self { orig: None });
            }
            if unsafe { libc::tcgetattr(0, &mut orig) } != 0 {
                return Err(io::Error::last_os_error());
            }
            let mut raw = orig;
            unsafe { libc::cfmakeraw(&mut raw) };
            if unsafe { libc::tcsetattr(0, libc::TCSANOW, &raw) } != 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(Self { orig: Some(orig) })
        }

        pub fn size(&self) -> (u16, u16) {
            let mut ws: libc::winsize = unsafe { core::mem::zeroed() };
            if unsafe { libc::ioctl(1, libc::TIOCGWINSZ as _, &mut ws) } == 0
                && ws.ws_row > 0
                && ws.ws_col > 0
            {
                (ws.ws_row, ws.ws_col)
            } else {
                (24, 80)
            }
        }

        pub fn write_all(&self, bytes: &[u8]) -> io::Result<()> {
            let mut off = 0usize;
            while off < bytes.len() {
                let n = unsafe {
                    libc::write(1, bytes[off..].as_ptr() as *const libc::c_void, bytes.len() - off)
                };
                if n > 0 {
                    off += n as usize;
                } else {
                    let e = io::Error::last_os_error();
                    if e.kind() != io::ErrorKind::Interrupted {
                        return Err(e);
                    }
                }
            }
            Ok(())
        }
    }

    impl Drop for LocalTty {
        fn drop(&mut self) {
            if let Some(orig) = self.orig {
                let _ = self.write_all(b"\x1b[?25h\x1b[0m");
                unsafe {
                    libc::tcsetattr(0, libc::TCSANOW, &orig);
                }
            }
        }
    }

    /// Zero-CPU readiness poll on up to two FDs (e.g. UDP socket + PTY/stdin).
    pub fn poll_two(fd1: RawFd, fd2: Option<RawFd>, timeout: Duration) -> (bool, bool) {
        let mut fds = [
            libc::pollfd {
                fd: fd1,
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: fd2.unwrap_or(-1),
                events: if fd2.is_some() { libc::POLLIN } else { 0 },
                revents: 0,
            },
        ];
        let nfds: libc::nfds_t = if fd2.is_some() { 2 } else { 1 };
        let ms = timeout.as_millis().min(i32::MAX as u128) as libc::c_int;
        let r = unsafe { libc::poll(fds.as_mut_ptr(), nfds, ms) };
        if r <= 0 {
            return (false, false);
        }
        (
            (fds[0].revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR)) != 0,
            fd2.is_some()
                && (fds[1].revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR)) != 0,
        )
    }

    pub fn read_stdin_nonblocking(buf: &mut [u8]) -> io::Result<usize> {
        let mut pfd = libc::pollfd {
            fd: 0,
            events: libc::POLLIN,
            revents: 0,
        };
        let r = unsafe { libc::poll(&mut pfd, 1, 0) };
        if r <= 0 {
            return Err(io::Error::from(io::ErrorKind::WouldBlock));
        }
        let n = unsafe { libc::read(0, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
        if n > 0 {
            Ok(n as usize)
        } else if n == 0 {
            Ok(0)
        } else {
            Err(io::Error::last_os_error())
        }
    }

    /// Creates a new file exclusively (`O_CREAT | O_EXCL | O_NOFOLLOW`) with mode `0600`.
    pub fn create_exclusive_file_0600(path: &std::path::Path) -> io::Result<std::fs::File> {
        use std::fs::OpenOptions;
        use std::os::unix::fs::OpenOptionsExt;
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)
    }

    /// Creates a new key file exclusively (`O_CREAT | O_EXCL | O_NOFOLLOW`) with mode `0600`.
    pub fn write_secret_file_0600(path: &str, bytes: &[u8]) -> io::Result<()> {
        use std::io::Write;
        let mut f = create_exclusive_file_0600(std::path::Path::new(path))?;
        f.write_all(bytes)?;
        f.sync_all()
    }
}

#[cfg(windows)]
mod imp {
    use super::{LineMode, PtyExit};
    use std::ffi::OsStr;
    use std::io;
    use std::os::windows::ffi::OsStrExt;
    use std::time::Duration;
    use windows_sys::Win32::Foundation::{
        CloseHandle, GetLastError, HANDLE, INVALID_HANDLE_VALUE, STILL_ACTIVE,
    };
    use windows_sys::Win32::Storage::FileSystem::{ReadFile, WriteFile};
    use windows_sys::Win32::System::Console::{
        ClosePseudoConsole, CreatePseudoConsole, GetConsoleMode, GetConsoleScreenBufferInfo,
        GetNumberOfConsoleInputEvents, GetStdHandle, ReadConsoleInputW, ResizePseudoConsole,
        SetConsoleMode, CONSOLE_SCREEN_BUFFER_INFO, COORD, ENABLE_ECHO_INPUT, ENABLE_LINE_INPUT,
        ENABLE_PROCESSED_INPUT, ENABLE_VIRTUAL_TERMINAL_INPUT, ENABLE_VIRTUAL_TERMINAL_PROCESSING,
        HPCON, INPUT_RECORD, KEY_EVENT, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE,
    };
    use windows_sys::Win32::System::Pipes::{CreatePipe, PeekNamedPipe};
    use windows_sys::Win32::System::Threading::{
        CreateProcessW, DeleteProcThreadAttributeList, GetExitCodeProcess,
        InitializeProcThreadAttributeList, TerminateProcess, UpdateProcThreadAttribute,
        EXTENDED_STARTUPINFO_PRESENT, PROCESS_INFORMATION, PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE,
        STARTF_USESTDHANDLES, STARTUPINFOEXW,
    };

    pub struct PtyProcess {
        hpc: HPCON,
        in_write: HANDLE,
        out_read: HANDLE,
        proc_handle: HANDLE,
        eof: bool,
        reaped: bool,
        exit_status: Option<PtyExit>,
    }

    pub fn current_os_username() -> Option<String> {
        std::env::var("USERNAME").ok().filter(|s| !s.is_empty())
    }

    pub fn validate_target_user_access(target_user: &str, allow_root: bool) -> io::Result<()> {
        if !crate::openssh_compat::is_valid_os_username(target_user) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("invalid target user '{target_user}'"),
            ));
        }
        if target_user == "root" && !allow_root {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "target user 'root' requires --allow-root-users",
            ));
        }
        let cur = current_os_username().unwrap_or_default();
        if cur.is_empty() || !cur.eq_ignore_ascii_case(target_user) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "target user '{target_user}' requires root Monitor or matching daemon account"
                ),
            ));
        }
        Ok(())
    }

    pub fn validate_in_process_target_user(target_user: &str, allow_root: bool) -> io::Result<()> {
        validate_target_user_access(target_user, allow_root)
    }

    // SAFETY: Windows kernel HANDLE and HPCON descriptors are process-wide OS handles
    // owned exclusively by `PtyProcess` and only accessed through `&mut self`.
    unsafe impl Send for PtyProcess {}

    impl PtyProcess {
        #[inline(never)]
        pub fn spawn(shell: &str, args: &[&str], rows: u16, cols: u16) -> io::Result<Self> {
            Self::spawn_as_user(shell, args, rows, cols, None, false)
        }

        #[inline(never)]
        pub fn spawn_as_user(
            shell: &str,
            args: &[&str],
            rows: u16,
            cols: u16,
            target_user: Option<&str>,
            allow_root: bool,
        ) -> io::Result<Self> {
            if let Some(u) = target_user {
                validate_target_user_access(u, allow_root)?;
            }
            unsafe {
                let mut in_read: HANDLE = core::ptr::null_mut();
                let mut in_write: HANDLE = core::ptr::null_mut();
                let mut out_read: HANDLE = core::ptr::null_mut();
                let mut out_write: HANDLE = core::ptr::null_mut();
                if CreatePipe(&mut in_read, &mut in_write, core::ptr::null(), 0) == 0 {
                    return Err(io::Error::last_os_error());
                }
                if CreatePipe(&mut out_read, &mut out_write, core::ptr::null(), 0) == 0 {
                    CloseHandle(in_read);
                    CloseHandle(in_write);
                    return Err(io::Error::last_os_error());
                }
                let size = COORD {
                    X: cols as i16,
                    Y: rows as i16,
                };
                let mut hpc: HPCON = 0;
                let hr = CreatePseudoConsole(size, in_read, out_write, 0, &mut hpc);
                CloseHandle(in_read);
                CloseHandle(out_write);
                if hr != 0 {
                    CloseHandle(in_write);
                    CloseHandle(out_read);
                    return Err(io::Error::from_raw_os_error(hr));
                }

                let mut attr_size: usize = 0;
                InitializeProcThreadAttributeList(core::ptr::null_mut(), 1, 0, &mut attr_size);
                let mut attr_buf = vec![0u8; attr_size];
                let attr_list = attr_buf.as_mut_ptr() as *mut core::ffi::c_void;
                if InitializeProcThreadAttributeList(attr_list as _, 1, 0, &mut attr_size) == 0 {
                    ClosePseudoConsole(hpc);
                    CloseHandle(in_write);
                    CloseHandle(out_read);
                    return Err(io::Error::last_os_error());
                }
                if UpdateProcThreadAttribute(
                    attr_list as _,
                    0,
                    PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE as usize,
                    hpc as *const core::ffi::c_void,
                    core::mem::size_of::<HPCON>(),
                    core::ptr::null_mut(),
                    core::ptr::null(),
                ) == 0
                {
                    DeleteProcThreadAttributeList(attr_list as _);
                    ClosePseudoConsole(hpc);
                    CloseHandle(in_write);
                    CloseHandle(out_read);
                    return Err(io::Error::last_os_error());
                }

                let mut si: STARTUPINFOEXW = core::mem::zeroed();
                si.StartupInfo.cb = core::mem::size_of::<STARTUPINFOEXW>() as u32;
                // Required by Windows ConPTY when the parent process has redirected stdio
                // (e.g., Windows Services or CI runners): passing STARTF_USESTDHANDLES with null
                // std handles binds the child's stdio directly to the Pseudo Console instead of
                // inheriting the parent's pipes.
                si.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
                si.lpAttributeList = attr_list as _;
                let mut pi: PROCESS_INFORMATION = core::mem::zeroed();

                let mut cmd = shell.to_owned();
                for a in args {
                    cmd.push(' ');
                    cmd.push_str(a);
                }
                let mut cmd_w: Vec<u16> = OsStr::new(&cmd).encode_wide().chain(Some(0)).collect();
                let ok = CreateProcessW(
                    core::ptr::null(),
                    cmd_w.as_mut_ptr(),
                    core::ptr::null(),
                    core::ptr::null(),
                    0,
                    EXTENDED_STARTUPINFO_PRESENT,
                    core::ptr::null(),
                    core::ptr::null(),
                    &si.StartupInfo,
                    &mut pi,
                );
                DeleteProcThreadAttributeList(attr_list as _);
                if ok == 0 {
                    ClosePseudoConsole(hpc);
                    CloseHandle(in_write);
                    CloseHandle(out_read);
                    return Err(io::Error::last_os_error());
                }
                CloseHandle(pi.hThread);
                Ok(Self {
                    hpc,
                    in_write,
                    out_read,
                    proc_handle: pi.hProcess,
                    eof: false,
                    reaped: false,
                    exit_status: None,
                })
            }
        }

        pub fn is_eof(&self) -> bool {
            self.eof
        }

        pub fn read_nonblocking(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            unsafe {
                let mut avail: u32 = 0;
                if PeekNamedPipe(
                    self.out_read,
                    core::ptr::null_mut(),
                    0,
                    core::ptr::null_mut(),
                    &mut avail,
                    core::ptr::null_mut(),
                ) == 0
                {
                    self.eof = true;
                    return Ok(0);
                }
                if avail == 0 {
                    return Err(io::Error::from(io::ErrorKind::WouldBlock));
                }
                let mut read: u32 = 0;
                let to_read = (buf.len() as u32).min(avail);
                if ReadFile(
                    self.out_read,
                    buf.as_mut_ptr(),
                    to_read,
                    &mut read,
                    core::ptr::null_mut(),
                ) == 0
                {
                    self.eof = true;
                    return Ok(0);
                }
                Ok(read as usize)
            }
        }

        pub fn write_nonblocking(&mut self, bytes: &[u8]) -> io::Result<usize> {
            unsafe {
                let mut written: u32 = 0;
                if WriteFile(
                    self.in_write,
                    bytes.as_ptr(),
                    bytes.len() as u32,
                    &mut written,
                    core::ptr::null_mut(),
                ) == 0
                {
                    return Err(io::Error::from_raw_os_error(GetLastError() as i32));
                }
                Ok(written as usize)
            }
        }

        pub fn resize(&self, rows: u16, cols: u16) -> io::Result<()> {
            if self.reaped {
                return Ok(());
            }
            let hr = unsafe {
                ResizePseudoConsole(
                    self.hpc,
                    COORD {
                        X: cols as i16,
                        Y: rows as i16,
                    },
                )
            };
            if hr == 0 {
                Ok(())
            } else {
                Err(io::Error::from_raw_os_error(hr))
            }
        }

        pub fn signal(&mut self, sig_code: u8) -> io::Result<()> {
            if self.reaped {
                return Ok(());
            }
            match sig_code {
                2 => {
                    let _ = self.write_nonblocking(&[0x03])?;
                    Ok(())
                }
                3 => {
                    let _ = self.write_nonblocking(&[0x1C])?;
                    Ok(())
                }
                1 | 9 | 15 => unsafe {
                    TerminateProcess(self.proc_handle, 128 + sig_code as u32);
                    Ok(())
                },
                _ => Err(io::Error::new(io::ErrorKind::InvalidInput, "unknown signal")),
            }
        }

        pub fn line_mode(&self) -> LineMode {
            LineMode::Unknown
        }

        pub fn try_wait(&mut self) -> Option<PtyExit> {
            if self.reaped {
                return self.exit_status;
            }
            let mut code: u32 = 0;
            if unsafe { GetExitCodeProcess(self.proc_handle, &mut code) } != 0
                && code != STILL_ACTIVE as u32
            {
                self.reaped = true;
                self.exit_status = Some(PtyExit::Code(code));
                return self.exit_status;
            }
            None
        }
    }

    impl Drop for PtyProcess {
        #[inline(never)]
        fn drop(&mut self) {
            unsafe {
                ClosePseudoConsole(self.hpc);
                if !self.reaped {
                    TerminateProcess(self.proc_handle, 1);
                }
                CloseHandle(self.in_write);
                CloseHandle(self.out_read);
                CloseHandle(self.proc_handle);
            }
        }
    }

    pub struct LocalTty {
        in_handle: HANDLE,
        out_handle: HANDLE,
        orig_in_mode: Option<u32>,
        orig_out_mode: Option<u32>,
    }

    impl LocalTty {
        #[inline(never)]
        pub fn enter_raw() -> io::Result<Self> {
            unsafe {
                let in_h = GetStdHandle(STD_INPUT_HANDLE);
                let out_h = GetStdHandle(STD_OUTPUT_HANDLE);
                let mut orig_in = 0u32;
                let mut orig_out = 0u32;
                let got_in = in_h != INVALID_HANDLE_VALUE && GetConsoleMode(in_h, &mut orig_in) != 0;
                let got_out =
                    out_h != INVALID_HANDLE_VALUE && GetConsoleMode(out_h, &mut orig_out) != 0;
                if got_in {
                    let raw_in = (orig_in
                        & !(ENABLE_LINE_INPUT | ENABLE_ECHO_INPUT | ENABLE_PROCESSED_INPUT))
                        | ENABLE_VIRTUAL_TERMINAL_INPUT;
                    let _ = SetConsoleMode(in_h, raw_in);
                }
                if got_out {
                    let _ = SetConsoleMode(out_h, orig_out | ENABLE_VIRTUAL_TERMINAL_PROCESSING);
                }
                Ok(Self {
                    in_handle: in_h,
                    out_handle: out_h,
                    orig_in_mode: got_in.then_some(orig_in),
                    orig_out_mode: got_out.then_some(orig_out),
                })
            }
        }

        pub fn size(&self) -> (u16, u16) {
            unsafe {
                let mut info: CONSOLE_SCREEN_BUFFER_INFO = core::mem::zeroed();
                if GetConsoleScreenBufferInfo(self.out_handle, &mut info) != 0 {
                    let cols = (info.srWindow.Right - info.srWindow.Left + 1).max(1) as u16;
                    let rows = (info.srWindow.Bottom - info.srWindow.Top + 1).max(1) as u16;
                    return (rows, cols);
                }
            }
            (24, 80)
        }

        pub fn write_all(&self, bytes: &[u8]) -> io::Result<()> {
            use std::io::Write;
            let mut out = io::stdout().lock();
            out.write_all(bytes)?;
            out.flush()
        }
    }

    impl Drop for LocalTty {
        fn drop(&mut self) {
            let _ = self.write_all(b"\x1b[?25h\x1b[0m");
            unsafe {
                if let Some(m) = self.orig_in_mode {
                    let _ = SetConsoleMode(self.in_handle, m);
                }
                if let Some(m) = self.orig_out_mode {
                    let _ = SetConsoleMode(self.out_handle, m);
                }
            }
        }
    }

    pub fn read_stdin_nonblocking(buf: &mut [u8]) -> io::Result<usize> {
        unsafe {
            let h = GetStdHandle(STD_INPUT_HANDLE);
            if h == INVALID_HANDLE_VALUE || h.is_null() {
                return Err(io::Error::from(io::ErrorKind::WouldBlock));
            }
            // 1. Redirected stdin pipe (non-blocking peek)
            let mut avail: u32 = 0;
            if PeekNamedPipe(
                h,
                core::ptr::null_mut(),
                0,
                core::ptr::null_mut(),
                &mut avail,
                core::ptr::null_mut(),
            ) != 0
            {
                if avail == 0 {
                    return Err(io::Error::from(io::ErrorKind::WouldBlock));
                }
                let mut read = 0u32;
                let to_read = (buf.len() as u32).min(avail);
                if ReadFile(h, buf.as_mut_ptr(), to_read, &mut read, core::ptr::null_mut()) == 0 {
                    return Ok(0);
                }
                return Ok(read as usize);
            }
            // 2. Interactive Windows Console (ConHost / Windows Terminal)
            let mut num_events: u32 = 0;
            if GetNumberOfConsoleInputEvents(h, &mut num_events) != 0 && num_events > 0 {
                let mut written = 0usize;
                let mut pending = num_events.min(64);
                while pending > 0 && written + 4 <= buf.len() {
                    let mut rec: INPUT_RECORD = core::mem::zeroed();
                    let mut got: u32 = 0;
                    if ReadConsoleInputW(h, &mut rec, 1, &mut got) == 0 || got == 0 {
                        break;
                    }
                    pending -= 1;
                    if rec.EventType as u32 == KEY_EVENT {
                        let ke = rec.Event.KeyEvent;
                        if ke.bKeyDown != 0 {
                            let u16_ch = ke.uChar.UnicodeChar;
                            if u16_ch != 0 {
                                if let Some(ch) = char::from_u32(u16_ch as u32) {
                                    let encoded = ch.encode_utf8(&mut buf[written..]);
                                    written += encoded.len();
                                }
                            }
                        }
                    }
                }
                if written > 0 {
                    return Ok(written);
                }
            }
        }
        Err(io::Error::from(io::ErrorKind::WouldBlock))
    }

    pub fn sleep_brief(d: Duration) {
        std::thread::sleep(d);
    }

    pub fn create_exclusive_file_0600(path: &std::path::Path) -> io::Result<std::fs::File> {
        use std::fs::OpenOptions;
        OpenOptions::new().write(true).create_new(true).open(path)
    }

    pub fn write_secret_file_0600(path: &str, bytes: &[u8]) -> io::Result<()> {
        use std::io::Write;
        let mut f = create_exclusive_file_0600(std::path::Path::new(path))?;
        f.write_all(bytes)?;
        f.sync_all()
    }
}

pub use imp::{
    create_exclusive_file_0600, current_os_username, read_stdin_nonblocking,
    validate_in_process_target_user, validate_target_user_access, write_secret_file_0600, LocalTty,
    PtyProcess,
};
#[cfg(unix)]
pub use imp::{
    apply_target_user_in_child, poll_two, resolve_target_user_creds, TargetUserCreds,
};
#[cfg(unix)]
pub(crate) use imp::{close_fds_except, make_cloexec_pipe};
#[cfg(windows)]
pub use imp::sleep_brief;

/// Fail-closed root execution guard (SEC-1): when running as UID 0 without `--allow-root-users`,
/// require an explicit non-root `user=<account>` target rather than implicitly executing as root.
pub fn validate_root_exec_target(
    euid: u32,
    target_user: Option<&str>,
    allow_root_users: bool,
) -> Result<(), &'static str> {
    if euid == 0 && !allow_root_users && target_user.is_none() {
        return Err(
            "root daemon requires explicit non-root target user (user=<account>) or --allow-root-users",
        );
    }
    Ok(())
}

/// Fail-closed root and privileged-port gate for reverse TCP port forwarding (`CHAN_KIND_REV_FWD`).
///
/// - Always rejects `target_port == 0` (matching `CHAN_KIND_TCP_FWD`).
/// - When running as UID 0 (`euid == 0`):
///   - Enforces `validate_root_exec_target(euid, target_user, allow_root_users)` so an unbound key
///     cannot bind reverse listeners without `--allow-root-users`.
///   - Rejects privileged ports (`1..1024`) unless `allow_root_users` is enabled AND `target_user`
///     is either `None` (root) or `Some("root")`, preventing a non-root `user=<account>` key from
///     exercising the daemon's `CAP_NET_BIND_SERVICE` privilege.
pub fn validate_rev_fwd_port_policy(
    euid: u32,
    target_port: u16,
    target_user: Option<&str>,
    allow_root_users: bool,
) -> Result<(), &'static str> {
    if target_port == 0 {
        return Err("invalid port 0");
    }
    validate_root_exec_target(euid, target_user, allow_root_users)?;
    if euid == 0 && target_port < 1024 {
        let root_target = target_user.is_none_or(|u| u == "root");
        if !allow_root_users || !root_target {
            return Err(
                "target user cannot bind privileged reverse-forward port (<1024) as root daemon",
            );
        }
    }
    Ok(())
}

/// Returns true if an error message represents a fail-closed `user=<target>` isolation denial.
pub fn is_user_denied_err(msg: &str) -> bool {
    msg.contains("target user '")
        || msg.contains("unknown target user '")
        || msg.contains("invalid target user '")
        || msg.contains("root daemon requires explicit non-root target user")
        || msg.contains("cannot bind privileged reverse-forward port")
}

pub fn default_shell() -> &'static str {
    #[cfg(target_os = "android")]
    {
        "/data/data/com.termux/files/usr/bin/sh"
    }
    #[cfg(all(unix, not(target_os = "android")))]
    {
        "/bin/sh"
    }
    #[cfg(windows)]
    {
        "cmd.exe"
    }
}

/// Resolve the default interactive/exec shell at runtime, supporting standard Unix (`/bin/sh`),
/// Android Termux (`$PREFIX/bin/sh` / `/data/data/com.termux/files/usr/bin/sh` / `/system/bin/sh`),
/// and Windows (`cmd.exe`).
pub fn resolve_default_shell() -> String {
    #[cfg(windows)]
    {
        "cmd.exe".to_owned()
    }
    #[cfg(unix)]
    {
        use std::path::Path;
        if Path::new("/bin/sh").exists() {
            return "/bin/sh".to_owned();
        }
        if let Ok(prefix) = std::env::var("PREFIX") {
            if prefix.starts_with('/') && !prefix.contains('\0') {
                let cand = format!("{prefix}/bin/sh");
                if Path::new(&cand).exists() {
                    return cand;
                }
            }
        }
        const TERMUX_SH: &str = "/data/data/com.termux/files/usr/bin/sh";
        if Path::new(TERMUX_SH).exists() {
            return TERMUX_SH.to_owned();
        }
        if Path::new("/system/bin/sh").exists() {
            return "/system/bin/sh".to_owned();
        }
        default_shell().to_owned()
    }
}

/// Read a passphrase from the interactive terminal with echo disabled (zeroized on drop,
/// reading byte-by-byte without `BufReader` so no unzeroized heap buffer retains plaintext).
#[inline(never)]
pub fn read_passphrase_no_echo(prompt: &str) -> std::io::Result<zeroize::Zeroizing<String>> {
    use std::io::{self, Read, Write};
    const MAX_PASSPHRASE_BYTES: usize = 512;

    fn read_line_zeroized<R: Read>(mut r: R) -> io::Result<zeroize::Zeroizing<String>> {
        let mut raw = zeroize::Zeroizing::new(Vec::with_capacity(256));
        let mut b = zeroize::Zeroizing::new([0u8; 1]);
        loop {
            match r.read(&mut *b) {
                Ok(0) => break,
                Ok(_) => {
                    if b[0] == b'\n' {
                        break;
                    }
                    if b[0] == b'\r' {
                        continue;
                    }
                    if raw.len() >= MAX_PASSPHRASE_BYTES {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            "passphrase exceeds 512 bytes",
                        ));
                    }
                    raw.push(b[0]);
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }
        let bytes = core::mem::take(&mut *raw);
        let s = String::from_utf8(bytes).map_err(|e| {
            zeroize::Zeroize::zeroize(&mut e.into_bytes());
            io::Error::new(io::ErrorKind::InvalidData, "non-UTF-8 passphrase")
        })?;
        Ok(zeroize::Zeroizing::new(s))
    }

    #[cfg(unix)]
    {
        use std::os::fd::AsRawFd;
        struct TermiosGuard {
            fd: i32,
            orig: libc::termios,
        }
        impl Drop for TermiosGuard {
            fn drop(&mut self) {
                unsafe {
                    let _ = libc::tcsetattr(self.fd, libc::TCSANOW, &self.orig);
                }
            }
        }
        let mut tty = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/tty")?;
        tty.write_all(prompt.as_bytes())?;
        tty.flush()?;
        let fd = tty.as_raw_fd();
        let mut orig: libc::termios = unsafe { core::mem::zeroed() };
        if unsafe { libc::tcgetattr(fd, &mut orig) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let mut noecho = orig;
        noecho.c_lflag &= !libc::ECHO;
        if unsafe { libc::tcsetattr(fd, libc::TCSANOW, &noecho) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let _guard = TermiosGuard { fd, orig };
        let res = read_line_zeroized(&tty);
        drop(_guard);
        let _ = tty.write_all(b"\n");
        let _ = tty.flush();
        res
    }
    #[cfg(windows)]
    {
        use windows_sys::Win32::Foundation::HANDLE;
        use windows_sys::Win32::System::Console::{
            GetConsoleMode, GetStdHandle, SetConsoleMode, ENABLE_ECHO_INPUT, STD_INPUT_HANDLE,
        };
        struct ConsoleGuard {
            h: HANDLE,
            orig: u32,
        }
        impl Drop for ConsoleGuard {
            fn drop(&mut self) {
                unsafe {
                    let _ = SetConsoleMode(self.h, self.orig);
                }
            }
        }
        let mut err = io::stderr();
        err.write_all(prompt.as_bytes())?;
        err.flush()?;
        let h = unsafe { GetStdHandle(STD_INPUT_HANDLE) };
        let mut orig_mode: u32 = 0;
        let _guard = if unsafe { GetConsoleMode(h, &mut orig_mode) } != 0 {
            unsafe {
                let _ = SetConsoleMode(h, orig_mode & !ENABLE_ECHO_INPUT);
            }
            Some(ConsoleGuard { h, orig: orig_mode })
        } else {
            None
        };
        let res = read_line_zeroized(io::stdin().lock());
        drop(_guard);
        let _ = err.write_all(b"\n");
        let _ = err.flush();
        res
    }
}
