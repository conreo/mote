//! Mote v0.3 Production Operations, Tunneling, Archive, Certificate & Audit Engine:
//! - OS privilege drop (`--run-as`), process hardening (`PR_SET_NO_NEW_PRIVS`, `RLIMIT_CORE=0`,
//!   Windows Job Object), and POSIX `sigaction` `SIGHUP` hot-reload of `authorized_keys` / CAs.
//! - Zero-amplification stateless TOFU host-key probe (`PKT_V2_PUBKEY_PROBE = 0x13`) + `SHA256:`.
//! - SOCKS5 dynamic proxy (`-D`), Unix domain socket forwarding (`CHAN_KIND_UNIX_FWD = 4`),
//!   and end-to-end encrypted `ProxyJump` (`-J`).
//! - Safe recursive directory archive (`MOTEDIR1`) for `mote cp -r` (symlink/traversal/conflict fail-closed).
//! - Opt-in `--raw` encrypted passthrough PTY (`CHAN_KIND_RAW_PTY = 5`) for Kitty/Sixel/OSC/mouse.
//! - Persistent append-only tamper-evident JSONL `AuditLog` writer & strict structural `mote audit verify`.
//! - `MoteCert` capability parser/formatter for `mote cert issue` & `mote cert inspect`.

use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, IsTerminal, Read, Seek, SeekFrom, Write};
use std::net::{IpAddr, Ipv6Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::path::{Path, PathBuf};
use std::sync::{
    atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    Arc, Mutex, RwLock,
};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};

use crate::crypto::IdentityKey;
#[cfg(unix)]
use crate::daemon::spawn_fwd_channel;
use crate::daemon::{
    relay_encrypted_peer, run_tcp_fwd_accept_loop, validate_fwd_host, ActiveSlotGuard, RelayPeer,
    MAX_CP_ARCHIVE_BYTES, MAX_FWD_CONNS,
};
use crate::mote2_crypto::{
    compute_audit_hash, ct_eq_32, truncate_utf8, verify_ed25519, MoteCert, CAP_AGENT_STREAM,
    CAP_ALL_INTERACTIVE, CAP_BULK_CP, CAP_COLLAB_WRITE, CAP_EXEC, CAP_PORT_FWD, CAP_PTY,
    CAP_READ_ONLY, PKT_V2_PUBKEY_PROBE, PROTO_V2,
};
use crate::mote2_features::{
    Mote2Frame, TcpFrameBuffer, CHAN_KIND_RAW_PTY, CHAN_KIND_TCP_FWD, MAX_TCP_EXT_DATA,
};
#[cfg(unix)]
use crate::mote2_features::CHAN_KIND_UNIX_FWD;
use crate::mote2_runtime::{
    client_batch_mode, client_connect_timeout, client_quiet_mode, client_stdin_null,
    connect_pq_tcp_with_cert, fmt_rt_err, is_would_block, load_authorized_keys_any,
    load_authorized_keys_with_users, read_text_bounded, wall_unix_seconds, write_tcp_frame, RtErr,
    TcpV2Channel, MAX_AUTH_FILE_BYTES,
};
use crate::openssh_compat::{
    format_openssh_fingerprint_sha256, parse_authorized_keys_with_users, parse_target_spec,
    resolve_host_addr, KeyPolicy, KeyPolicyBinding, KeyUserBinding, OpenSshError,
    ParsedAuthorizedKeys, SkAuthorizedKey,
};
use crate::privsep::{ExecBrokerClient, HostSigner, ManagedPty};
use crate::pty_sys::{read_stdin_nonblocking, LocalTty};
use crate::varint::{hex_decode_32, hex_encode_into};

pub const UDP_PUBKEY_PROBE_LEN: usize = 34;
const MAX_AUDIT_LOG_BYTES: usize = 64 * 1024 * 1024;
const MAX_RAW_PTY_PENDING_IN: usize = 256 * 1024;

/// Format `n` as ASCII decimal directly into `out` without allocating a temporary `String`.
#[inline(never)]
pub fn push_u64_str(out: &mut String, mut n: u64) {
    let mut tmp = [0u8; 20];
    let mut idx = 20usize;
    loop {
        idx -= 1;
        tmp[idx] = b'0' + (n % 10) as u8;
        n /= 10;
        if n == 0 {
            break;
        }
    }
    out.push_str(core::str::from_utf8(&tmp[idx..]).unwrap());
}

/// Format an IPv6 address without pulling in `core::net::ip_addr::Ipv6Addr::fmt` (~2 KB).
#[inline(never)]
pub fn fmt_ipv6_into(ip: Ipv6Addr, out: &mut String) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let segs = ip.segments();
    for (i, &seg) in segs.iter().enumerate() {
        if i > 0 {
            out.push(':');
        }
        let mut started = false;
        for shift in [12u32, 8, 4, 0] {
            let nib = ((seg >> shift) & 0xF) as usize;
            if nib != 0 || started || shift == 0 {
                out.push(HEX[nib] as char);
                started = true;
            }
        }
    }
}

/// Create `path` and any missing parent directories with `mode` on Unix (without pulling in
/// `std::fs::DirBuilder::_create`).
#[cold]
#[inline(never)]
pub fn create_dir_all_mode(path: &Path, mode: u32) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        let b = path.as_os_str().as_bytes();
        if b.is_empty() {
            return Ok(());
        }
        let mut cur = Vec::with_capacity(b.len());
        for (idx, &ch) in b.iter().enumerate() {
            cur.push(ch);
            let at_end = idx + 1 == b.len();
            if (ch == b'/' && idx > 0) || at_end {
                let s = if ch == b'/' && cur.len() > 1 {
                    &cur[..cur.len() - 1]
                } else {
                    &cur[..]
                };
                if let Ok(c) = CString::new(s) {
                    let rc = unsafe { libc::mkdir(c.as_ptr(), mode as libc::mode_t) };
                    if rc != 0 {
                        let e = io::Error::last_os_error();
                        if e.kind() != io::ErrorKind::AlreadyExists {
                            return Err(e);
                        }
                    }
                }
            }
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let _ = mode;
        fs::create_dir_all(path)
    }
}

/// Format a `SocketAddr` without pulling in `core::net::SocketAddr::fmt` / `Ipv6Addr::fmt` (~3 KB).
#[inline(never)]
pub fn fmt_sock_addr(addr: SocketAddr) -> String {
    let mut s = String::with_capacity(48);
    match addr.ip() {
        IpAddr::V4(v4) => {
            for (i, &oct) in v4.octets().iter().enumerate() {
                if i > 0 {
                    s.push('.');
                }
                push_u64_str(&mut s, oct as u64);
            }
            s.push(':');
        }
        IpAddr::V6(v6) => {
            s.push('[');
            fmt_ipv6_into(v6, &mut s);
            s.push_str("]:");
        }
    }
    push_u64_str(&mut s, addr.port() as u64);
    s
}

// ============================================================================
// 1. OS Privilege Separation, Process Hardening & SIGHUP Hot-Reload
// ============================================================================

/// Drop daemon privileges to an unprivileged Unix user (`initgroups` + `setresgid`/`setresuid`),
/// refusing UID 0 and verifying fail-closed that real, effective, and saved UIDs/GIDs changed
/// and root cannot be regained.
#[cold]
#[inline(never)]
pub fn drop_privileges_to_user(username: &str) -> Result<(), String> {
    drop_privileges_inner(username).map_err(fmt_rt_err)
}

fn drop_privileges_inner(username: &str) -> Result<(), RtErr> {
    if username.is_empty() || username.bytes().any(|b| b == 0) {
        return Err(RtErr::Msg("invalid --run-as username"));
    }
    #[cfg(unix)]
    {
        use std::ffi::CString;
        let cname = CString::new(username).map_err(|_| "invalid username")?;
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
                return Err(RtErr::Io("getpwnam_r", io::Error::from_raw_os_error(rc)));
            }
            break;
        }
        if res.is_null() {
            return Err(RtErr::Msg("unknown Unix user"));
        }
        let (uid, gid) = (pwd.pw_uid, pwd.pw_gid);
        if uid == 0 {
            return Err(RtErr::Msg("refusing --run-as root (uid 0)"));
        }
        if unsafe { libc::initgroups(cname.as_ptr(), gid as _) } != 0 {
            return Err(RtErr::Io("initgroups", io::Error::last_os_error()));
        }
        #[cfg(target_os = "linux")]
        {
            if unsafe { libc::setresgid(gid, gid, gid) } != 0 {
                return Err(RtErr::Io("setresgid", io::Error::last_os_error()));
            }
            if unsafe { libc::setresuid(uid, uid, uid) } != 0 {
                return Err(RtErr::Io("setresuid", io::Error::last_os_error()));
            }
            let (mut rg, mut eg, mut sg) = (0, 0, 0);
            let (mut ru, mut eu, mut su) = (0, 0, 0);
            if unsafe { libc::getresgid(&mut rg, &mut eg, &mut sg) } != 0
                || unsafe { libc::getresuid(&mut ru, &mut eu, &mut su) } != 0
                || rg != gid
                || eg != gid
                || sg != gid
                || ru != uid
                || eu != uid
                || su != uid
            {
                return Err(RtErr::Msg("privilege drop verification failed"));
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            if unsafe { libc::setgid(gid) } != 0 {
                return Err(RtErr::Io("setgid", io::Error::last_os_error()));
            }
            if unsafe { libc::setuid(uid) } != 0 {
                return Err(RtErr::Io("setuid", io::Error::last_os_error()));
            }
            let (ru, eu, rg, eg) = unsafe {
                (
                    libc::getuid(),
                    libc::geteuid(),
                    libc::getgid(),
                    libc::getegid(),
                )
            };
            if ru != uid || eu != uid || rg != gid || eg != gid {
                return Err(RtErr::Msg("privilege drop verification failed"));
            }
        }
        if unsafe { libc::seteuid(0) } == 0 {
            return Err(RtErr::Msg("privilege drop failed: root still regainable"));
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let _ = username;
        Err(RtErr::Msg(
            "--run-as is supported on Unix; run under a Windows Service account on Windows",
        ))
    }
}

/// Apply OS process hardening: disable core dumps (`RLIMIT_CORE=0`, Linux `PR_SET_DUMPABLE=0`),
/// and when `sandbox == true` lock down privilege escalation fail-closed (`PR_SET_NO_NEW_PRIVS`
/// on Linux, `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` Job Object on Windows).
#[cold]
#[inline(never)]
pub fn apply_process_hardening(sandbox: bool) -> Result<(), String> {
    apply_process_hardening_inner(sandbox).map_err(fmt_rt_err)
}

fn apply_process_hardening_inner(sandbox: bool) -> Result<(), RtErr> {
    #[cfg(unix)]
    {
        let zero = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        let _ = unsafe { libc::setrlimit(libc::RLIMIT_CORE, &zero) };
    }
    #[cfg(target_os = "linux")]
    {
        let dump_rc = unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) };
        if sandbox && dump_rc != 0 {
            return Err(RtErr::Io("PR_SET_DUMPABLE", io::Error::last_os_error()));
        }
        if sandbox && unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0 {
            return Err(RtErr::Io("PR_SET_NO_NEW_PRIVS", io::Error::last_os_error()));
        }
    }
    #[cfg(windows)]
    {
        if sandbox {
            use windows_sys::Win32::Foundation::CloseHandle;
            use windows_sys::Win32::System::JobObjects::{
                AssignProcessToJobObject, CreateJobObjectW, JobObjectExtendedLimitInformation,
                SetInformationJobObject, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
                JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
            };
            use windows_sys::Win32::System::Threading::GetCurrentProcess;
            unsafe {
                let job = CreateJobObjectW(core::ptr::null(), core::ptr::null());
                if job.is_null() {
                    return Err(RtErr::Io("CreateJobObjectW", io::Error::last_os_error()));
                }
                let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = core::mem::zeroed();
                info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
                if SetInformationJobObject(
                    job,
                    JobObjectExtendedLimitInformation,
                    (&info as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
                    core::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
                ) == 0
                {
                    let err = io::Error::last_os_error();
                    CloseHandle(job);
                    return Err(RtErr::Io("SetInformationJobObject", err));
                }
                if AssignProcessToJobObject(job, GetCurrentProcess()) == 0 {
                    let err = io::Error::last_os_error();
                    CloseHandle(job);
                    return Err(RtErr::Io("AssignProcessToJobObject", err));
                }
                // Intentionally keep the Job handle open for the process lifetime.
            }
        }
    }
    #[cfg(not(any(target_os = "linux", windows)))]
    let _ = sandbox;
    Ok(())
}

/// Configuration for dynamic `--authorized-keys-command <path>` execution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthCmdConfig {
    pub command: PathBuf,
    pub user: Option<String>,
}

pub const AUTH_CMD_TIMEOUT: Duration = Duration::from_secs(5);
pub const MAX_AUTH_CMD_STDOUT: usize = 256 * 1024;
pub const AUTH_CMD_CACHE_TTL: Duration = Duration::from_secs(30);
const MAX_AUTH_CMD_CACHE_ENTRIES: usize = 256;

#[derive(Clone)]
pub struct CachedAuthCmdEntry {
    pub parsed: ParsedAuthorizedKeys,
    pub fetched_at: Instant,
    pub reload_epoch: u64,
}

pub type SharedAuthCmdCache = Arc<Mutex<HashMap<[u8; 32], CachedAuthCmdEntry>>>;

/// Enforce fail-closed root policy for `--authorized-keys-command`:
/// when running as UID 0 without `--allow-root-users`, `--authorized-keys-command-user`
/// MUST be explicitly specified so the external helper does not run as root by default.
pub fn validate_auth_cmd_root_policy(
    euid: u32,
    user: Option<&str>,
    allow_root_users: bool,
) -> Result<(), String> {
    if euid == 0 && !allow_root_users && user.is_none() {
        return Err(
            "--authorized-keys-command-user is required when running as root without --allow-root-users"
                .to_owned(),
        );
    }
    Ok(())
}

#[cfg(unix)]
#[cold]
#[inline(never)]
fn fstat_auth_fd(fd: libc::c_int) -> Result<libc::stat, String> {
    let mut st: libc::stat = unsafe { core::mem::zeroed() };
    if unsafe { libc::fstat(fd, &mut st) } != 0 {
        return Err(format!(
            "authorized-keys-command fstat: {}",
            io::Error::last_os_error()
        ));
    }
    Ok(st)
}

/// Strictly walk every directory component from `/` with `openat(..., O_NOFOLLOW | O_DIRECTORY | O_CLOEXEC)`
/// and open the final executable script with `O_NOFOLLOW | O_CLOEXEC`, returning the anchored FD.
/// Rejects relative paths, `.`/`..`, symlinked ancestors or target, untrusted owners, and any
/// group- or world-writable ancestor directory (except a single root-owned sticky system dir like `/tmp`)
/// or group-/world-writable script.
#[cfg(unix)]
#[cold]
#[inline(never)]
pub(crate) fn open_validated_auth_command_fd(path: &Path) -> Result<File, String> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::io::{AsRawFd, FromRawFd};
    use std::path::Component;

    let raw_bytes = path.as_os_str().as_bytes();
    if raw_bytes.is_empty() || !path.is_absolute() || raw_bytes.ends_with(b"/") {
        return Err("authorized-keys-command must be an absolute path".to_owned());
    }

    let mut comps: Vec<CString> = Vec::new();
    for comp in path.components() {
        match comp {
            Component::RootDir => {}
            Component::Normal(seg) => {
                let c = CString::new(seg.as_bytes()).map_err(|_| {
                    "invalid NUL byte in authorized-keys-command path".to_owned()
                })?;
                comps.push(c);
            }
            Component::CurDir | Component::ParentDir | Component::Prefix(_) => {
                return Err(
                    "authorized-keys-command path must not contain '.' or '..' components"
                        .to_owned(),
                );
            }
        }
    }
    if comps.is_empty() {
        return Err("authorized-keys-command must be a regular file".to_owned());
    }

    let euid = unsafe { libc::geteuid() };
    let root_fd = unsafe {
        libc::open(
            c"/".as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if root_fd < 0 {
        return Err(format!(
            "authorized-keys-command open '/': {}",
            io::Error::last_os_error()
        ));
    }
    let mut dir_file = unsafe { File::from_raw_fd(root_fd) };
    let mut seen_sticky_root = false;

    let check_dir_fd = |fd: libc::c_int, seen_sticky: &mut bool| -> Result<(), String> {
        let st = fstat_auth_fd(fd)?;
        if (st.st_mode & libc::S_IFMT) != libc::S_IFDIR {
            return Err("authorized-keys-command ancestor is not a directory".to_owned());
        }
        if st.st_uid != 0 && st.st_uid != euid {
            return Err(
                "authorized-keys-command ancestor directory has untrusted owner".to_owned(),
            );
        }
        let is_sticky_root = st.st_uid == 0 && (st.st_mode & 0o1000) != 0;
        if (st.st_mode & 0o022) != 0 {
            if is_sticky_root && !*seen_sticky {
                *seen_sticky = true;
            } else {
                return Err(
                    "authorized-keys-command ancestor directory must not be group- or world-writable"
                        .to_owned(),
                );
            }
        }
        Ok(())
    };

    check_dir_fd(dir_file.as_raw_fd(), &mut seen_sticky_root)?;

    let dir_count = comps.len() - 1;
    for (idx, comp) in comps[..dir_count].iter().enumerate() {
        // On macOS, top-level `/var`, `/tmp`, and `/etc` are SIP-protected root-owned symlinks to
        // `private/{var,tmp,etc}`. Step into `/private` with `O_NOFOLLOW` + full `check_dir_fd`
        // only when `idx == 0` and the top-level symlink itself is root-owned; every remaining
        // ancestor and target component still strictly enforces `O_NOFOLLOW`.
        #[cfg(target_os = "macos")]
        if idx == 0 && matches!(comp.as_bytes(), b"var" | b"tmp" | b"etc") {
            let mut lst: libc::stat = unsafe { core::mem::zeroed() };
            let rc = unsafe {
                libc::fstatat(
                    dir_file.as_raw_fd(),
                    comp.as_ptr(),
                    &mut lst,
                    libc::AT_SYMLINK_NOFOLLOW,
                )
            };
            if rc == 0 && (lst.st_mode & libc::S_IFMT) == libc::S_IFLNK && lst.st_uid == 0 {
                let priv_fd = unsafe {
                    libc::openat(
                        dir_file.as_raw_fd(),
                        c"private".as_ptr(),
                        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                    )
                };
                if priv_fd < 0 {
                    return Err(format!(
                        "authorized-keys-command ancestor openat '/private' (O_NOFOLLOW): {}",
                        io::Error::last_os_error()
                    ));
                }
                dir_file = unsafe { File::from_raw_fd(priv_fd) };
                check_dir_fd(dir_file.as_raw_fd(), &mut seen_sticky_root)?;
            }
        }
        #[cfg(not(target_os = "macos"))]
        let _ = idx;

        let next_fd = unsafe {
            libc::openat(
                dir_file.as_raw_fd(),
                comp.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if next_fd < 0 {
            return Err(format!(
                "authorized-keys-command ancestor openat (O_NOFOLLOW): {}",
                io::Error::last_os_error()
            ));
        }
        dir_file = unsafe { File::from_raw_fd(next_fd) };
        check_dir_fd(dir_file.as_raw_fd(), &mut seen_sticky_root)?;
    }

    let file_comp = &comps[dir_count];
    let file_fd = unsafe {
        libc::openat(
            dir_file.as_raw_fd(),
            file_comp.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
        )
    };
    if file_fd < 0 {
        return Err(format!(
            "authorized-keys-command openat (O_NOFOLLOW): {}",
            io::Error::last_os_error()
        ));
    }
    let file = unsafe { File::from_raw_fd(file_fd) };
    let st = fstat_auth_fd(file.as_raw_fd())?;
    if (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
        return Err(
            "authorized-keys-command must be a regular file (symlinks rejected)".to_owned(),
        );
    }
    if st.st_uid != 0 && st.st_uid != euid {
        return Err("authorized-keys-command has untrusted owner".to_owned());
    }
    if (st.st_mode & 0o022) != 0 {
        return Err("authorized-keys-command must not be group- or world-writable".to_owned());
    }
    if (st.st_mode & 0o111) == 0 {
        return Err("authorized-keys-command must have executable bit set".to_owned());
    }
    unsafe {
        let fl = libc::fcntl(file.as_raw_fd(), libc::F_GETFL);
        if fl >= 0 && (fl & libc::O_NONBLOCK) != 0 {
            let _ = libc::fcntl(file.as_raw_fd(), libc::F_SETFL, fl & !libc::O_NONBLOCK);
        }
    }
    Ok(file)
}

/// Strictly validate `--authorized-keys-command` before EVERY execution:
/// - Must be an absolute path with no `.` or `..` components
/// - On Unix: every ancestor directory and the script itself are traversed via `openat(..., O_NOFOLLOW)`
///   and verified via `fstat` (no symlinks, owner must be root or euid, no group/world write except a
///   single root-owned sticky system dir like `/tmp`, regular file with executable bit set).
#[cold]
#[inline(never)]
pub fn validate_authorized_keys_command(path: &Path) -> Result<(), String> {
    if path.as_os_str().is_empty() || !path.is_absolute() {
        return Err("authorized-keys-command must be an absolute path".to_owned());
    }
    #[cfg(unix)]
    {
        open_validated_auth_command_fd(path).map(|_| ())
    }
    #[cfg(not(unix))]
    {
        let lmeta = fs::symlink_metadata(path)
            .map_err(|e| format!("authorized-keys-command stat: {e}"))?;
        if lmeta.file_type().is_symlink() || !lmeta.is_file() {
            return Err(
                "authorized-keys-command must be a regular file (symlinks rejected)".to_owned(),
            );
        }
        let f = File::open(path).map_err(|e| format!("authorized-keys-command open: {e}"))?;
        let fmeta = f
            .metadata()
            .map_err(|e| format!("authorized-keys-command fstat: {e}"))?;
        if !fmeta.is_file() {
            return Err("authorized-keys-command must be a regular file".to_owned());
        }
        Ok(())
    }
}

/// Execute `--authorized-keys-command <path> <client_pubkey_hex>` directly (NO shell),
/// with strict pre-execution security validation, zero-TOCTOU `fexecve` on Linux/Android,
/// clean minimal env (`MOTE_AUTH_FINGERPRINT`), hard 5-second timeout, and bounded stdout
/// (`<= 256 KiB`). Fails closed on non-zero exit or root default without `--authorized-keys-command-user`.
#[cold]
#[inline(never)]
pub fn execute_authorized_keys_command(
    cfg: &AuthCmdConfig,
    client_pub: &[u8; 32],
    allow_root_users: bool,
) -> Result<Vec<u8>, String> {
    let pub_hex = crate::varint::hex_encode(client_pub);
    let fp = format_openssh_fingerprint_sha256(client_pub);

    #[cfg(unix)]
    {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::io::AsRawFd;

        let euid = unsafe { libc::geteuid() };
        validate_auth_cmd_root_policy(euid, cfg.user.as_deref(), allow_root_users)?;
        let cmd_file = open_validated_auth_command_fd(&cfg.command)?;
        let cmd_raw_fd = cmd_file.as_raw_fd();
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        let (expected_dev, expected_ino) = {
            let st = fstat_auth_fd(cmd_raw_fd)?;
            (st.st_dev, st.st_ino)
        };

        let user_creds = match cfg.user {
            Some(ref u) => Some(
                crate::pty_sys::resolve_target_user_creds(u, allow_root_users)
                    .map_err(|e| format!("authorized-keys-command-user: {e}"))?,
            ),
            None => None,
        };

        let cmd_c = CString::new(cfg.command.as_os_str().as_bytes())
            .map_err(|_| "invalid NUL in authorized-keys-command path".to_owned())?;
        let arg1_c = CString::new(pub_hex.as_str())
            .map_err(|_| "invalid pubkey hex".to_owned())?;
        let mut envs: Vec<CString> = Vec::with_capacity(6);
        envs.push(
            CString::new("PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin")
                .unwrap(),
        );
        envs.push(
            CString::new(format!("MOTE_AUTH_FINGERPRINT={fp}"))
                .map_err(|_| "invalid fingerprint env".to_owned())?,
        );
        if let Some(ref creds) = user_creds {
            let mut home_kv = b"HOME=".to_vec();
            home_kv.extend_from_slice(creds.home.as_bytes());
            if let Ok(c) = CString::new(home_kv) {
                envs.push(c);
            }
            let mut user_kv = b"USER=".to_vec();
            user_kv.extend_from_slice(creds.name.as_bytes());
            if let Ok(c) = CString::new(user_kv) {
                envs.push(c);
            }
            let mut log_kv = b"LOGNAME=".to_vec();
            log_kv.extend_from_slice(creds.name.as_bytes());
            if let Ok(c) = CString::new(log_kv) {
                envs.push(c);
            }
        }
        let argv_ptrs: [*const libc::c_char; 3] =
            [cmd_c.as_ptr(), arg1_c.as_ptr(), core::ptr::null()];
        let mut env_ptrs: Vec<*const libc::c_char> = Vec::with_capacity(envs.len() + 1);
        for e in &envs {
            env_ptrs.push(e.as_ptr());
        }
        env_ptrs.push(core::ptr::null());

        let set_cloexec = |fd: libc::c_int| unsafe {
            let fl = libc::fcntl(fd, libc::F_GETFD);
            if fl >= 0 {
                let _ = libc::fcntl(fd, libc::F_SETFD, fl | libc::FD_CLOEXEC);
            }
        };
        let make_pipe = || -> Result<[libc::c_int; 2], String> {
            let (r, w) = crate::pty_sys::make_cloexec_pipe().map_err(|e| format!("pipe: {e}"))?;
            Ok([r, w])
        };
        let out_p = make_pipe()?;
        let exec_p = match make_pipe() {
            Ok(p) => p,
            Err(e) => {
                unsafe {
                    libc::close(out_p[0]);
                    libc::close(out_p[1]);
                }
                return Err(e);
            }
        };

        let pid = unsafe { libc::fork() };
        if pid < 0 {
            let err = io::Error::last_os_error();
            unsafe {
                libc::close(out_p[0]);
                libc::close(out_p[1]);
                libc::close(exec_p[0]);
                libc::close(exec_p[1]);
            }
            return Err(format!("authorized-keys-command fork: {err}"));
        }

        if pid == 0 {
            unsafe {
                let _ = libc::setpgid(0, 0);
                libc::close(out_p[0]);
                libc::close(exec_p[0]);

                let ensure_above_stdio = |fd: libc::c_int| -> libc::c_int {
                    if fd < 3 {
                        let nfd = libc::fcntl(fd, libc::F_DUPFD, 3);
                        if nfd >= 0 {
                            libc::close(fd);
                            return nfd;
                        }
                    }
                    fd
                };
                let ow = ensure_above_stdio(out_p[1]);
                let xw = ensure_above_stdio(exec_p[1]);
                set_cloexec(xw);
                #[cfg(any(target_os = "linux", target_os = "android"))]
                let cfd = ensure_above_stdio(cmd_raw_fd);
                #[cfg(not(any(target_os = "linux", target_os = "android")))]
                let _ = cmd_raw_fd;

                let dn_r = libc::open(c"/dev/null".as_ptr(), libc::O_RDONLY);
                if dn_r > 0 {
                    let _ = libc::dup2(dn_r, 0);
                    libc::close(dn_r);
                }
                let _ = libc::dup2(ow, 1);
                libc::close(ow);
                let dn_w = libc::open(c"/dev/null".as_ptr(), libc::O_WRONLY);
                if dn_w >= 0 && dn_w != 2 {
                    let _ = libc::dup2(dn_w, 2);
                    libc::close(dn_w);
                }

                #[cfg(any(target_os = "linux", target_os = "android"))]
                crate::pty_sys::close_fds_except(&[xw, cfd]);
                #[cfg(not(any(target_os = "linux", target_os = "android")))]
                crate::pty_sys::close_fds_except(&[xw]);
                libc::signal(libc::SIGPIPE, libc::SIG_DFL);
                if let Some(ref creds) = user_creds {
                    if let Err(errno) = crate::pty_sys::apply_target_user_in_child(creds) {
                        let code = errno.to_ne_bytes();
                        let _ = libc::write(xw, code.as_ptr().cast(), code.len());
                        libc::close(xw);
                        libc::_exit(126);
                    }
                }
                #[cfg(any(target_os = "linux", target_os = "android"))]
                {
                    let cfl = libc::fcntl(cfd, libc::F_GETFD);
                    if cfl >= 0 {
                        let _ = libc::fcntl(cfd, libc::F_SETFD, cfl & !libc::FD_CLOEXEC);
                    }
                    libc::fexecve(cfd, argv_ptrs.as_ptr(), env_ptrs.as_ptr());
                }
                #[cfg(not(any(target_os = "linux", target_os = "android")))]
                {
                    let mut cur_st: libc::stat = core::mem::zeroed();
                    if libc::lstat(cmd_c.as_ptr(), &mut cur_st) != 0
                        || cur_st.st_dev != expected_dev
                        || cur_st.st_ino != expected_ino
                        || (cur_st.st_mode & libc::S_IFMT) != libc::S_IFREG
                        || (cur_st.st_mode & 0o022) != 0
                    {
                        let code = libc::EACCES.to_ne_bytes();
                        let _ = libc::write(xw, code.as_ptr().cast(), code.len());
                        libc::close(xw);
                        libc::_exit(126);
                    }
                    libc::execve(cmd_c.as_ptr(), argv_ptrs.as_ptr(), env_ptrs.as_ptr());
                }
                let code = io::Error::last_os_error()
                    .raw_os_error()
                    .unwrap_or(libc::ENOENT)
                    .to_ne_bytes();
                let _ = libc::write(xw, code.as_ptr().cast(), code.len());
                libc::close(xw);
                libc::_exit(127);
            }
        }

        unsafe {
            libc::close(out_p[1]);
            libc::close(exec_p[1]);
        }

        let reap_blocking = |cpid: libc::pid_t| -> i32 {
            let mut st: libc::c_int = 0;
            loop {
                let r = unsafe { libc::waitpid(cpid, &mut st, 0) };
                if r == cpid {
                    return st;
                }
                if r < 0 && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return 1;
            }
        };
        let kill_and_reap = |cpid: libc::pid_t| {
            unsafe {
                let _ = libc::kill(-cpid, libc::SIGKILL);
                let _ = libc::kill(cpid, libc::SIGKILL);
            }
            let _ = reap_blocking(cpid);
        };

        // Check for immediate child execve/setuid failure
        let mut errno_b = [0u8; 4];
        let mut got_errno = 0usize;
        while got_errno < 4 {
            let n = unsafe {
                libc::read(
                    exec_p[0],
                    errno_b[got_errno..].as_mut_ptr().cast(),
                    4 - got_errno,
                )
            };
            if n > 0 {
                got_errno += n as usize;
            } else if n == 0 || io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
                break;
            }
        }
        unsafe { libc::close(exec_p[0]) };
        drop(cmd_file);

        if got_errno == 4 {
            unsafe { libc::close(out_p[0]) };
            let _ = reap_blocking(pid);
            let child_err = io::Error::from_raw_os_error(i32::from_ne_bytes(errno_b));
            return Err(format!("authorized-keys-command exec failed: {child_err}"));
        }

        unsafe {
            let fl = libc::fcntl(out_p[0], libc::F_GETFL);
            if fl >= 0 {
                let _ = libc::fcntl(out_p[0], libc::F_SETFL, fl | libc::O_NONBLOCK);
            }
        }

        let deadline = Instant::now() + AUTH_CMD_TIMEOUT;
        let mut out_buf: Vec<u8> = Vec::with_capacity(4096);
        let mut chunk = [0u8; 8192];
        let mut fail_msg: Option<&'static str> = None;

        loop {
            let now = Instant::now();
            if now >= deadline {
                fail_msg = Some("authorized-keys-command timed out");
                break;
            }
            let rem_ms = deadline
                .saturating_duration_since(now)
                .as_millis()
                .clamp(1, 50) as libc::c_int;
            let mut pfd = libc::pollfd {
                fd: out_p[0],
                events: libc::POLLIN,
                revents: 0,
            };
            let rc = unsafe { libc::poll(&mut pfd, 1, rem_ms) };
            if rc < 0 {
                if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                fail_msg = Some("authorized-keys-command poll failed");
                break;
            }
            if rc == 0 {
                continue;
            }
            let mut eof = false;
            loop {
                let n = unsafe { libc::read(out_p[0], chunk.as_mut_ptr().cast(), chunk.len()) };
                if n > 0 {
                    let n = n as usize;
                    if out_buf.len().saturating_add(n) > MAX_AUTH_CMD_STDOUT {
                        fail_msg = Some("authorized-keys-command stdout exceeded 256 KiB limit");
                        break;
                    }
                    out_buf.extend_from_slice(&chunk[..n]);
                } else if n == 0 {
                    eof = true;
                    break;
                } else {
                    match io::Error::last_os_error().kind() {
                        io::ErrorKind::WouldBlock => break,
                        io::ErrorKind::Interrupted => continue,
                        _ => {
                            fail_msg = Some("authorized-keys-command read failed");
                            break;
                        }
                    }
                }
            }
            if fail_msg.is_some() || eof {
                break;
            }
        }
        unsafe { libc::close(out_p[0]) };

        if let Some(msg) = fail_msg {
            kill_and_reap(pid);
            return Err(msg.to_owned());
        }

        // Wait for child exit bounded by the same 5-second deadline
        let mut status: libc::c_int = 0;
        let exited = loop {
            let r = unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG) };
            if r == pid {
                break true;
            }
            if r < 0 {
                if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                break false;
            }
            if Instant::now() >= deadline {
                break false;
            }
            std::thread::sleep(Duration::from_millis(5));
        };
        if !exited {
            kill_and_reap(pid);
            return Err("authorized-keys-command timed out waiting for exit".to_owned());
        }
        if !libc::WIFEXITED(status) || libc::WEXITSTATUS(status) != 0 {
            return Err("authorized-keys-command exited non-zero".to_owned());
        }
        Ok(out_buf)
    }

    #[cfg(not(unix))]
    {
        use std::process::{Command, Stdio};
        validate_authorized_keys_command(&cfg.command)?;
        if let Some(ref u) = cfg.user {
            crate::pty_sys::validate_target_user_access(u, allow_root_users)
                .map_err(|e| format!("authorized-keys-command-user: {e}"))?;
        }
        let mut cmd = Command::new(&cfg.command);
        cmd.arg(&pub_hex)
            .env_clear()
            .env("MOTE_AUTH_FINGERPRINT", &fp)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        for var in ["SystemRoot", "PATHEXT", "PATH"] {
            if let Ok(v) = std::env::var(var) {
                cmd.env(var, v);
            }
        }
        let mut child = cmd
            .spawn()
            .map_err(|e| format!("authorized-keys-command spawn: {e}"))?;
        let mut stdout = child
            .stdout
            .take()
            .ok_or_else(|| "authorized-keys-command missing stdout".to_owned())?;
        let reader_h = std::thread::spawn(move || -> Result<Vec<u8>, &'static str> {
            let mut out = Vec::with_capacity(4096);
            let mut buf = [0u8; 8192];
            loop {
                match stdout.read(&mut buf) {
                    Ok(0) => return Ok(out),
                    Ok(n) => {
                        if out.len().saturating_add(n) > MAX_AUTH_CMD_STDOUT {
                            return Err("authorized-keys-command stdout exceeded 256 KiB limit");
                        }
                        out.extend_from_slice(&buf[..n]);
                    }
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(_) => return Err("authorized-keys-command read failed"),
                }
            }
        });
        let deadline = Instant::now() + AUTH_CMD_TIMEOUT;
        let status = loop {
            match child.try_wait() {
                Ok(Some(st)) => break st,
                Ok(None) => {
                    if Instant::now() >= deadline {
                        let _ = child.kill();
                        let _ = child.wait();
                        let _ = reader_h.join();
                        return Err("authorized-keys-command timed out".to_owned());
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(e) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = reader_h.join();
                    return Err(format!("authorized-keys-command wait: {e}"));
                }
            }
        };
        let out = reader_h
            .join()
            .map_err(|_| "authorized-keys-command reader panicked".to_owned())?
            .map_err(str::to_owned)?;
        if !status.success() {
            return Err("authorized-keys-command exited non-zero".to_owned());
        }
        Ok(out)
    }
}

/// Live authorization store shared by UDP & TCP daemon loops for atomic `SIGHUP` hot-reload.
#[derive(Clone, Default)]
pub struct AuthStore {
    pub authorized_clients: Vec<[u8; 32]>,
    pub authorized_sk_clients: Vec<SkAuthorizedKey>,
    pub key_users: Vec<KeyUserBinding>,
    pub key_policies: Vec<KeyPolicyBinding>,
    pub trusted_cas: Vec<[u8; 32]>,
    pub auth_path: Option<PathBuf>,
    pub ca_path: Option<PathBuf>,
    pub auth_cmd: Option<AuthCmdConfig>,
    pub auth_cmd_broker: Option<ExecBrokerClient>,
    pub auth_cmd_cache: SharedAuthCmdCache,
    pub strict_worker_sandbox: bool,
    pub allow_root_users: bool,
    pub reloaded_epoch: u64,
}

pub type SharedAuthStore = Arc<RwLock<AuthStore>>;

/// Look up dynamic `--authorized-keys-command` output for `client_pub` using a 30s TTL cache
/// automatically invalidated on `SIGHUP`. Routes through Monitor `MAK1` IPC under `--privsep`.
#[cold]
#[inline(never)]
pub fn resolve_dynamic_auth_for_key(
    store: &SharedAuthStore,
    client_pub: &[u8; 32],
) -> Result<ParsedAuthorizedKeys, String> {
    let (auth_cmd, broker, cache, strict_worker, allow_root) = {
        let g = store.read().map_err(|_| "auth store poisoned".to_owned())?;
        (
            g.auth_cmd.clone(),
            g.auth_cmd_broker.clone(),
            g.auth_cmd_cache.clone(),
            g.strict_worker_sandbox,
            g.allow_root_users,
        )
    };
    let Some(cfg) = auth_cmd else {
        return Err("no authorized-keys-command configured".to_owned());
    };
    let epoch_before = current_reload_epoch();
    if let Ok(map) = cache.lock() {
        if let Some(entry) = map.get(client_pub) {
            if entry.reload_epoch == epoch_before
                && entry.fetched_at.elapsed() < AUTH_CMD_CACHE_TTL
            {
                return Ok(entry.parsed.clone());
            }
        }
    }

    let stdout_bytes = if strict_worker {
        let b = broker.as_ref().ok_or_else(|| {
            "authorized-keys-command requires Monitor broker in --privsep worker".to_owned()
        })?;
        b.run_authorized_keys_command(client_pub)?
    } else if let Some(ref b) = broker {
        b.run_authorized_keys_command(client_pub)?
    } else {
        execute_authorized_keys_command(&cfg, client_pub, allow_root)?
    };

    let stdout_text = String::from_utf8(stdout_bytes)
        .map_err(|_| "authorized-keys-command output is not valid UTF-8".to_owned())?;
    let parsed = parse_authorized_keys_with_users(&stdout_text, allow_root)
        .map_err(|e| format!("authorized-keys-command parse error: {e}"))?;

    if current_reload_epoch() == epoch_before {
        if let Ok(mut map) = cache.lock() {
            if map.len() >= MAX_AUTH_CMD_CACHE_ENTRIES {
                map.retain(|_, v| {
                    v.reload_epoch == epoch_before && v.fetched_at.elapsed() < AUTH_CMD_CACHE_TTL
                });
            }
            if map.len() >= MAX_AUTH_CMD_CACHE_ENTRIES {
                if let Some(oldest_k) = map
                    .iter()
                    .min_by_key(|(_, v)| v.fetched_at)
                    .map(|(k, _)| *k)
                {
                    map.remove(&oldest_k);
                }
            }
            map.insert(
                *client_pub,
                CachedAuthCmdEntry {
                    parsed: parsed.clone(),
                    fetched_at: Instant::now(),
                    reload_epoch: epoch_before,
                },
            );
        }
    }
    Ok(parsed)
}

pub(crate) fn find_key_policy<'a>(
    policies: &'a [KeyPolicyBinding],
    id: &SessionAuthIdentity,
) -> Option<&'a KeyPolicy> {
    match id {
        SessionAuthIdentity::Ed25519(pk) => policies
            .iter()
            .find(|b| ct_eq_32(&b.pub_key, pk) && b.sk_application.is_none())
            .map(|b| &b.policy),
        SessionAuthIdentity::SkEd25519 {
            pub_key,
            application,
            ..
        } => policies
            .iter()
            .find(|b| {
                ct_eq_32(&b.pub_key, pub_key)
                    && b.sk_application.as_deref() == Some(application.as_str())
            })
            .map(|b| &b.policy),
        SessionAuthIdentity::CaCert { .. } => None,
    }
}

pub(crate) fn policy_allows_active_session(
    policy: Option<&KeyPolicy>,
    required_cap: u32,
    fwd_target: Option<(&str, u16)>,
    exec_command: Option<&str>,
    is_unix_fwd: bool,
    is_agent_fwd: bool,
) -> bool {
    if let Some(p) = policy {
        if (required_cap & p.cap_deny_mask()) != 0 {
            return false;
        }
        if let Some((host, port)) = fwd_target {
            if !p.allows_forward_target(host, port) {
                return false;
            }
        }
        if let Some(cmd) = exec_command {
            if let Some(ref prefix) = p.command {
                if crate::mote2_crypto::authorize_capability(CAP_EXEC, CAP_EXEC, prefix, cmd)
                    .is_err()
                {
                    return false;
                }
            }
        }
        if is_unix_fwd && (!p.permit_open.is_empty() || p.no_port_forwarding) {
            return false;
        }
        if is_agent_fwd && p.no_agent_forwarding {
            return false;
        }
    }
    true
}

/// Authorization identity recorded at handshake time so established sessions can be
/// revoked immediately when `SIGHUP` reloads `authorized_keys` or `trusted_ca`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionAuthIdentity {
    Ed25519([u8; 32]),
    SkEd25519 {
        pub_key: [u8; 32],
        application: String,
        flags: u8,
    },
    CaCert {
        issuer_pub: [u8; 32],
    },
}

/// Constant-time check of whether `id` is permitted by raw authorization slices.
#[inline(never)]
pub(crate) fn auth_slices_allow_identity(
    authorized_clients: &[[u8; 32]],
    authorized_sk_clients: &[SkAuthorizedKey],
    trusted_cas: &[[u8; 32]],
    id: &SessionAuthIdentity,
) -> bool {
    match id {
        SessionAuthIdentity::Ed25519(pk) => authorized_clients.iter().any(|k| ct_eq_32(k, pk)),
        SessionAuthIdentity::SkEd25519 {
            pub_key,
            application,
            flags,
        } => authorized_sk_clients.iter().any(|entry| {
            ct_eq_32(&entry.pub_key, pub_key)
                && entry.application == *application
                && (!entry.require_up
                    || (*flags & crate::openssh_compat::SK_FLAG_USER_PRESENCE) != 0)
                && (!entry.require_uv
                    || (*flags & crate::openssh_compat::SK_FLAG_USER_VERIFIED) != 0)
        }),
        SessionAuthIdentity::CaCert { issuer_pub } => {
            trusted_cas.iter().any(|ca| ct_eq_32(ca, issuer_pub))
        }
    }
}

/// Constant-time check of whether `id` is still authorized in `store`.
pub fn auth_store_allows_identity(store: &AuthStore, id: &SessionAuthIdentity) -> bool {
    auth_slices_allow_identity(
        &store.authorized_clients,
        &store.authorized_sk_clients,
        &store.trusted_cas,
        id,
    )
}

/// Fast-path active session authorization check:
/// - Steady state (no `SIGHUP` since `*last_epoch`): a single atomic load (`current_reload_epoch()`),
///   zero lock contention!
/// - After `SIGHUP` reloads `AuthStore`: acquires read lock, checks `id` using constant-time
///   `ct_eq_32`, and advances `*last_epoch` only to `store.reloaded_epoch` (never skipping an
///   in-flight reload). Fails closed on lock poisoning.
#[inline]
pub fn is_session_still_authorized(
    store: &SharedAuthStore,
    id: &SessionAuthIdentity,
    last_epoch: &mut u64,
) -> bool {
    is_session_still_authorized_with_policy(store, id, 0, None, last_epoch)
}

#[inline]
pub(crate) fn is_session_still_authorized_with_policy(
    store: &SharedAuthStore,
    id: &SessionAuthIdentity,
    required_cap: u32,
    fwd_target: Option<(&str, u16)>,
    last_epoch: &mut u64,
) -> bool {
    is_session_still_authorized_full(
        store,
        id,
        required_cap,
        fwd_target,
        None,
        false,
        false,
        last_epoch,
    )
}

#[inline]
#[allow(clippy::too_many_arguments)]
pub(crate) fn is_session_still_authorized_full(
    store: &SharedAuthStore,
    id: &SessionAuthIdentity,
    required_cap: u32,
    fwd_target: Option<(&str, u16)>,
    exec_command: Option<&str>,
    is_unix_fwd: bool,
    is_agent_fwd: bool,
    last_epoch: &mut u64,
) -> bool {
    if current_reload_epoch() == *last_epoch {
        return true;
    }
    is_session_still_authorized_slow(
        store,
        id,
        required_cap,
        fwd_target,
        exec_command,
        is_unix_fwd,
        is_agent_fwd,
        last_epoch,
    )
}

#[cold]
#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn is_session_still_authorized_slow(
    store: &SharedAuthStore,
    id: &SessionAuthIdentity,
    required_cap: u32,
    fwd_target: Option<(&str, u16)>,
    exec_command: Option<&str>,
    is_unix_fwd: bool,
    is_agent_fwd: bool,
    last_epoch: &mut u64,
) -> bool {
    let (static_ok, policy_ok, has_auth_cmd, store_epoch) = {
        let Ok(g) = store.read() else {
            return false;
        };
        let s_ok = auth_store_allows_identity(&g, id);
        let p_ok = if s_ok {
            policy_allows_active_session(
                find_key_policy(&g.key_policies, id),
                required_cap,
                fwd_target,
                exec_command,
                is_unix_fwd,
                is_agent_fwd,
            )
        } else {
            false
        };
        (s_ok, p_ok, g.auth_cmd.is_some(), g.reloaded_epoch)
    };
    if static_ok {
        *last_epoch = store_epoch;
        return policy_ok;
    }
    if !has_auth_cmd {
        *last_epoch = store_epoch;
        return false;
    }
    let client_pub = match id {
        SessionAuthIdentity::Ed25519(pk) => *pk,
        SessionAuthIdentity::SkEd25519 { pub_key, .. } => *pub_key,
        SessionAuthIdentity::CaCert { .. } => {
            *last_epoch = store_epoch;
            return false;
        }
    };
    let ok = match resolve_dynamic_auth_for_key(store, &client_pub) {
        Ok(parsed) => {
            auth_slices_allow_identity(&parsed.ed_keys, &parsed.sk_keys, &[], id)
                && policy_allows_active_session(
                    find_key_policy(&parsed.key_policies, id),
                    required_cap,
                    fwd_target,
                    exec_command,
                    is_unix_fwd,
                    is_agent_fwd,
                )
        }
        Err(_) => false,
    };
    *last_epoch = store_epoch;
    ok
}

/// Per-session revocation watcher used by TCP daemon loops (`exec`, `--raw`, TCP PTY,
/// port forwards, collab). Writes a signed `"session_revoked"` audit entry once on revocation.
pub(crate) struct SessionRevocationGuard<'a> {
    pub auth_store: &'a SharedAuthStore,
    pub identity: &'a SessionAuthIdentity,
    pub last_checked_epoch: u64,
    pub audit_log: &'a Option<Arc<PersistentAuditLog>>,
    pub audit_signer: &'a HostSigner,
    pub cid: u64,
    pub actor: &'a str,
    pub detail: String,
    required_cap: u32,
    fwd_target: Option<(String, u16)>,
    exec_command: Option<String>,
    is_unix_fwd: bool,
    is_agent_fwd: bool,
    revoked_logged: bool,
}

impl<'a> SessionRevocationGuard<'a> {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        auth_store: &'a SharedAuthStore,
        identity: &'a SessionAuthIdentity,
        last_checked_epoch: u64,
        audit_log: &'a Option<Arc<PersistentAuditLog>>,
        audit_signer: &'a HostSigner,
        cid: u64,
        actor: &'a str,
        detail: String,
    ) -> Self {
        Self {
            auth_store,
            identity,
            last_checked_epoch,
            audit_log,
            audit_signer,
            cid,
            actor,
            detail,
            required_cap: 0,
            fwd_target: None,
            exec_command: None,
            is_unix_fwd: false,
            is_agent_fwd: false,
            revoked_logged: false,
        }
    }

    pub fn set_detail(&mut self, detail: String) {
        self.detail = detail;
    }

    pub fn set_required_cap(&mut self, cap: u32) {
        self.required_cap = cap;
    }

    pub fn set_fwd_target(&mut self, host: String, port: u16) {
        self.fwd_target = Some((host, port));
    }

    pub fn set_exec_command(&mut self, cmd: String) {
        self.exec_command = Some(cmd);
    }

    pub fn set_is_unix_fwd(&mut self) {
        self.is_unix_fwd = true;
    }

    pub fn set_is_agent_fwd(&mut self) {
        self.is_agent_fwd = true;
    }

    pub fn store_reload_epoch(&self) -> u64 {
        self.auth_store
            .read()
            .map(|g| g.reloaded_epoch)
            .unwrap_or_else(|_| current_reload_epoch())
    }

    pub fn mark_revoked(&mut self) {
        if !self.revoked_logged {
            self.record_revoked();
        }
    }

    /// Query the live `AuthStore` (and `--authorized-keys-command` if configured) for `self.identity`.
    /// Returns `None` if revoked (or store poisoned), or `Some((effective_caps, live_policy))`
    /// where `effective_caps = base_caps & !live_policy.cap_deny_mask()`.
    #[inline(never)]
    pub fn live_policy_and_caps(&self, base_caps: u32) -> Option<(u32, KeyPolicy)> {
        let (static_ok, static_policy, has_auth_cmd) = {
            let Ok(g) = self.auth_store.read() else {
                return None;
            };
            let s_ok = auth_store_allows_identity(&g, self.identity);
            let pol = if s_ok {
                find_key_policy(&g.key_policies, self.identity).cloned()
            } else {
                None
            };
            (s_ok, pol, g.auth_cmd.is_some())
        };
        if static_ok {
            let live_policy = static_policy.unwrap_or_default();
            let effective_caps = base_caps & !live_policy.cap_deny_mask();
            return Some((effective_caps, live_policy));
        }
        if !has_auth_cmd {
            return None;
        }
        let client_pub = match self.identity {
            SessionAuthIdentity::Ed25519(pk) => *pk,
            SessionAuthIdentity::SkEd25519 { pub_key, .. } => *pub_key,
            SessionAuthIdentity::CaCert { .. } => return None,
        };
        let parsed = resolve_dynamic_auth_for_key(self.auth_store, &client_pub).ok()?;
        if !auth_slices_allow_identity(&parsed.ed_keys, &parsed.sk_keys, &[], self.identity) {
            return None;
        }
        let live_policy = find_key_policy(&parsed.key_policies, self.identity)
            .cloned()
            .unwrap_or_default();
        let effective_caps = base_caps & !live_policy.cap_deny_mask();
        Some((effective_caps, live_policy))
    }

    #[inline]
    pub fn is_revoked(&mut self) -> bool {
        if self.revoked_logged {
            return true;
        }
        let fwd_ref = self.fwd_target.as_ref().map(|(h, p)| (h.as_str(), *p));
        if is_session_still_authorized_full(
            self.auth_store,
            self.identity,
            self.required_cap,
            fwd_ref,
            self.exec_command.as_deref(),
            self.is_unix_fwd,
            self.is_agent_fwd,
            &mut self.last_checked_epoch,
        ) {
            return false;
        }
        self.record_revoked();
        true
    }

    #[cold]
    #[inline(never)]
    fn record_revoked(&mut self) {
        self.revoked_logged = true;
        if let Some(ref alog) = self.audit_log {
            alog.record_with_signer(
                self.audit_signer,
                wall_unix_seconds(),
                self.cid,
                self.actor,
                "session_revoked",
                &self.detail,
            );
        }
    }
}

// `AtomicUsize` is guaranteed lock-free (async-signal-safe) on both 32-bit and 64-bit targets.
static SIGHUP_RELOAD_EPOCH: AtomicUsize = AtomicUsize::new(0);

#[cfg(unix)]
extern "C" fn handle_sighup(_sig: libc::c_int) {
    SIGHUP_RELOAD_EPOCH.fetch_add(1, Ordering::Release);
}

/// Install a POSIX `sigaction` (`SA_RESTART`) async-signal-safe `SIGHUP` handler on Unix.
#[inline(never)]
pub fn install_sighup_handler() {
    #[cfg(unix)]
    unsafe {
        let mut sa: libc::sigaction = core::mem::zeroed();
        sa.sa_sigaction = handle_sighup as *const () as usize;
        sa.sa_flags = libc::SA_RESTART;
        libc::sigemptyset(&mut sa.sa_mask);
        let _ = libc::sigaction(libc::SIGHUP, &sa, core::ptr::null_mut());
    }
}

/// Current monotonic `SIGHUP` reload epoch (used when initializing an `AuthStore`).
pub fn current_reload_epoch() -> u64 {
    SIGHUP_RELOAD_EPOCH.load(Ordering::Acquire) as u64
}

/// Trigger a reload request programmatically (used by tests & non-Unix callers).
pub fn request_auth_reload() {
    SIGHUP_RELOAD_EPOCH.fetch_add(1, Ordering::Release);
}

/// Reload `auth_path` and `ca_path` into `SharedAuthStore` atomically (fail-closed: keeps
/// previous keys intact if the edited file is unreadable, malformed, or empty) and flush the
/// dynamic `--authorized-keys-command` cache.
#[inline(never)]
pub fn reload_auth_store_now(store: &SharedAuthStore) -> Result<(usize, usize), String> {
    let (
        auth_path,
        ca_path,
        has_auth_cmd,
        allow_root_users,
        cur_auth,
        cur_sk,
        cur_users,
        cur_policies,
        cur_cas,
        cache,
    ) = {
        let g = store.read().map_err(|_| "auth store poisoned".to_owned())?;
        (
            g.auth_path.clone(),
            g.ca_path.clone(),
            g.auth_cmd.is_some(),
            g.allow_root_users,
            g.authorized_clients.clone(),
            g.authorized_sk_clients.clone(),
            g.key_users.clone(),
            g.key_policies.clone(),
            g.trusted_cas.clone(),
            g.auth_cmd_cache.clone(),
        )
    };
    let (new_auth, new_sk, new_users, new_policies) = match &auth_path {
        Some(p) => {
            let s = p.to_str().ok_or("non-UTF-8 auth path")?;
            let parsed = load_authorized_keys_with_users(s, allow_root_users)?;
            (
                parsed.ed_keys,
                parsed.sk_keys,
                parsed.key_users,
                parsed.key_policies,
            )
        }
        None => (cur_auth, cur_sk, cur_users, cur_policies),
    };
    let new_cas = match &ca_path {
        Some(p) => {
            let s = p.to_str().ok_or("non-UTF-8 ca path")?;
            load_authorized_keys_any(s)?
        }
        None => cur_cas,
    };
    if new_auth.is_empty() && new_sk.is_empty() && new_cas.is_empty() && !has_auth_cmd {
        return Err("refusing to reload empty authorization set".into());
    }
    let counts = (new_auth.len() + new_sk.len(), new_cas.len());
    let mut g = store
        .write()
        .map_err(|_| "auth store poisoned".to_owned())?;
    let mut target_epoch = current_reload_epoch();
    if target_epoch <= g.reloaded_epoch {
        target_epoch = (SIGHUP_RELOAD_EPOCH.fetch_add(1, Ordering::AcqRel) as u64).saturating_add(1);
    }
    g.authorized_clients = new_auth;
    g.authorized_sk_clients = new_sk;
    g.key_users = new_users;
    g.key_policies = new_policies;
    g.trusted_cas = new_cas;
    g.reloaded_epoch = target_epoch;
    drop(g);
    if let Ok(mut map) = cache.lock() {
        map.clear();
    }
    Ok(counts)
}

/// Poll whether `SIGHUP` fired since this store last reloaded, and if so, hot-reload atomically.
#[inline(never)]
pub fn poll_sighup_reload(store: &SharedAuthStore) -> Option<Result<(usize, usize), String>> {
    let target = current_reload_epoch();
    let seen = store.read().map(|g| g.reloaded_epoch).unwrap_or(target);
    if target == seen {
        return None;
    }
    let res = reload_auth_store_now(store);
    if res.is_err() {
        if let Ok(mut g) = store.write() {
            g.reloaded_epoch = target;
            if let Ok(mut map) = g.auth_cmd_cache.lock() {
                map.clear();
            }
        }
    }
    Some(res)
}

pub fn snapshot_auth(store: &SharedAuthStore) -> (Vec<[u8; 32]>, Vec<[u8; 32]>) {
    match store.read() {
        Ok(g) => (g.authorized_clients.clone(), g.trusted_cas.clone()),
        Err(_) => (Vec::new(), Vec::new()),
    }
}

pub fn snapshot_auth_full(
    store: &SharedAuthStore,
) -> (Vec<[u8; 32]>, Vec<SkAuthorizedKey>, Vec<[u8; 32]>) {
    let (a, sk, c, _) = snapshot_auth_full_with_epoch(store);
    (a, sk, c)
}

#[allow(clippy::type_complexity)]
pub fn snapshot_auth_full_with_epoch(
    store: &SharedAuthStore,
) -> (Vec<[u8; 32]>, Vec<SkAuthorizedKey>, Vec<[u8; 32]>, u64) {
    match store.read() {
        Ok(g) => (
            g.authorized_clients.clone(),
            g.authorized_sk_clients.clone(),
            g.trusted_cas.clone(),
            g.reloaded_epoch,
        ),
        Err(_) => (Vec::new(), Vec::new(), Vec::new(), current_reload_epoch()),
    }
}

#[allow(clippy::type_complexity)]
pub fn snapshot_auth_with_users(
    store: &SharedAuthStore,
) -> (
    Vec<[u8; 32]>,
    Vec<SkAuthorizedKey>,
    Vec<KeyUserBinding>,
    Vec<[u8; 32]>,
) {
    let (a, sk, ku, c, _) = snapshot_auth_with_users_and_epoch(store);
    (a, sk, ku, c)
}

#[allow(clippy::type_complexity)]
pub fn snapshot_auth_with_policies_and_epoch(
    store: &SharedAuthStore,
) -> (
    Vec<[u8; 32]>,
    Vec<SkAuthorizedKey>,
    Vec<KeyUserBinding>,
    Vec<KeyPolicyBinding>,
    Vec<[u8; 32]>,
    u64,
) {
    match store.read() {
        Ok(g) => (
            g.authorized_clients.clone(),
            g.authorized_sk_clients.clone(),
            g.key_users.clone(),
            g.key_policies.clone(),
            g.trusted_cas.clone(),
            g.reloaded_epoch,
        ),
        Err(_) => (
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            current_reload_epoch(),
        ),
    }
}

#[allow(clippy::type_complexity)]
pub fn snapshot_auth_with_users_and_epoch(
    store: &SharedAuthStore,
) -> (
    Vec<[u8; 32]>,
    Vec<SkAuthorizedKey>,
    Vec<KeyUserBinding>,
    Vec<[u8; 32]>,
    u64,
) {
    let (a, sk, ku, _, c, ep) = snapshot_auth_with_policies_and_epoch(store);
    (a, sk, ku, c, ep)
}

// ============================================================================
// 2. Tamper-Evident Persistent JSONL Audit Log & Strict Structural Verifier
// ============================================================================

#[inline]
fn json_escape_into(s: &str, out: &mut String) {
    crate::mote2_features::push_json_escaped(out, s);
}

fn skip_json_ws(b: &[u8], i: &mut usize) {
    while *i < b.len() && matches!(b[*i], b' ' | b'\t' | b'\r' | b'\n') {
        *i += 1;
    }
}

fn json_hex4(b: &[u8]) -> Option<u32> {
    let mut v = 0u32;
    for &c in b {
        let d = match c {
            b'0'..=b'9' => c - b'0',
            b'a'..=b'f' => c - b'a' + 10,
            b'A'..=b'F' => c - b'A' + 10,
            _ => return None,
        };
        v = (v << 4) | (d as u32);
    }
    Some(v)
}

#[cold]
#[inline(never)]
fn parse_json_str_at(src: &str, pos: &mut usize) -> Result<String, RtErr> {
    let b = src.as_bytes();
    if b.get(*pos) != Some(&b'"') {
        return Err(RtErr::Msg("expected JSON string"));
    }
    *pos += 1;
    let mut out = String::new();
    while *pos < b.len() {
        let start = *pos;
        while *pos < b.len() && b[*pos] >= 0x20 && b[*pos] != b'"' && b[*pos] != b'\\' {
            *pos += 1;
        }
        if *pos > start {
            out.push_str(&src[start..*pos]);
        }
        if *pos >= b.len() {
            break;
        }
        match b[*pos] {
            b'"' => {
                *pos += 1;
                return Ok(out);
            }
            b'\\' => {
                *pos += 1;
                if *pos >= b.len() {
                    return Err(RtErr::Msg("truncated JSON escape"));
                }
                let esc = b[*pos];
                *pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\u{0008}'),
                    b'f' => out.push('\u{000C}'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' if *pos + 4 <= b.len() => {
                        let v = json_hex4(&b[*pos..*pos + 4]).ok_or("bad \\u hex")?;
                        let c = char::from_u32(v).ok_or("bad unicode scalar")?;
                        out.push(c);
                        *pos += 4;
                    }
                    _ => return Err(RtErr::Msg("unsupported JSON escape")),
                }
            }
            _ => return Err(RtErr::Msg("unescaped control char in JSON string")),
        }
    }
    Err(RtErr::Msg("unterminated JSON string"))
}

fn parse_json_u64_at(b: &[u8], pos: &mut usize) -> Result<u64, RtErr> {
    let start = *pos;
    if start >= b.len() || !b[start].is_ascii_digit() {
        return Err(RtErr::Msg("expected JSON u64"));
    }
    if b[start] == b'0' && b.get(start + 1).is_some_and(u8::is_ascii_digit) {
        return Err(RtErr::Msg("leading zero in JSON integer"));
    }
    let mut val = 0u64;
    while *pos < b.len() && b[*pos].is_ascii_digit() {
        let d = (b[*pos] - b'0') as u64;
        val = val
            .checked_mul(10)
            .and_then(|v| v.checked_add(d))
            .ok_or("u64 overflow in JSON")?;
        *pos += 1;
    }
    Ok(val)
}

fn hex_decode_64(hex: &str) -> Result<[u8; 64], RtErr> {
    if hex.len() != 128 {
        return Err(RtErr::Msg("expected 128 hex chars for Ed25519 signature"));
    }
    let lo = hex_decode_32(&hex[..64]).map_err(|_| "invalid sig hex")?;
    let hi = hex_decode_32(&hex[64..]).map_err(|_| "invalid sig hex")?;
    let mut out = [0u8; 64];
    out[..32].copy_from_slice(&lo);
    out[32..].copy_from_slice(&hi);
    Ok(out)
}

struct ParsedAuditLine {
    seq: u64,
    ts_us: u64,
    cid: u64,
    actor: String,
    event_kind: String,
    detail: String,
    prev_hash: [u8; 32],
    entry_hash: [u8; 32],
    sig: [u8; 64],
}

/// Strictly parse a single JSONL audit object: rejects unknown keys, duplicate keys,
/// missing keys, non-integer numbers, and trailing garbage.
#[cold]
#[inline(never)]
fn parse_audit_json_line(line: &str) -> Result<ParsedAuditLine, RtErr> {
    let b = line.as_bytes();
    let mut pos = 0usize;
    skip_json_ws(b, &mut pos);
    if b.get(pos) != Some(&b'{') {
        return Err(RtErr::Msg("expected JSON object"));
    }
    pos += 1;
    skip_json_ws(b, &mut pos);

    let mut seen: u16 = 0;
    let mut nums = [0u64; 3];
    let mut strs = [String::new(), String::new(), String::new()];
    let mut hashes = [[0u8; 32]; 2];
    let mut sig = [0u8; 64];

    if b.get(pos) == Some(&b'}') {
        return Err(RtErr::Msg("empty audit JSON object"));
    }
    loop {
        let key = parse_json_str_at(line, &mut pos)?;
        skip_json_ws(b, &mut pos);
        if b.get(pos) != Some(&b':') {
            return Err(RtErr::Msg("expected ':' after JSON key"));
        }
        pos += 1;
        skip_json_ws(b, &mut pos);

        let idx: u8 = match key.as_str() {
            "seq" => 0,
            "ts_us" => 1,
            "cid" => 2,
            "actor" => 3,
            "event" => 4,
            "detail" => 5,
            "prev_hash" => 6,
            "entry_hash" => 7,
            "sig" => 8,
            _ => return Err(RtErr::Msg("unknown audit JSON field")),
        };
        let bit = 1u16 << idx;
        if (seen & bit) != 0 {
            return Err(RtErr::Msg("duplicate audit JSON field"));
        }
        seen |= bit;

        if idx < 3 {
            nums[idx as usize] = parse_json_u64_at(b, &mut pos)?;
        } else {
            let s = parse_json_str_at(line, &mut pos)?;
            if idx < 6 {
                strs[(idx - 3) as usize] = s;
            } else if idx < 8 {
                hashes[(idx - 6) as usize] = hex_decode_32(&s).map_err(|_| "bad audit hash")?;
            } else {
                sig = hex_decode_64(&s)?;
            }
        }

        skip_json_ws(b, &mut pos);
        match b.get(pos) {
            Some(&b',') => {
                pos += 1;
                skip_json_ws(b, &mut pos);
            }
            Some(&b'}') => {
                pos += 1;
                break;
            }
            _ => return Err(RtErr::Msg("expected ',' or '}' in audit JSON")),
        }
    }
    skip_json_ws(b, &mut pos);
    if pos != b.len() {
        return Err(RtErr::Msg("trailing bytes after audit JSON object"));
    }
    if seen != 0x1FF {
        return Err(RtErr::Msg("missing required audit JSON field"));
    }
    let [actor, event_kind, detail] = strs;
    Ok(ParsedAuditLine {
        seq: nums[0],
        ts_us: nums[1],
        cid: nums[2],
        actor,
        event_kind,
        detail,
        prev_hash: hashes[0],
        entry_hash: hashes[1],
        sig,
    })
}

#[cold]
#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn format_audit_line_jsonl(
    seq: u64,
    ts_us: u64,
    cid: u64,
    actor: &str,
    event_kind: &str,
    detail: &str,
    prev_hash: &[u8; 32],
    entry_hash: &[u8; 32],
    sig: &[u8; 64],
) -> String {
    let mut s = String::with_capacity(320 + detail.len());
    s.push_str("{\"seq\":");
    push_u64_str(&mut s, seq);
    s.push_str(",\"ts_us\":");
    push_u64_str(&mut s, ts_us);
    s.push_str(",\"cid\":");
    push_u64_str(&mut s, cid);
    s.push_str(",\"actor\":");
    json_escape_into(actor, &mut s);
    s.push_str(",\"event\":");
    json_escape_into(event_kind, &mut s);
    s.push_str(",\"detail\":");
    json_escape_into(detail, &mut s);
    s.push_str(",\"prev_hash\":\"");
    hex_encode_into(prev_hash, &mut s);
    s.push_str("\",\"entry_hash\":\"");
    hex_encode_into(entry_hash, &mut s);
    s.push_str("\",\"sig\":\"");
    hex_encode_into(sig, &mut s);
    s.push_str("\"}\n");
    s
}

#[cold]
#[inline(never)]
fn verify_audit_jsonl_stream(
    content: &str,
    server_pub: Option<&[u8; 32]>,
) -> Result<(u64, [u8; 32]), RtErr> {
    let mut expected_prev = [0u8; 32];
    let mut count = 0u64;
    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let e = parse_audit_json_line(line)?;
        let expected_seq = count
            .checked_add(1)
            .ok_or("audit log sequence overflow")?;
        if e.seq != expected_seq
            || e.actor.len() > u16::MAX as usize
            || e.event_kind.len() > u16::MAX as usize
            || e.detail.len() > u16::MAX as usize
            || !ct_eq_32(&e.prev_hash, &expected_prev)
        {
            return Err(RtErr::Msg("audit log hash chain mismatch"));
        }
        let h = compute_audit_hash(
            &e.prev_hash,
            e.seq,
            e.ts_us,
            e.cid,
            &e.actor,
            &e.event_kind,
            &e.detail,
        );
        if !ct_eq_32(&h, &e.entry_hash) {
            return Err(RtErr::Msg("audit log entry hash mismatch"));
        }
        if let Some(pub_k) = server_pub {
            if !verify_ed25519(pub_k, &h, &e.sig) {
                return Err(RtErr::Msg("audit log Ed25519 signature invalid"));
            }
        }
        expected_prev = h;
        count = expected_seq;
    }
    Ok((count, expected_prev))
}

struct PersistentAuditState {
    seq: u64,
    head_hash: [u8; 32],
    file: File,
    need_leading_nl: bool,
}

enum PersistentAuditBackend {
    Local(Mutex<PersistentAuditState>),
    Broker {
        client: ExecBrokerClient,
        disabled: AtomicBool,
    },
}

/// Thread-safe append-only signed JSONL audit logger that resumes existing hash chains across restarts.
/// In `--privsep` worker mode, routes structured records over `MAU1` to the Monitor-owned log.
pub struct PersistentAuditLog {
    backend: PersistentAuditBackend,
}

impl PersistentAuditLog {
    /// Create a `--privsep` worker audit handle that routes structured audit events over `MAU1`
    /// to the Monitor-owned `PersistentAuditLog` (worker never opens `audit.jsonl`).
    #[inline(never)]
    pub fn from_broker(broker: ExecBrokerClient) -> Self {
        Self {
            backend: PersistentAuditBackend::Broker {
                client: broker,
                disabled: AtomicBool::new(false),
            },
        }
    }

    /// Open or create a persistent JSONL audit log without truncating existing entries,
    /// validating and resuming any existing hash chain.
    #[inline(never)]
    pub fn open(path: &Path) -> Result<Self, String> {
        Self::open_inner(path, None).map_err(fmt_rt_err)
    }

    /// Open or create a persistent JSONL audit log without truncating, verifying both
    /// the hash chain AND every existing Ed25519 signature against `server_pub` fail-closed.
    #[inline(never)]
    pub fn open_verified(path: &Path, server_pub: &[u8; 32]) -> Result<Self, String> {
        Self::open_inner(path, Some(server_pub)).map_err(fmt_rt_err)
    }

    fn open_inner(path: &Path, server_pub: Option<&[u8; 32]>) -> Result<Self, RtErr> {
        let mut opts = OpenOptions::new();
        opts.read(true).create(true).append(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        }
        let mut file = opts
            .open(path)
            .map_err(|e| RtErr::Io("open audit log", e))?;
        let mut raw = Vec::new();
        let mut buf = [0u8; 8192];
        file.seek(SeekFrom::Start(0))
            .map_err(|e| RtErr::Io("seek audit log", e))?;
        loop {
            match file.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    if raw.len().saturating_add(n) > MAX_AUDIT_LOG_BYTES {
                        return Err(RtErr::Msg("existing audit log exceeds 64 MiB limit"));
                    }
                    raw.extend_from_slice(&buf[..n]);
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(RtErr::Io("read audit log", e)),
            }
        }
        let need_leading_nl = !raw.is_empty() && raw[raw.len() - 1] != b'\n';
        let (seq, head_hash) = if raw.is_empty() {
            (0u64, [0u8; 32])
        } else {
            let content =
                core::str::from_utf8(&raw).map_err(|_| "existing audit log is not valid UTF-8")?;
            verify_audit_jsonl_stream(content, server_pub)?
        };
        Ok(Self {
            backend: PersistentAuditBackend::Local(Mutex::new(PersistentAuditState {
                seq,
                head_hash,
                file,
                need_leading_nl,
            })),
        })
    }

    #[inline(never)]
    pub fn record(
        &self,
        server_id: &IdentityKey,
        ts_us: u64,
        cid: u64,
        actor: &str,
        event_kind: &str,
        detail: &str,
    ) {
        let _ = self.record_checked(server_id, ts_us, cid, actor, event_kind, detail);
    }

    /// Append a tamper-evident Ed25519 hash-chained audit entry signed with `server_id`,
    /// returning `Err` if serialization, signing, or disk write/flush fails.
    #[inline(never)]
    pub(crate) fn record_checked(
        &self,
        server_id: &IdentityKey,
        ts_us: u64,
        cid: u64,
        actor: &str,
        event_kind: &str,
        detail: &str,
    ) -> Result<(), String> {
        match self.backend {
            PersistentAuditBackend::Local(ref inner) => {
                Self::record_local_with_sign_fn(inner, ts_us, cid, actor, event_kind, detail, |h| {
                    Ok(server_id.sign(h))
                })
            }
            PersistentAuditBackend::Broker { ref client, .. } => {
                client.append_audit_event(ts_us, cid, actor, event_kind, detail)
            }
        }
    }

    /// Append a tamper-evident Ed25519 hash-chained audit entry.
    /// In local/sandbox mode, signs directly via `HostSigner::Local`; in `--privsep` worker mode,
    /// delegates structured event fields over `MAU1` so the Monitor owns `(seq, prev_hash)` and
    /// the append-only file FD.
    #[inline(never)]
    pub fn record_with_signer(
        &self,
        signer: &HostSigner,
        ts_us: u64,
        cid: u64,
        actor: &str,
        event_kind: &str,
        detail: &str,
    ) {
        match self.backend {
            PersistentAuditBackend::Local(ref inner) => {
                let _ = Self::record_local_with_sign_fn(
                    inner,
                    ts_us,
                    cid,
                    actor,
                    event_kind,
                    detail,
                    |h| signer.sign_audit_entry(h),
                );
            }
            PersistentAuditBackend::Broker {
                ref client,
                ref disabled,
            } => {
                if !disabled.load(Ordering::Acquire)
                    && matches!(
                        client.append_audit_event_checked(ts_us, cid, actor, event_kind, detail),
                        Ok(false)
                    )
                {
                    disabled.store(true, Ordering::Release);
                }
            }
        }
    }

    #[inline(never)]
    fn record_local_with_sign_fn<F>(
        inner: &Mutex<PersistentAuditState>,
        ts_us: u64,
        cid: u64,
        actor: &str,
        event_kind: &str,
        detail: &str,
        sign_fn: F,
    ) -> Result<(), String>
    where
        F: FnOnce(&[u8; 32]) -> Result<[u8; 64], String>,
    {
        let mut st = inner
            .lock()
            .map_err(|_| "audit log mutex poisoned".to_owned())?;
        let next_seq = st
            .seq
            .checked_add(1)
            .ok_or_else(|| "audit log sequence overflow".to_owned())?;
        let a = truncate_utf8(actor, u16::MAX as usize);
        let e = truncate_utf8(event_kind, u16::MAX as usize);
        let d = truncate_utf8(detail, u16::MAX as usize);
        let prev = st.head_hash;
        let entry_hash = compute_audit_hash(&prev, next_seq, ts_us, cid, a, e, d);
        let sig = sign_fn(&entry_hash)?;
        let line = format_audit_line_jsonl(next_seq, ts_us, cid, a, e, d, &prev, &entry_hash, &sig);
        if st.need_leading_nl {
            st.file
                .write_all(b"\n")
                .map_err(|err| format!("write audit log: {err}"))?;
        }
        st.file
            .write_all(line.as_bytes())
            .map_err(|err| format!("write audit log: {err}"))?;
        st.file
            .flush()
            .map_err(|err| format!("flush audit log: {err}"))?;
        st.need_leading_nl = false;
        st.seq = next_seq;
        st.head_hash = entry_hash;
        Ok(())
    }
}

/// Parse and cryptographically verify an entire hash-chained JSONL audit log file.
#[inline(never)]
pub fn verify_audit_jsonl(content: &str, server_pub: &[u8; 32]) -> Result<usize, String> {
    let (count, _) =
        verify_audit_jsonl_stream(content, Some(server_pub)).map_err(fmt_rt_err)?;
    usize::try_from(count).map_err(|_| "audit entry count overflow".to_owned())
}

// ============================================================================
// 3. Zero-Amplification Stateless TOFU Host-Key Probe (`PKT_V2_PUBKEY_PROBE = 0x13`)
// ============================================================================

/// Probe a Mote server over TCP to obtain its Ed25519 host public key for interactive TOFU.
#[inline(never)]
pub fn probe_server_pub_tcp(target_spec: &str, default_port: u16) -> Result<[u8; 32], String> {
    probe_server_pub_tcp_inner(target_spec, default_port).map_err(fmt_rt_err)
}

#[cold]
#[inline(never)]
fn probe_server_pub_tcp_inner(target_spec: &str, default_port: u16) -> Result<[u8; 32], RtErr> {
    let pt = parse_target_spec(target_spec, default_port)?;
    let addr = resolve_host_addr(&pt.host, pt.port)?;
    let timeout = client_connect_timeout();
    let start = Instant::now();
    let mut conn = TcpStream::connect_timeout(&addr, timeout)
        .map_err(|e| RtErr::Io("tofu tcp connect", e))?;
    let rem = timeout.saturating_sub(start.elapsed());
    if rem.is_zero() {
        return Err(RtErr::Msg("tofu tcp probe timeout"));
    }
    let io_timeout = rem.min(Duration::from_secs(5));
    let _ = conn.set_read_timeout(Some(io_timeout));
    let _ = conn.set_write_timeout(Some(io_timeout));
    write_tcp_frame(&mut conn, &[PKT_V2_PUBKEY_PROBE, PROTO_V2])?;
    let _ = conn.flush();

    let mut tb = TcpFrameBuffer::new();
    let mut rx = [0u8; 256];
    for _ in 0..8 {
        let left = timeout.saturating_sub(start.elapsed());
        if left.is_zero() {
            return Err(RtErr::Msg("tofu tcp probe timeout"));
        }
        let _ = conn.set_read_timeout(Some(left.min(Duration::from_secs(5))));
        let n = conn
            .read(&mut rx)
            .map_err(|e| RtErr::Io("tofu tcp recv", e))?;
        if n == 0 {
            break;
        }
        if let Some(p) = tb.push_and_drain(&rx[..n])?.into_iter().next() {
            if p.len() == 34 && p[0] == PKT_V2_PUBKEY_PROBE && p[1] == PROTO_V2 {
                let mut pub_k = [0u8; 32];
                pub_k.copy_from_slice(&p[2..34]);
                return Ok(pub_k);
            }
            return Err(RtErr::Msg("invalid TOFU probe response"));
        }
    }
    Err(RtErr::Msg("server closed before TOFU probe response"))
}

/// Probe a Mote server over UDP to obtain its Ed25519 host public key for interactive TOFU.
/// Sends a 34-byte zero-padded probe matching the 34-byte reply (1.0x, zero UDP amplification).
#[inline(never)]
pub fn probe_server_pub_udp(target_spec: &str, default_port: u16) -> Result<[u8; 32], String> {
    probe_server_pub_udp_inner(target_spec, default_port).map_err(fmt_rt_err)
}

fn probe_server_pub_udp_inner(target_spec: &str, default_port: u16) -> Result<[u8; 32], RtErr> {
    let pt = parse_target_spec(target_spec, default_port)?;
    let addr = resolve_host_addr(&pt.host, pt.port)?;
    let bind: SocketAddr = match addr {
        SocketAddr::V4(_) => SocketAddr::from(([0u8; 4], 0)),
        SocketAddr::V6(_) => SocketAddr::from(([0u16; 8], 0)),
    };
    let sock = UdpSocket::bind(bind).map_err(|e| RtErr::Io("tofu udp bind", e))?;
    let _ = sock.set_read_timeout(Some(Duration::from_millis(600)));
    let mut req = [0u8; UDP_PUBKEY_PROBE_LEN];
    req[0] = PKT_V2_PUBKEY_PROBE;
    req[1] = PROTO_V2;
    let mut rx = [0u8; 128];
    for _ in 0..3 {
        sock.send_to(&req, addr)
            .map_err(|e| RtErr::Io("tofu udp send", e))?;
        match sock.recv_from(&mut rx) {
            Ok((34, src))
                if src == addr && rx[0] == PKT_V2_PUBKEY_PROBE && rx[1] == PROTO_V2 =>
            {
                let mut pub_k = [0u8; 32];
                pub_k.copy_from_slice(&rx[2..34]);
                return Ok(pub_k);
            }
            Ok(_) => continue,
            Err(e) if is_would_block(&e) => continue,
            Err(e) => return Err(RtErr::Io("tofu udp recv", e)),
        }
    }
    Err(RtErr::Msg("UDP TOFU probe timed out"))
}

fn read_small_confirm_line(r: &mut dyn Read) -> String {
    let mut buf = [0u8; 32];
    let mut len = 0usize;
    let mut b = [0u8; 1];
    loop {
        match r.read(&mut b) {
            Ok(0) => break,
            Ok(_) => {
                if b[0] == b'\n' {
                    break;
                }
                if len < buf.len() {
                    buf[len] = b[0];
                    len += 1;
                }
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
    String::from_utf8_lossy(&buf[..len]).into_owned()
}

/// Interactive TOFU confirmation prompt displaying the OpenSSH `SHA256:` fingerprint and
/// persisting the newly trusted host key to `known_hosts` on explicit user confirmation.
/// Never bypasses an existing `known_hosts` key mismatch or `@revoked` entry.
#[cold]
#[inline(never)]
pub fn tofu_confirm_and_save(
    kh_path: &Path,
    host: &str,
    port: u16,
    pub_key: &[u8; 32],
    auto_accept: bool,
) -> Result<(), String> {
    tofu_confirm_and_save_ports(kh_path, host, &[port], pub_key, auto_accept)
}

/// Interactive TOFU confirmation prompt that atomically commits one or more ports for `host`.
#[cold]
#[inline(never)]
pub fn tofu_confirm_and_save_ports(
    kh_path: &Path,
    host: &str,
    ports: &[u16],
    pub_key: &[u8; 32],
    auto_accept: bool,
) -> Result<(), String> {
    let existing = crate::openssh_compat::read_known_hosts_strict(kh_path)?;
    let mut to_add: Vec<u16> = Vec::with_capacity(ports.len());
    for &p in ports {
        match crate::openssh_compat::verify_known_hosts_unique(&existing, host, p, pub_key) {
            Ok(()) => {}
            Err(OpenSshError::UnknownHostKey) => {
                if !to_add.contains(&p) {
                    to_add.push(p);
                }
            }
            Err(e) => return Err(e.to_string()),
        }
    }
    if to_add.is_empty() {
        return Ok(());
    }
    let display_port = to_add[0];

    let fp = format_openssh_fingerprint_sha256(pub_key);
    let t = crate::cli_ui::Theme::stderr();
    if !auto_accept {
        if client_batch_mode() {
            return Err(
                "refusing interactive TOFU prompt in batch mode (pin host key in known_hosts, pass --server-pub, or use -o StrictHostKeyChecking=accept-new)".into(),
            );
        }
        if client_stdin_null() || !io::stdin().is_terminal() {
            return Err(
                "cannot prompt for TOFU host-key confirmation without an interactive TTY (pin host key in known_hosts, pass --server-pub, or use -o StrictHostKeyChecking=accept-new)".into(),
            );
        }
        eprintln!(
            "{y}!{r} {b}Verify new host '{host}' (port {display_port}){r}",
            y = t.yellow(),
            b = t.bold(),
            r = t.reset(),
        );
        eprintln!("{}", crate::cli_ui::render_key_identicon(pub_key, t));
        eprintln!(
            "  {d}Suite:{r}       ML-KEM-768 + X25519 / Ed25519\n  \
             {d}Fingerprint:{r} {c}{fp}{r}",
            d = t.dim(),
            c = t.cyan(),
            r = t.reset(),
        );
        eprint!(
            "  {b}Trust this host and save to known_hosts? [y/N]:{r} ",
            b = t.bold(),
            r = t.reset(),
        );
        let _ = io::stderr().flush();
        let ans = {
            #[cfg(unix)]
            {
                if let Ok(mut tty) = File::open("/dev/tty") {
                    read_small_confirm_line(&mut tty)
                } else {
                    let mut stdin = io::stdin().lock();
                    read_small_confirm_line(&mut stdin)
                }
            }
            #[cfg(not(unix))]
            {
                let mut stdin = io::stdin().lock();
                read_small_confirm_line(&mut stdin)
            }
        };
        let t_ans = ans.trim().to_ascii_lowercase();
        if t_ans != "yes" && t_ans != "y" {
            return Err("host key verification rejected by user".into());
        }
    }
    // Pass ALL requested ports so append_known_hosts_ed25519_atomic revalidates every port
    // (including already-pinned ports) under the file lock before committing, closing TOCTOU.
    crate::openssh_compat::append_known_hosts_ed25519_atomic(kh_path, host, ports, pub_key)?;
    if !client_quiet_mode() {
        eprintln!(
            "{g}✓{r} Permanently pinned '{host}' (ED25519 {fp}) to known_hosts.",
            g = t.green(),
            r = t.reset(),
        );
    }
    Ok(())
}

// ============================================================================
// 4. Safe Recursive Directory Archive (`MOTEDIR1`) for `mote cp -r`
// ============================================================================

pub const ARCHIVE_MAGIC: &[u8; 8] = b"MOTEDIR1";
pub const MAX_ARCHIVE_ENTRIES: usize = 10_000;
/// Streaming `mote cp -r` entry cap (1,000,000 entries; O(1) data RAM via 16 KiB streaming).
pub const MAX_STREAM_ARCHIVE_ENTRIES: usize = 1_000_000;
const MAX_ARCHIVE_DEPTH: usize = 64;
const ARCHIVE_KIND_END: u8 = 0;
const ARCHIVE_KIND_DIR: u8 = 1;
const ARCHIVE_KIND_FILE: u8 = 2;
const ARCHIVE_KIND_IMPLICIT_DIR: u8 = 3;

/// Strict fail-closed relative path validator for `MOTEDIR1` archives.
/// Rejects absolute paths, drive letters, backslashes, NUL bytes, empty segments, `.`, `..`,
/// and nesting deeper than 64 components.
#[inline(never)]
pub fn validate_archive_rel_path(rel: &str) -> Result<(), String> {
    validate_archive_rel_path_rt(rel).map_err(fmt_rt_err)
}

fn validate_archive_rel_path_rt(rel: &str) -> Result<(), RtErr> {
    if rel.is_empty() || rel.len() > 512 {
        return Err(RtErr::Msg("invalid archive relative path length"));
    }
    if rel.starts_with('/')
        || rel.ends_with('/')
        || rel.bytes().any(|b| b == 0 || b == b'\\')
    {
        return Err(RtErr::Msg("unsafe archive path characters"));
    }
    let bytes = rel.as_bytes();
    if bytes.len() >= 2 && bytes[1] == b':' {
        return Err(RtErr::Msg("drive-letter archive path rejected"));
    }
    let mut depth = 0usize;
    for comp in rel.split('/') {
        depth += 1;
        if depth > MAX_ARCHIVE_DEPTH {
            return Err(RtErr::Msg("directory nesting exceeds 64 levels"));
        }
        if comp.is_empty()
            || comp == "."
            || comp == ".."
            || (comp.len() >= 2
                && comp.as_bytes()[0].is_ascii_alphabetic()
                && comp.as_bytes()[1] == b':')
        {
            return Err(RtErr::Msg("path traversal component rejected"));
        }
    }
    Ok(())
}

/// Compact shellsort on UTF-8 entry names (avoids `core::slice::sort` & `Path::cmp` bloat).
fn sort_strings(v: &mut [String]) {
    let mut gap = v.len() / 2;
    while gap > 0 {
        for i in gap..v.len() {
            let mut j = i;
            while j >= gap && v[j - gap].as_bytes() > v[j].as_bytes() {
                v.swap(j - gap, j);
                j -= gap;
            }
        }
        gap /= 2;
    }
}

fn sort_archive_entries(v: &mut [(&str, u8)]) {
    let mut gap = v.len() / 2;
    while gap > 0 {
        for i in gap..v.len() {
            let x = v[i];
            let mut j = i;
            while j >= gap && v[j - gap].0.as_bytes() > x.0.as_bytes() {
                v[j] = v[j - gap];
                j -= gap;
            }
            v[j] = x;
        }
        gap /= 2;
    }
}

#[cold]
#[inline(never)]
fn read_file_nofollow_bounded(path: &Path, max_bytes: usize) -> Result<Vec<u8>, RtErr> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let mut f = opts.open(path).map_err(|e| RtErr::Io("open file", e))?;
    let fmeta = f.metadata().map_err(|e| RtErr::Io("fstat file", e))?;
    if !fmeta.is_file() {
        return Err(RtErr::Msg("refusing to archive non-regular file"));
    }
    if fmeta.len() > max_bytes as u64 {
        return Err(RtErr::Msg("archive exceeds 256 MiB limit"));
    }
    let mut data = Vec::with_capacity((fmeta.len() as usize).min(65_536));
    let mut chunk = [0u8; 16_384];
    loop {
        match f.read(&mut chunk) {
            Ok(0) => return Ok(data),
            Ok(n) => {
                if data.len().saturating_add(n) > max_bytes {
                    return Err(RtErr::Msg("archive exceeds 256 MiB limit"));
                }
                data.extend_from_slice(&chunk[..n]);
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(RtErr::Io("read file", e)),
        }
    }
}

fn push_archive_entry_hdr(out: &mut Vec<u8>, kind: u8, rel: &[u8], mode: u32) {
    out.push(kind);
    out.extend_from_slice(&(rel.len() as u16).to_le_bytes());
    out.extend_from_slice(rel);
    out.extend_from_slice(&mode.to_le_bytes());
}

#[cold]
#[inline(never)]
fn pack_dir_walk(
    dir_path: &Path,
    rel_buf: &mut String,
    depth: usize,
    out: &mut Vec<u8>,
    entries: &mut usize,
) -> Result<(), RtErr> {
    if depth >= MAX_ARCHIVE_DEPTH {
        return Err(RtErr::Msg("directory nesting exceeds 64 levels"));
    }
    let dmeta = fs::symlink_metadata(dir_path).map_err(|e| RtErr::Io("lstat dir", e))?;
    if dmeta.file_type().is_symlink() || !dmeta.is_dir() {
        return Err(RtErr::Msg("refusing to archive symlink"));
    }
    let mut names: Vec<String> = Vec::new();
    for ent in fs::read_dir(dir_path).map_err(|e| RtErr::Io("read_dir", e))? {
        let ent = ent.map_err(|e| RtErr::Io("read_dir entry", e))?;
        let fname = ent
            .file_name()
            .into_string()
            .map_err(|_| "non-UTF-8 file name in directory")?;
        names.push(fname);
    }
    sort_strings(&mut names);

    let prev_len = rel_buf.len();
    for name in names {
        if *entries >= MAX_ARCHIVE_ENTRIES {
            return Err(RtErr::Msg("directory exceeds 10,000 archive entries"));
        }
        let child = dir_path.join(&name);
        let meta = fs::symlink_metadata(&child).map_err(|e| RtErr::Io("lstat", e))?;
        if meta.file_type().is_symlink() {
            return Err(RtErr::Msg("refusing to archive symlink"));
        }
        rel_buf.truncate(prev_len);
        if prev_len > 0 {
            rel_buf.push('/');
        }
        rel_buf.push_str(&name);
        validate_archive_rel_path_rt(rel_buf)?;

        #[cfg(unix)]
        let mode: u32 = {
            use std::os::unix::fs::PermissionsExt;
            meta.permissions().mode() & 0o777
        };
        #[cfg(not(unix))]
        let mode: u32 = if meta.is_dir() { 0o755 } else { 0o644 };

        let rb = rel_buf.as_bytes();
        if meta.is_dir() {
            *entries += 1;
            let need = 1 + 2 + rb.len() + 4;
            if (out.len() as u64).saturating_add(need as u64) >= MAX_CP_ARCHIVE_BYTES {
                return Err(RtErr::Msg("archive exceeds 256 MiB limit"));
            }
            push_archive_entry_hdr(out, ARCHIVE_KIND_DIR, rb, mode);
            pack_dir_walk(&child, rel_buf, depth + 1, out, entries)?;
        } else if meta.is_file() {
            *entries += 1;
            let hdr_need = 1 + 2 + rb.len() + 4 + 8 + 1;
            let rem = MAX_CP_ARCHIVE_BYTES
                .checked_sub(out.len() as u64)
                .and_then(|r| r.checked_sub(hdr_need as u64))
                .ok_or("archive exceeds 256 MiB limit")?;
            let max_file = usize::try_from(rem).unwrap_or(usize::MAX);
            if meta.len() > rem {
                return Err(RtErr::Msg("archive exceeds 256 MiB limit"));
            }
            let data = read_file_nofollow_bounded(&child, max_file)?;
            push_archive_entry_hdr(out, ARCHIVE_KIND_FILE, rb, mode);
            out.extend_from_slice(&(data.len() as u64).to_le_bytes());
            out.extend_from_slice(&data);
        } else {
            return Err(RtErr::Msg("refusing to archive special file"));
        }
    }
    rel_buf.truncate(prev_len);
    Ok(())
}

/// Pack a local directory tree into a deterministic, traversal-safe `MOTEDIR1` archive.
#[inline(never)]
pub fn pack_dir_archive(src_dir: &Path) -> Result<Vec<u8>, String> {
    pack_dir_archive_inner(src_dir).map_err(fmt_rt_err)
}

fn pack_dir_archive_inner(src_dir: &Path) -> Result<Vec<u8>, RtErr> {
    let meta = fs::symlink_metadata(src_dir).map_err(|e| RtErr::Io("stat src_dir", e))?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(RtErr::Msg(
            "cp -r source must be a real directory (not a symlink)",
        ));
    }
    let mut out = Vec::with_capacity(4096);
    out.extend_from_slice(ARCHIVE_MAGIC);
    let mut entries = 0usize;
    let mut rel_buf = String::with_capacity(128);
    pack_dir_walk(src_dir, &mut rel_buf, 0, &mut out, &mut entries)?;
    out.push(ARCHIVE_KIND_END);
    Ok(out)
}

/// Ensure each directory component along `rel` under `base` exists as a real (non-symlink) directory.
#[cold]
#[inline(never)]
fn ensure_safe_dir_components(base: &Path, rel: &str) -> Result<PathBuf, RtErr> {
    let mut cur = base.to_path_buf();
    if rel.is_empty() {
        return Ok(cur);
    }
    for comp in rel.split('/') {
        cur.push(comp);
        match fs::symlink_metadata(&cur) {
            Ok(m) => {
                if m.file_type().is_symlink() {
                    return Err(RtErr::Msg("refusing to unpack through symlink"));
                }
                if !m.is_dir() {
                    return Err(RtErr::Msg("archive path conflicts with existing file"));
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                fs::create_dir(&cur).map_err(|e| RtErr::Io("mkdir", e))?;
            }
            Err(e) => return Err(RtErr::Io("lstat", e)),
        }
    }
    Ok(cur)
}

#[cfg(unix)]
fn set_dir_mode_nofollow(path: &Path, mode: u32) {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    if let Ok(d) = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(path)
    {
        let _ = d.set_permissions(fs::Permissions::from_mode(mode));
    }
}

/// Validate destination directory path before receiving or unpacking a `MOTEDIR1` archive.
pub(crate) fn check_unpack_dst_dir(dst_dir: &Path) -> Result<(), RtErr> {
    if let Ok(m) = fs::symlink_metadata(dst_dir) {
        if m.file_type().is_symlink() || !m.is_dir() {
            return Err(RtErr::Msg(
                "cp -r destination must be a directory (not a symlink or file)",
            ));
        }
    }
    Ok(())
}

/// Unpack a `MOTEDIR1` archive safely into `dst_dir`, rejecting traversal, symlinks,
/// conflicting/duplicate entries, and overflows fail-closed BEFORE touching disk.
#[cold]
#[inline(never)]
pub fn unpack_dir_archive(bytes: &[u8], dst_dir: &Path) -> Result<usize, String> {
    unpack_dir_archive_inner(bytes, dst_dir).map_err(fmt_rt_err)
}

#[cold]
#[inline(never)]
fn unpack_dir_archive_inner(bytes: &[u8], dst_dir: &Path) -> Result<usize, RtErr> {
    if bytes.len() < 9 || &bytes[..8] != ARCHIVE_MAGIC {
        return Err(RtErr::Msg("invalid MOTEDIR1 archive header"));
    }
    if bytes.len() as u64 > MAX_CP_ARCHIVE_BYTES {
        return Err(RtErr::Msg("archive exceeds 256 MiB limit"));
    }

    // Pass 1: validate entire archive structure, bounds, depth & conflicts BEFORE touching disk.
    let mut pos = 8usize;
    let mut seen: Vec<(&str, u8)> = Vec::new();
    let mut saw_end = false;
    while pos < bytes.len() {
        let kind = bytes[pos];
        pos += 1;
        if kind == ARCHIVE_KIND_END {
            if pos != bytes.len() {
                return Err(RtErr::Msg("trailing bytes after MOTEDIR1 terminator"));
            }
            saw_end = true;
            break;
        }
        if seen.len() >= MAX_ARCHIVE_ENTRIES {
            return Err(RtErr::Msg("archive exceeds 10,000 entries"));
        }
        if pos + 2 > bytes.len() {
            return Err(RtErr::Msg("truncated archive path length"));
        }
        let plen = u16::from_le_bytes(bytes[pos..pos + 2].try_into().unwrap()) as usize;
        pos += 2;
        if pos.checked_add(plen).and_then(|p| p.checked_add(4)).is_none_or(|e| e > bytes.len()) {
            return Err(RtErr::Msg("truncated archive entry header"));
        }
        let rel = core::str::from_utf8(&bytes[pos..pos + plen])
            .map_err(|_| "non-UTF-8 archive path")?;
        validate_archive_rel_path_rt(rel)?;
        pos += plen + 4; // skip mode
        match kind {
            ARCHIVE_KIND_DIR => {}
            ARCHIVE_KIND_FILE => {
                if pos + 8 > bytes.len() {
                    return Err(RtErr::Msg("truncated archive file length"));
                }
                let dlen_u64 = u64::from_le_bytes(bytes[pos..pos + 8].try_into().unwrap());
                pos += 8;
                if dlen_u64 > MAX_CP_ARCHIVE_BYTES {
                    return Err(RtErr::Msg("archive file exceeds 256 MiB limit"));
                }
                let dlen = usize::try_from(dlen_u64)
                    .map_err(|_| "archive file length exceeds addressable memory")?;
                if pos.checked_add(dlen).is_none_or(|e| e > bytes.len()) {
                    return Err(RtErr::Msg("truncated archive file payload"));
                }
                pos += dlen;
            }
            _ => return Err(RtErr::Msg("unknown MOTEDIR1 entry kind")),
        }
        seen.push((rel, kind));
    }
    if !saw_end {
        return Err(RtErr::Msg("missing MOTEDIR1 terminator"));
    }

    // Reject duplicate paths and file-as-ancestor-directory conflicts.
    sort_archive_entries(&mut seen);
    for w in seen.windows(2) {
        if w[0].0 == w[1].0 {
            return Err(RtErr::Msg("duplicate or conflicting archive entry path"));
        }
    }
    for &(rel, _) in &seen {
        for (slash_idx, ch) in rel.bytes().enumerate() {
            if ch == b'/' {
                let prefix = &rel[..slash_idx];
                if let Ok(idx) = seen.binary_search_by_key(&prefix, |&(p, _)| p) {
                    if seen[idx].1 == ARCHIVE_KIND_FILE {
                        return Err(RtErr::Msg("conflicting file and directory path in archive"));
                    }
                }
            }
        }
    }

    // Now safe to inspect/create destination root directory.
    check_unpack_dst_dir(dst_dir)?;
    if !dst_dir.exists() {
        create_dir_all_mode(dst_dir, 0o755).map_err(|e| RtErr::Io("create_dir_all", e))?;
    }

    // Pass 2: extract validated entries safely without following symlinks.
    let mut pos = 8usize;
    let mut extracted = 0usize;
    while pos < bytes.len() {
        let kind = bytes[pos];
        pos += 1;
        if kind == ARCHIVE_KIND_END {
            break;
        }
        let plen = u16::from_le_bytes(bytes[pos..pos + 2].try_into().unwrap()) as usize;
        pos += 2;
        let rel = core::str::from_utf8(&bytes[pos..pos + plen]).unwrap();
        pos += plen;
        let mode = u32::from_le_bytes(bytes[pos..pos + 4].try_into().unwrap()) & 0o777;
        pos += 4;

        match kind {
            ARCHIVE_KIND_DIR => {
                let target = ensure_safe_dir_components(dst_dir, rel)?;
                #[cfg(unix)]
                set_dir_mode_nofollow(&target, mode | 0o700);
                #[cfg(not(unix))]
                let _ = (target, mode);
                extracted += 1;
            }
            ARCHIVE_KIND_FILE => {
                let dlen = u64::from_le_bytes(bytes[pos..pos + 8].try_into().unwrap()) as usize;
                pos += 8;
                let payload = &bytes[pos..pos + dlen];
                pos += dlen;
                let (parent_rel, fname) = match rel.rsplit_once('/') {
                    Some((p, n)) => (p, n),
                    None => ("", rel),
                };
                let parent_dir = ensure_safe_dir_components(dst_dir, parent_rel)?;
                let target = parent_dir.join(fname);
                if let Ok(m) = fs::symlink_metadata(&target) {
                    if m.file_type().is_symlink() {
                        return Err(RtErr::Msg("refusing to unpack through symlink"));
                    }
                    if m.is_dir() {
                        return Err(RtErr::Msg("archive file conflicts with existing directory"));
                    }
                }
                let mut opts = OpenOptions::new();
                opts.write(true).create(true).truncate(true);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::OpenOptionsExt;
                    opts.mode(mode).custom_flags(libc::O_NOFOLLOW);
                }
                let mut f = opts.open(&target).map_err(|e| RtErr::Io("open file", e))?;
                if !f
                    .metadata()
                    .map_err(|e| RtErr::Io("fstat file", e))?
                    .is_file()
                {
                    return Err(RtErr::Msg("refusing to write non-regular file"));
                }
                f.write_all(payload)
                    .map_err(|e| RtErr::Io("write file", e))?;
                f.flush().map_err(|e| RtErr::Io("flush file", e))?;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = f.set_permissions(fs::Permissions::from_mode(mode));
                }
                extracted += 1;
            }
            _ => return Err(RtErr::Msg("invalid archive entry kind")),
        }
    }
    Ok(extracted)
}

fn hash_rel_path_16(rel: &str) -> [u8; 16] {
    let digest = Sha256::digest(rel.as_bytes());
    let mut out = [0u8; 16];
    out.copy_from_slice(&digest[..16]);
    out
}

fn write_stream_counted(
    writer: &mut dyn Write,
    written: &mut u64,
    max_bytes: u64,
    data: &[u8],
) -> Result<(), RtErr> {
    let next = written
        .checked_add(data.len() as u64)
        .ok_or(RtErr::Msg("cp exceeds size limit"))?;
    if next > max_bytes {
        return Err(RtErr::Msg("cp exceeds size limit"));
    }
    writer
        .write_all(data)
        .map_err(|e| RtErr::Io("cp stream write", e))?;
    *written = next;
    Ok(())
}

fn read_stream_exact_counted(
    reader: &mut dyn Read,
    total: &mut u64,
    max_bytes: u64,
    mut buf: &mut [u8],
    eof_msg: &'static str,
) -> Result<(), RtErr> {
    let next = total
        .checked_add(buf.len() as u64)
        .ok_or(RtErr::Msg("cp exceeds size limit"))?;
    if next > max_bytes {
        return Err(RtErr::Msg("cp exceeds size limit"));
    }
    while !buf.is_empty() {
        match reader.read(buf) {
            Ok(0) => return Err(RtErr::Msg(eof_msg)),
            Ok(n) => buf = &mut buf[n..],
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(RtErr::Io("cp stream read", e)),
        }
    }
    *total = next;
    Ok(())
}

#[cold]
#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn pack_dir_stream_walk(
    dir_path: &Path,
    rel_buf: &mut String,
    depth: usize,
    writer: &mut dyn Write,
    written: &mut u64,
    max_bytes: u64,
    entries: &mut usize,
    chunk: &mut [u8; 16_384],
) -> Result<(), RtErr> {
    if depth >= MAX_ARCHIVE_DEPTH {
        return Err(RtErr::Msg("directory nesting exceeds 64 levels"));
    }
    let dmeta = fs::symlink_metadata(dir_path).map_err(|e| RtErr::Io("lstat dir", e))?;
    if dmeta.file_type().is_symlink() || !dmeta.is_dir() {
        return Err(RtErr::Msg("refusing to archive symlink"));
    }
    let mut names: Vec<String> = Vec::new();
    for ent in fs::read_dir(dir_path).map_err(|e| RtErr::Io("read_dir", e))? {
        let ent = ent.map_err(|e| RtErr::Io("read_dir entry", e))?;
        let fname = ent
            .file_name()
            .into_string()
            .map_err(|_| "non-UTF-8 file name in directory")?;
        names.push(fname);
    }
    sort_strings(&mut names);

    let prev_len = rel_buf.len();
    let mut hdr = Vec::with_capacity(128);
    for name in names {
        if *entries >= MAX_STREAM_ARCHIVE_ENTRIES {
            return Err(RtErr::Msg("directory exceeds 1,000,000 archive entries"));
        }
        let child = dir_path.join(&name);
        let meta = fs::symlink_metadata(&child).map_err(|e| RtErr::Io("lstat", e))?;
        if meta.file_type().is_symlink() {
            return Err(RtErr::Msg("refusing to archive symlink"));
        }
        rel_buf.truncate(prev_len);
        if prev_len > 0 {
            rel_buf.push('/');
        }
        rel_buf.push_str(&name);
        validate_archive_rel_path_rt(rel_buf)?;

        #[cfg(unix)]
        let mode: u32 = {
            use std::os::unix::fs::PermissionsExt;
            meta.permissions().mode() & 0o777
        };
        #[cfg(not(unix))]
        let mode: u32 = if meta.is_dir() { 0o755 } else { 0o644 };

        let rb = rel_buf.as_bytes();
        if meta.is_dir() {
            *entries += 1;
            hdr.clear();
            push_archive_entry_hdr(&mut hdr, ARCHIVE_KIND_DIR, rb, mode);
            write_stream_counted(writer, written, max_bytes, &hdr)?;
            pack_dir_stream_walk(
                &child,
                rel_buf,
                depth + 1,
                writer,
                written,
                max_bytes,
                entries,
                chunk,
            )?;
        } else if meta.is_file() {
            *entries += 1;
            let mut opts = OpenOptions::new();
            opts.read(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.custom_flags(libc::O_NOFOLLOW);
            }
            let mut f = opts.open(&child).map_err(|e| RtErr::Io("open file", e))?;
            let fmeta = f.metadata().map_err(|e| RtErr::Io("fstat file", e))?;
            if !fmeta.is_file() {
                return Err(RtErr::Msg("refusing to archive non-regular file"));
            }
            let flen = fmeta.len();
            hdr.clear();
            push_archive_entry_hdr(&mut hdr, ARCHIVE_KIND_FILE, rb, mode);
            hdr.extend_from_slice(&flen.to_le_bytes());
            let after_file = written
                .checked_add(hdr.len() as u64)
                .and_then(|v| v.checked_add(flen))
                .and_then(|v| v.checked_add(1))
                .ok_or(RtErr::Msg("cp exceeds size limit"))?;
            if after_file > max_bytes {
                return Err(RtErr::Msg("cp exceeds size limit"));
            }
            write_stream_counted(writer, written, max_bytes, &hdr)?;
            let mut rem = flen;
            while rem > 0 {
                let want = (chunk.len() as u64).min(rem) as usize;
                match f.read(&mut chunk[..want]) {
                    Ok(0) => return Err(RtErr::Msg("file shrank while archiving")),
                    Ok(n) => {
                        write_stream_counted(writer, written, max_bytes, &chunk[..n])?;
                        rem -= n as u64;
                    }
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) => return Err(RtErr::Io("read file", e)),
                }
            }
        } else {
            return Err(RtErr::Msg("refusing to archive special file"));
        }
    }
    rel_buf.truncate(prev_len);
    Ok(())
}

/// Stream a local directory tree as a deterministic, traversal-safe `MOTEDIR1` archive directly
/// into `writer` with O(1) data RAM (16 KiB copy buffer) and optional `max_bytes` quota.
#[inline(never)]
pub fn pack_dir_stream<W: Write>(
    src_dir: &Path,
    writer: &mut W,
    max_bytes: u64,
) -> Result<u64, String> {
    pack_dir_stream_inner(src_dir, writer, max_bytes).map_err(fmt_rt_err)
}

#[cold]
#[inline(never)]
pub(crate) fn pack_dir_stream_inner(
    src_dir: &Path,
    writer: &mut dyn Write,
    max_bytes: u64,
) -> Result<u64, RtErr> {
    let meta = fs::symlink_metadata(src_dir).map_err(|e| RtErr::Io("stat src_dir", e))?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(RtErr::Msg(
            "cp -r source must be a real directory (not a symlink)",
        ));
    }
    let mut written = 0u64;
    write_stream_counted(writer, &mut written, max_bytes, ARCHIVE_MAGIC)?;
    let mut entries = 0usize;
    let mut rel_buf = String::with_capacity(128);
    let mut chunk = [0u8; 16_384];
    pack_dir_stream_walk(
        src_dir,
        &mut rel_buf,
        0,
        writer,
        &mut written,
        max_bytes,
        &mut entries,
        &mut chunk,
    )?;
    write_stream_counted(writer, &mut written, max_bytes, &[ARCHIVE_KIND_END])?;
    writer.flush().map_err(|e| RtErr::Io("cp stream flush", e))?;
    Ok(written)
}

struct UnpackTempGuard(Option<PathBuf>);

impl UnpackTempGuard {
    fn new(p: PathBuf) -> Self {
        Self(Some(p))
    }
    fn path(&self) -> &Path {
        self.0.as_deref().unwrap_or_else(|| Path::new(""))
    }
    fn disarm(&mut self) {
        self.0 = None;
    }
}

impl Drop for UnpackTempGuard {
    fn drop(&mut self) {
        if let Some(p) = self.0.take() {
            let _ = fs::remove_file(p);
        }
    }
}

fn open_exclusive_unpack_temp(parent_dir: &Path, mode: u32) -> Result<(UnpackTempGuard, File), RtErr> {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let pid = std::process::id();
    for _ in 0..16 {
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp_path = parent_dir.join(format!(".mote-cp-unpack-{pid}-{n}.tmp"));
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(mode).custom_flags(libc::O_NOFOLLOW);
        }
        #[cfg(not(unix))]
        let _ = mode;
        match opts.open(&tmp_path) {
            Ok(f) => return Ok((UnpackTempGuard::new(tmp_path), f)),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(RtErr::Io("create unpack temp file", e)),
        }
    }
    Err(RtErr::Msg("failed to allocate unique unpack temp file"))
}

/// Stream-unpack a `MOTEDIR1` archive directly from `reader` into `dst_dir` with O(1) data RAM
/// (16 KiB copy buffer), rejecting traversal, symlinks, duplicate/conflicting entries, and
/// `max_bytes` quota violations fail-closed.
#[inline(never)]
pub fn unpack_dir_stream<R: Read>(
    reader: &mut R,
    dst_dir: &Path,
    max_bytes: u64,
) -> Result<(usize, u64), String> {
    unpack_dir_stream_inner(reader, dst_dir, max_bytes).map_err(fmt_rt_err)
}

#[cold]
#[inline(never)]
pub(crate) fn unpack_dir_stream_inner(
    reader: &mut dyn Read,
    dst_dir: &Path,
    max_bytes: u64,
) -> Result<(usize, u64), RtErr> {
    check_unpack_dst_dir(dst_dir)?;
    let mut total = 0u64;
    let mut magic = [0u8; 8];
    read_stream_exact_counted(
        reader,
        &mut total,
        max_bytes,
        &mut magic,
        "invalid MOTEDIR1 archive header",
    )?;
    if &magic != ARCHIVE_MAGIC {
        return Err(RtErr::Msg("invalid MOTEDIR1 archive header"));
    }

    let mut dst_created = false;
    let mut extracted = 0usize;
    let mut seen: HashMap<[u8; 16], u8> = HashMap::new();
    let mut rel_bytes: Vec<u8> = Vec::with_capacity(256);
    let mut copy_buf = [0u8; 16_384];

    loop {
        let mut kind_b = [0u8; 1];
        read_stream_exact_counted(
            reader,
            &mut total,
            max_bytes,
            &mut kind_b,
            "missing MOTEDIR1 terminator",
        )?;
        let kind = kind_b[0];
        if kind == ARCHIVE_KIND_END {
            let mut trailing = [0u8; 1];
            loop {
                match reader.read(&mut trailing) {
                    Ok(0) => break,
                    Ok(_) => return Err(RtErr::Msg("trailing bytes after MOTEDIR1 terminator")),
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) => return Err(RtErr::Io("cp stream verify eof", e)),
                }
            }
            if !dst_created && !dst_dir.exists() {
                create_dir_all_mode(dst_dir, 0o755)
                    .map_err(|e| RtErr::Io("create_dir_all", e))?;
            }
            return Ok((extracted, total));
        }

        if kind != ARCHIVE_KIND_DIR && kind != ARCHIVE_KIND_FILE {
            return Err(RtErr::Msg("unknown MOTEDIR1 entry kind"));
        }
        if seen.len() >= MAX_STREAM_ARCHIVE_ENTRIES {
            return Err(RtErr::Msg("archive exceeds 1,000,000 entries"));
        }

        let mut plen_b = [0u8; 2];
        read_stream_exact_counted(
            reader,
            &mut total,
            max_bytes,
            &mut plen_b,
            "truncated archive path length",
        )?;
        let plen = u16::from_le_bytes(plen_b) as usize;
        if plen == 0 || plen > 512 {
            return Err(RtErr::Msg("invalid archive relative path length"));
        }
        rel_bytes.resize(plen, 0);
        read_stream_exact_counted(
            reader,
            &mut total,
            max_bytes,
            &mut rel_bytes,
            "truncated archive entry header",
        )?;
        let rel = core::str::from_utf8(&rel_bytes).map_err(|_| "non-UTF-8 archive path")?;
        validate_archive_rel_path_rt(rel)?;

        let mut mode_b = [0u8; 4];
        read_stream_exact_counted(
            reader,
            &mut total,
            max_bytes,
            &mut mode_b,
            "truncated archive entry header",
        )?;
        let mode = u32::from_le_bytes(mode_b) & 0o777;

        let h_rel = hash_rel_path_16(rel);
        match seen.get(&h_rel).copied() {
            Some(ARCHIVE_KIND_FILE) | Some(ARCHIVE_KIND_DIR) => {
                return Err(RtErr::Msg("duplicate or conflicting archive entry path"));
            }
            Some(ARCHIVE_KIND_IMPLICIT_DIR) if kind == ARCHIVE_KIND_FILE => {
                return Err(RtErr::Msg("conflicting file and directory path in archive"));
            }
            _ => {}
        }
        for (slash_idx, ch) in rel.bytes().enumerate() {
            if ch == b'/' {
                let ph = hash_rel_path_16(&rel[..slash_idx]);
                if seen.get(&ph) == Some(&ARCHIVE_KIND_FILE) {
                    return Err(RtErr::Msg("conflicting file and directory path in archive"));
                }
                seen.entry(ph).or_insert(ARCHIVE_KIND_IMPLICIT_DIR);
            }
        }
        seen.insert(h_rel, kind);

        if !dst_created {
            if !dst_dir.exists() {
                create_dir_all_mode(dst_dir, 0o755)
                    .map_err(|e| RtErr::Io("create_dir_all", e))?;
            }
            dst_created = true;
        }

        match kind {
            ARCHIVE_KIND_DIR => {
                let target = ensure_safe_dir_components(dst_dir, rel)?;
                #[cfg(unix)]
                set_dir_mode_nofollow(&target, mode | 0o700);
                #[cfg(not(unix))]
                let _ = (target, mode);
                extracted += 1;
            }
            ARCHIVE_KIND_FILE => {
                let mut dlen_b = [0u8; 8];
                read_stream_exact_counted(
                    reader,
                    &mut total,
                    max_bytes,
                    &mut dlen_b,
                    "truncated archive file length",
                )?;
                let dlen = u64::from_le_bytes(dlen_b);
                if total.checked_add(dlen).is_none_or(|t| t > max_bytes) {
                    return Err(RtErr::Msg("cp exceeds size limit"));
                }
                let (parent_rel, fname) = match rel.rsplit_once('/') {
                    Some((p, n)) => (p, n),
                    None => ("", rel),
                };
                let parent_dir = ensure_safe_dir_components(dst_dir, parent_rel)?;
                let target = parent_dir.join(fname);
                if let Ok(m) = fs::symlink_metadata(&target) {
                    if m.file_type().is_symlink() {
                        return Err(RtErr::Msg("refusing to unpack through symlink"));
                    }
                    if m.is_dir() {
                        return Err(RtErr::Msg("archive file conflicts with existing directory"));
                    }
                }
                let (mut guard, mut f) = open_exclusive_unpack_temp(&parent_dir, mode)?;
                if !f
                    .metadata()
                    .map_err(|e| RtErr::Io("fstat file", e))?
                    .is_file()
                {
                    return Err(RtErr::Msg("refusing to write non-regular file"));
                }
                let mut rem = dlen;
                while rem > 0 {
                    let want = (copy_buf.len() as u64).min(rem) as usize;
                    read_stream_exact_counted(
                        reader,
                        &mut total,
                        max_bytes,
                        &mut copy_buf[..want],
                        "truncated archive file payload",
                    )?;
                    f.write_all(&copy_buf[..want])
                        .map_err(|e| RtErr::Io("write file", e))?;
                    rem -= want as u64;
                }
                f.flush().map_err(|e| RtErr::Io("flush file", e))?;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = f.set_permissions(fs::Permissions::from_mode(mode));
                }
                drop(f);
                if let Ok(m) = fs::symlink_metadata(&target) {
                    if m.file_type().is_symlink() {
                        return Err(RtErr::Msg("refusing to unpack through symlink"));
                    }
                    if m.is_dir() {
                        return Err(RtErr::Msg("archive file conflicts with existing directory"));
                    }
                }
                fs::rename(guard.path(), &target).map_err(|e| RtErr::Io("rename unpacked file", e))?;
                guard.disarm();
                extracted += 1;
            }
            _ => unreachable!(),
        }
    }
}

// ============================================================================
// 5. SOCKS5 Dynamic Proxy (`-D`), Unix Socket Forwarding, and `ProxyJump` (`-J`)
// ============================================================================

fn write_socks5_reply(conn: &mut TcpStream, rep: u8) -> io::Result<()> {
    conn.write_all(&[0x05, rep, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
}

#[inline(never)]
fn socks5_handshake_target(conn: &mut TcpStream) -> Result<(String, u16), RtErr> {
    let _ = conn.set_read_timeout(Some(Duration::from_secs(10)));
    let _ = conn.set_write_timeout(Some(Duration::from_secs(10)));

    let mut hdr = [0u8; 2];
    conn.read_exact(&mut hdr)
        .map_err(|e| RtErr::Io("socks5 greeting", e))?;
    if hdr[0] != 0x05 || hdr[1] == 0 {
        return Err(RtErr::Msg("invalid SOCKS5 greeting"));
    }
    let mut methods = vec![0u8; hdr[1] as usize];
    conn.read_exact(&mut methods)
        .map_err(|e| RtErr::Io("socks5 methods", e))?;
    if !methods.contains(&0x00) {
        let _ = conn.write_all(&[0x05, 0xFF]);
        return Err(RtErr::Msg("SOCKS5 client requires unsupported auth"));
    }
    conn.write_all(&[0x05, 0x00])
        .map_err(|e| RtErr::Io("socks5 auth reply", e))?;

    let mut req = [0u8; 4];
    conn.read_exact(&mut req)
        .map_err(|e| RtErr::Io("socks5 request", e))?;
    if req[0] != 0x05 || req[2] != 0x00 {
        return Err(RtErr::Msg("malformed SOCKS5 request"));
    }
    if req[1] != 0x01 {
        let _ = write_socks5_reply(conn, 0x07);
        return Err(RtErr::Msg("SOCKS5 only supports CONNECT"));
    }
    let host = match req[3] {
        0x01 => {
            let mut ip = [0u8; 4];
            conn.read_exact(&mut ip)
                .map_err(|e| RtErr::Io("socks5 ipv4", e))?;
            let mut s = String::with_capacity(15);
            for (i, &oct) in ip.iter().enumerate() {
                if i > 0 {
                    s.push('.');
                }
                push_u64_str(&mut s, oct as u64);
            }
            s
        }
        0x03 => {
            let mut len_b = [0u8; 1];
            conn.read_exact(&mut len_b)
                .map_err(|e| RtErr::Io("socks5 domain len", e))?;
            if len_b[0] == 0 {
                let _ = write_socks5_reply(conn, 0x04);
                return Err(RtErr::Msg("empty SOCKS5 domain"));
            }
            let mut dom = vec![0u8; len_b[0] as usize];
            conn.read_exact(&mut dom)
                .map_err(|e| RtErr::Io("socks5 domain", e))?;
            let s = String::from_utf8(dom).map_err(|_| "invalid UTF-8 SOCKS5 domain")?;
            if let Err(e) = validate_fwd_host(&s) {
                let _ = write_socks5_reply(conn, 0x04);
                return Err(e);
            }
            s
        }
        0x04 => {
            let mut ip = [0u8; 16];
            conn.read_exact(&mut ip)
                .map_err(|e| RtErr::Io("socks5 ipv6", e))?;
            let mut s = String::with_capacity(39);
            fmt_ipv6_into(Ipv6Addr::from(ip), &mut s);
            s
        }
        _ => {
            let _ = write_socks5_reply(conn, 0x08);
            return Err(RtErr::Msg("unsupported SOCKS5 ATYP"));
        }
    };
    let mut pb = [0u8; 2];
    conn.read_exact(&mut pb)
        .map_err(|e| RtErr::Io("socks5 port", e))?;
    let port = u16::from_be_bytes(pb);
    if port == 0 {
        let _ = write_socks5_reply(conn, 0x04);
        return Err(RtErr::Msg("SOCKS5 target port 0 rejected"));
    }
    Ok((host, port))
}

/// Run an RFC 1928 SOCKS5 dynamic proxy (`-D [bind_ip:]port`) tunneling CONNECT streams over PQ Mote.
#[cold]
#[inline(never)]
pub fn run_socks5_proxy(
    local_bind: SocketAddr,
    target_spec: &str,
    key_or_agent: &str,
    expected_server_pub: [u8; 32],
    cert_bytes: &[u8],
    stop: Arc<AtomicBool>,
) -> Result<(), String> {
    run_socks5_proxy_inner(
        local_bind,
        target_spec,
        key_or_agent,
        expected_server_pub,
        cert_bytes,
        stop,
    )
    .map_err(fmt_rt_err)
}

#[cold]
#[inline(never)]
fn run_socks5_proxy_inner(
    local_bind: SocketAddr,
    target_spec: &str,
    key_or_agent: &str,
    expected_server_pub: [u8; 32],
    cert_bytes: &[u8],
    stop: Arc<AtomicBool>,
) -> Result<(), RtErr> {
    let listener = TcpListener::bind(local_bind).map_err(|e| RtErr::Io("socks5 bind", e))?;
    let _ = listener.set_nonblocking(true);
    let actual = listener
        .local_addr()
        .map_err(|e| RtErr::Io("socks5 local_addr", e))?;
    if !client_quiet_mode() {
        eprintln!("mote-socks5: -D {}", fmt_sock_addr(actual));
    }
    let active = Arc::new(AtomicUsize::new(0));

    while !stop.load(Ordering::Relaxed) {
        match listener.accept() {
            Ok((mut local_conn, _)) => {
                let _ = local_conn.set_nonblocking(false);
                let Some(slot) = ActiveSlotGuard::try_acquire(&active, MAX_FWD_CONNS) else {
                    drop(local_conn);
                    continue;
                };
                let ts = target_spec.to_owned();
                let ka = key_or_agent.to_owned();
                let cb = cert_bytes.to_vec();
                let st = stop.clone();
                std::thread::spawn(move || {
                    let _slot = slot;
                    let Ok((host, port)) = socks5_handshake_target(&mut local_conn) else {
                        return;
                    };
                    let Ok((mut ch, _)) = connect_pq_tcp_with_cert(
                        &ts,
                        4443,
                        &ka,
                        expected_server_pub,
                        CAP_PORT_FWD,
                        "socks5",
                        &cb,
                    ) else {
                        let _ = write_socks5_reply(&mut local_conn, 0x05);
                        return;
                    };
                    if ch
                        .send_frame(&Mote2Frame::ChanOpen {
                            chan_id: 1,
                            kind: CHAN_KIND_TCP_FWD,
                            target_host: host,
                            target_port: port,
                        })
                        .is_err()
                    {
                        let _ = write_socks5_reply(&mut local_conn, 0x01);
                        return;
                    }
                    if write_socks5_reply(&mut local_conn, 0x00).is_err() {
                        return;
                    }
                    let _ = relay_encrypted_peer(ch, RelayPeer::Tcp(local_conn), 1, st, None);
                });
            }
            Err(e) if is_would_block(&e) => {
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(e) => return Err(RtErr::Io("socks5 accept", e)),
        }
    }
    Ok(())
}

/// Open an ephemeral loopback `ProxyJump` (`-J`) tunnel through a jump daemon to `(dst_host, dst_port)`.
/// The outer client then runs an end-to-end PQ handshake directly with the final destination;
/// the jump host only forwards opaque encrypted bytes.
#[cold]
#[inline(never)]
#[allow(clippy::too_many_arguments)]
pub fn open_proxy_jump_tunnel(
    jump_target_spec: &str,
    jump_key_or_agent: &str,
    jump_server_pub: [u8; 32],
    jump_cert: &[u8],
    dst_host: &str,
    dst_port: u16,
) -> Result<(SocketAddr, Arc<AtomicBool>, JoinHandle<()>), String> {
    open_proxy_jump_inner(
        jump_target_spec,
        jump_key_or_agent,
        jump_server_pub,
        jump_cert,
        dst_host,
        dst_port,
    )
    .map_err(fmt_rt_err)
}

#[cold]
#[inline(never)]
fn open_proxy_jump_inner(
    jump_target_spec: &str,
    jump_key_or_agent: &str,
    jump_server_pub: [u8; 32],
    jump_cert: &[u8],
    dst_host: &str,
    dst_port: u16,
) -> Result<(SocketAddr, Arc<AtomicBool>, JoinHandle<()>), RtErr> {
    if dst_port == 0 {
        return Err(RtErr::Msg("invalid ProxyJump destination port 0"));
    }
    validate_fwd_host(dst_host)?;
    let listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
        .map_err(|e| RtErr::Io("proxyjump bind", e))?;
    let _ = listener.set_nonblocking(true);
    let local_addr = listener
        .local_addr()
        .map_err(|e| RtErr::Io("proxyjump local_addr", e))?;

    let stop = Arc::new(AtomicBool::new(false));
    let stop_bg = stop.clone();
    let jt = jump_target_spec.to_owned();
    let jk = jump_key_or_agent.to_owned();
    let jc = jump_cert.to_vec();
    let dh = dst_host.to_owned();

    let handle = std::thread::spawn(move || {
        let _ = run_tcp_fwd_accept_loop(
            listener,
            &jt,
            &jk,
            jump_server_pub,
            &jc,
            "jump",
            &dh,
            dst_port,
            stop_bg,
            5,
        );
    });

    Ok((local_addr, stop, handle))
}

// ============================================================================
// 6. Unix Domain Socket Forwarding (`CHAN_KIND_UNIX_FWD = 4`)
// ============================================================================

pub(crate) fn validate_unix_sock_path(path: &str) -> Result<(), RtErr> {
    if path.is_empty() || path.len() > 104 || path.bytes().any(|b| b == 0) {
        return Err(RtErr::Msg("invalid Unix socket path"));
    }
    Ok(())
}

#[cfg(unix)]
#[cold]
#[inline(never)]
fn bind_unix_socket_0600(local_sock_path: &str) -> Result<std::os::unix::net::UnixListener, RtErr> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::{FileTypeExt, PermissionsExt};
    use std::os::unix::net::{UnixListener, UnixStream};

    if let Ok(m) = fs::symlink_metadata(local_sock_path) {
        if m.file_type().is_socket() {
            match UnixStream::connect(local_sock_path) {
                Ok(_) => {
                    return Err(RtErr::Msg(
                        "refusing to replace active listening Unix socket",
                    ));
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::ConnectionRefused | io::ErrorKind::NotFound
                    ) =>
                {
                    fs::remove_file(local_sock_path)
                        .map_err(|e| RtErr::Io("remove stale unix socket", e))?;
                }
                Err(e) => return Err(RtErr::Io("probe existing unix socket", e)),
            }
        } else {
            return Err(RtErr::Msg("refusing to overwrite non-socket file"));
        }
    }

    // Bind inside a private 0700 staging directory, chmod 0600, then rename atomically so
    // no other local user can connect during a bind-to-chmod race window.
    let sock_p = Path::new(local_sock_path);
    let parent = sock_p
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let suffix = crate::crypto::random_bytes::<6>()?;
    let mut stage_name = String::with_capacity(20);
    stage_name.push_str(".mote-u-");
    hex_encode_into(&suffix, &mut stage_name);
    let stage_dir = parent.join(&stage_name);
    let stage_sock = stage_dir.join("s");

    let use_stage = stage_sock
        .to_str()
        .is_some_and(|s| s.len() <= 100);
    if use_stage {
        if let Ok(c_dir) = CString::new(stage_dir.as_os_str().as_bytes()) {
            if unsafe { libc::mkdir(c_dir.as_ptr(), 0o700) } == 0 {
                let bound = UnixListener::bind(&stage_sock);
                if let Ok(listener) = bound {
                    if fs::set_permissions(&stage_sock, fs::Permissions::from_mode(0o600)).is_ok()
                        && fs::rename(&stage_sock, sock_p).is_ok()
                    {
                        let _ = fs::remove_dir(&stage_dir);
                        return Ok(listener);
                    }
                    let _ = fs::remove_file(&stage_sock);
                }
                let _ = fs::remove_dir(&stage_dir);
            }
        }
    }

    let listener = UnixListener::bind(local_sock_path).map_err(|e| RtErr::Io("bind unix", e))?;
    if let Err(e) = fs::set_permissions(local_sock_path, fs::Permissions::from_mode(0o600)) {
        let _ = fs::remove_file(local_sock_path);
        return Err(RtErr::Io("chmod unix socket 0600", e));
    }
    Ok(listener)
}

/// Forward a local Unix domain socket to a remote Unix domain socket (`-L /local.sock:/remote.sock`).
#[cold]
#[inline(never)]
#[allow(clippy::too_many_arguments)]
pub fn run_unix_socket_forward(
    local_sock_path: &str,
    remote_sock_path: &str,
    target_spec: &str,
    key_or_agent: &str,
    expected_server_pub: [u8; 32],
    cert_bytes: &[u8],
    stop: Arc<AtomicBool>,
) -> Result<(), String> {
    run_unix_socket_forward_inner(
        local_sock_path,
        remote_sock_path,
        target_spec,
        key_or_agent,
        expected_server_pub,
        cert_bytes,
        stop,
    )
    .map_err(fmt_rt_err)
}

#[cold]
#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn run_unix_socket_forward_inner(
    local_sock_path: &str,
    remote_sock_path: &str,
    target_spec: &str,
    key_or_agent: &str,
    expected_server_pub: [u8; 32],
    cert_bytes: &[u8],
    stop: Arc<AtomicBool>,
) -> Result<(), RtErr> {
    #[cfg(unix)]
    {
        validate_unix_sock_path(local_sock_path)?;
        validate_unix_sock_path(remote_sock_path)?;
        let listener = bind_unix_socket_0600(local_sock_path)?;
        let _ = listener.set_nonblocking(true);
        if !client_quiet_mode() {
            eprintln!("mote-forward: -L {local_sock_path} -> {remote_sock_path}");
        }
        let active = Arc::new(AtomicUsize::new(0));

        while !stop.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((local_conn, _)) => {
                    let _ = local_conn.set_nonblocking(false);
                    let Some(slot) = ActiveSlotGuard::try_acquire(&active, MAX_FWD_CONNS) else {
                        drop(local_conn);
                        continue;
                    };
                    spawn_fwd_channel(
                        slot,
                        target_spec.to_owned(),
                        key_or_agent.to_owned(),
                        expected_server_pub,
                        cert_bytes.to_vec(),
                        "unixfwd",
                        CHAN_KIND_UNIX_FWD,
                        remote_sock_path.to_owned(),
                        0,
                        RelayPeer::Unix(local_conn),
                        stop.clone(),
                    );
                }
                Err(e) if is_would_block(&e) => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(e) => {
                    let _ = fs::remove_file(local_sock_path);
                    return Err(RtErr::Io("unix accept", e));
                }
            }
        }
        let _ = fs::remove_file(local_sock_path);
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let _ = (
            local_sock_path,
            remote_sock_path,
            target_spec,
            key_or_agent,
            expected_server_pub,
            cert_bytes,
            stop,
        );
        Err(RtErr::Msg("Unix domain socket forwarding requires Unix"))
    }
}

// ============================================================================
// 7. Opt-In `--raw` Encrypted Passthrough PTY (`CHAN_KIND_RAW_PTY = 5`)
// ============================================================================

pub fn parse_raw_pty_size(spec: &str) -> (u16, u16) {
    if let Some((r, c)) = spec.split_once('x') {
        if let (Ok(rows), Ok(cols)) = (r.parse::<u16>(), c.parse::<u16>()) {
            if rows >= 1 && cols >= 1 {
                return (rows.min(1000), cols.min(1000));
            }
        }
    }
    (24, 80)
}

fn flush_raw_pty_input(proc: &mut ManagedPty, pending_in: &mut Vec<u8>, in_off: &mut usize) -> bool {
    let mut progressed = false;
    while *in_off < pending_in.len() {
        match proc.write_nonblocking(&pending_in[*in_off..]) {
            Ok(0) => break,
            Ok(n) => {
                progressed = true;
                *in_off += n;
            }
            Err(_) => break,
        }
    }
    if *in_off >= pending_in.len() {
        pending_in.clear();
        *in_off = 0;
    } else if *in_off >= 4096 {
        pending_in.drain(..*in_off);
        *in_off = 0;
    }
    progressed
}

fn send_raw_pty_chunk(ch: &mut TcpV2Channel, chan_id: u64, data: &[u8]) -> bool {
    let _ = ch.conn.set_nonblocking(false);
    let ok = ch
        .send_frame(&Mote2Frame::ChanData {
            chan_id,
            offset: 0,
            eof: false,
            data: data.to_vec(),
        })
        .is_ok();
    let _ = ch.conn.set_nonblocking(true);
    ok
}

/// Daemon side of `--raw` encrypted passthrough PTY: streams raw PTY bytes over 16 KiB
/// encrypted TCP records without VT stripping (supports Kitty/Sixel/OSC 52/OSC 8/mouse).
#[cold]
#[inline(never)]
#[allow(clippy::too_many_arguments)]
pub(crate) fn serve_raw_pty_channel<F: FnOnce()>(
    mut ch: TcpV2Channel,
    chan_id: u64,
    size_spec: &str,
    shell: &str,
    strict_worker_sandbox: bool,
    exec_broker: Option<&ExecBrokerClient>,
    target_user: Option<&str>,
    allow_root_users: bool,
    on_opened: F,
    mut rev: Option<&mut SessionRevocationGuard<'_>>,
    stop: Arc<AtomicBool>,
) -> Result<(), RtErr> {
    if rev.as_deref_mut().is_some_and(SessionRevocationGuard::is_revoked) {
        let _ = ch.send_frame(&Mote2Frame::ChanClose {
            chan_id,
            code: 0x1000_006F,
        });
        let _ = ch.conn.flush();
        let _ = ch.conn.shutdown(std::net::Shutdown::Both);
        return Ok(());
    }
    let (rows, cols) = parse_raw_pty_size(size_spec);
    let mut proc = ManagedPty::spawn_as_user(
        shell,
        rows,
        cols,
        strict_worker_sandbox,
        exec_broker,
        target_user,
        allow_root_users,
    )
    .map_err(|e| RtErr::Io("spawn raw pty", e))?;
    on_opened();
    let _ = ch.conn.set_nonblocking(true);
    let mut pty_buf = [0u8; MAX_TCP_EXT_DATA];
    let mut pending_in: Vec<u8> = Vec::new();
    let mut in_off = 0usize;
    let mut exit_code: u32 = 0;
    let mut eof_seen_at: Option<Instant> = None;

    while !stop.load(Ordering::Relaxed) {
        if rev.as_deref_mut().is_some_and(SessionRevocationGuard::is_revoked) {
            let _ = ch.conn.set_nonblocking(false);
            let _ = ch.send_frame(&Mote2Frame::ChanClose {
                chan_id,
                code: 0x1000_006F,
            });
            let _ = ch.conn.flush();
            let _ = ch.conn.shutdown(std::net::Shutdown::Both);
            drop(proc);
            return Ok(());
        }
        let mut did_work = flush_raw_pty_input(&mut proc, &mut pending_in, &mut in_off);
        let queued = pending_in.len() - in_off;

        if queued < MAX_RAW_PTY_PENDING_IN {
            if ch.pending.is_empty() {
                match ch.poll_read_nonblocking() {
                    Ok(None) | Err(_) => break,
                    Ok(Some(0)) => {}
                    Ok(Some(_)) => did_work = true,
                }
            }
            let mut client_closed = false;
            while let Some(p) = ch.pending.pop_front() {
                did_work = true;
                match ch.open_pkt(&p)? {
                    Mote2Frame::ChanData {
                        chan_id: cid,
                        offset,
                        eof,
                        data,
                    } if cid == chan_id => {
                        if offset == 1 {
                            if data.len() == 4 {
                                let r = u16::from_le_bytes([data[0], data[1]]).clamp(1, 1000);
                                let c = u16::from_le_bytes([data[2], data[3]]).clamp(1, 1000);
                                let _ = proc.resize(r, c);
                            }
                        } else if offset == 0 && !data.is_empty() {
                            if (pending_in.len() - in_off).saturating_add(data.len())
                                > MAX_RAW_PTY_PENDING_IN
                            {
                                return Err(RtErr::Msg("raw pty input buffer overflow"));
                            }
                            pending_in.extend_from_slice(&data);
                            if flush_raw_pty_input(&mut proc, &mut pending_in, &mut in_off) {
                                did_work = true;
                            }
                        }
                        if eof {
                            client_closed = true;
                            break;
                        }
                    }
                    Mote2Frame::ChanClose { chan_id: cid, .. } if cid == chan_id => {
                        client_closed = true;
                        break;
                    }
                    _ => return Err(RtErr::Msg("unexpected raw pty frame")),
                }
                if pending_in.len() - in_off >= MAX_RAW_PTY_PENDING_IN {
                    break;
                }
            }
            if client_closed {
                break;
            }
        }

        if eof_seen_at.is_none() {
            for _ in 0..8 {
                match proc.read_nonblocking(&mut pty_buf) {
                    Ok(n) if n > 0 => {
                        did_work = true;
                        if !send_raw_pty_chunk(&mut ch, chan_id, &pty_buf[..n]) {
                            return Ok(());
                        }
                    }
                    _ => break,
                }
            }
        }

        if let Some(ex) = proc.try_wait() {
            exit_code = ex.to_exit_code();
            let drain_start = Instant::now();
            let mut last_rx = drain_start;
            while drain_start.elapsed() < Duration::from_millis(300) {
                let mut got_any = false;
                for _ in 0..32 {
                    match proc.read_nonblocking(&mut pty_buf) {
                        Ok(n) if n > 0 => {
                            got_any = true;
                            last_rx = Instant::now();
                            if !send_raw_pty_chunk(&mut ch, chan_id, &pty_buf[..n]) {
                                return Ok(());
                            }
                        }
                        _ => break,
                    }
                }
                if proc.is_eof() {
                    break;
                }
                if !got_any {
                    // On Unix, wait briefly for kernel PTY EOF; on Windows ConPTY, give conhost
                    // time to flush the final frame after the child exits.
                    let quiet_limit = if cfg!(windows) {
                        Duration::from_millis(80)
                    } else {
                        Duration::from_millis(15)
                    };
                    if last_rx.elapsed() >= quiet_limit {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(4));
                }
            }
            break;
        }
        if proc.is_eof() {
            let started = *eof_seen_at.get_or_insert_with(Instant::now);
            if started.elapsed() >= Duration::from_millis(250) {
                if let Some(ex) = proc.try_wait() {
                    exit_code = ex.to_exit_code();
                }
                break;
            }
            std::thread::sleep(Duration::from_millis(2));
            continue;
        }
        if !did_work {
            #[cfg(unix)]
            {
                use std::os::fd::AsRawFd;
                if in_off >= pending_in.len() {
                    let _ = crate::pty_sys::poll_two(
                        ch.conn.as_raw_fd(),
                        Some(proc.raw_fd()),
                        Duration::from_millis(20),
                    );
                } else {
                    std::thread::sleep(Duration::from_millis(2));
                }
            }
            #[cfg(not(unix))]
            std::thread::sleep(Duration::from_millis(4));
        }
    }

    let _ = ch.conn.set_nonblocking(false);
    let _ = ch.send_frame(&Mote2Frame::ChanClose {
        chan_id,
        code: exit_code,
    });
    let _ = ch.conn.flush();
    Ok(())
}

/// Client side of `--raw` encrypted passthrough PTY (`mote --raw host`).
#[cold]
#[inline(never)]
pub fn run_raw_pty_client(
    target_spec: &str,
    key_or_agent: &str,
    expected_server_pub: [u8; 32],
    cert_bytes: &[u8],
) -> Result<u8, String> {
    run_raw_pty_client_inner(target_spec, key_or_agent, expected_server_pub, cert_bytes)
        .map_err(fmt_rt_err)
}

#[cold]
#[inline(never)]
fn run_raw_pty_client_inner(
    target_spec: &str,
    key_or_agent: &str,
    expected_server_pub: [u8; 32],
    cert_bytes: &[u8],
) -> Result<u8, RtErr> {
    let tty = LocalTty::enter_raw().map_err(|e| RtErr::Io("tty", e))?;
    let (mut rows, mut cols) = tty.size();
    let (mut ch, _) = connect_pq_tcp_with_cert(
        target_spec,
        4443,
        key_or_agent,
        expected_server_pub,
        CAP_PTY,
        "raw",
        cert_bytes,
    )?;
    let mut size_spec = String::with_capacity(12);
    push_u64_str(&mut size_spec, rows as u64);
    size_spec.push('x');
    push_u64_str(&mut size_spec, cols as u64);
    ch.send_frame(&Mote2Frame::ChanOpen {
        chan_id: 1,
        kind: CHAN_KIND_RAW_PTY,
        target_host: size_spec,
        target_port: 0,
    })?;
    let _ = ch.conn.set_nonblocking(true);

    let mut in_buf = [0u8; 4096];
    let mut exit_code: u32 = 0;
    let mut saw_server_frame = false;
    let mut stdin_eof = false;

    loop {
        let mut did_work = false;
        let (nr, nc) = tty.size();
        if nr != rows || nc != cols {
            rows = nr;
            cols = nc;
            let mut sz = [0u8; 4];
            sz[0..2].copy_from_slice(&rows.to_le_bytes());
            sz[2..4].copy_from_slice(&cols.to_le_bytes());
            let _ = ch.conn.set_nonblocking(false);
            let _ = ch.send_frame(&Mote2Frame::ChanData {
                chan_id: 1,
                offset: 1,
                eof: false,
                data: sz.to_vec(),
            });
            let _ = ch.conn.set_nonblocking(true);
            did_work = true;
        }
        if !stdin_eof {
            if client_stdin_null() {
                stdin_eof = true;
                let _ = ch.conn.set_nonblocking(false);
                let send_res = ch.send_frame(&Mote2Frame::ChanData {
                    chan_id: 1,
                    offset: 0,
                    eof: true,
                    data: Vec::new(),
                });
                let _ = ch.conn.set_nonblocking(true);
                if send_res.is_err() {
                    break;
                }
            } else if let Ok(n) = read_stdin_nonblocking(&mut in_buf) {
                did_work = true;
                let _ = ch.conn.set_nonblocking(false);
                let send_res = if n == 0 {
                    stdin_eof = true;
                    ch.send_frame(&Mote2Frame::ChanData {
                        chan_id: 1,
                        offset: 0,
                        eof: true,
                        data: Vec::new(),
                    })
                } else {
                    ch.send_frame(&Mote2Frame::ChanData {
                        chan_id: 1,
                        offset: 0,
                        eof: false,
                        data: in_buf[..n].to_vec(),
                    })
                };
                let _ = ch.conn.set_nonblocking(true);
                if send_res.is_err() {
                    break;
                }
            }
        }
        if ch.pending.is_empty() {
            match ch.poll_read_nonblocking() {
                Ok(None) | Err(_) => break,
                Ok(Some(0)) => {}
                Ok(Some(_)) => did_work = true,
            }
        }
        let mut done = false;
        while let Some(p) = ch.pending.pop_front() {
            did_work = true;
            saw_server_frame = true;
            match ch.open_pkt(&p)? {
                Mote2Frame::ChanData {
                    chan_id: 1,
                    offset: 0,
                    eof,
                    data,
                } => {
                    if !data.is_empty() {
                        let _ = tty.write_all(&data);
                    }
                    if eof {
                        done = true;
                        break;
                    }
                }
                Mote2Frame::ChanClose { chan_id: 1, code } => {
                    if code == 0x1000_007E {
                        return Err(RtErr::Msg(
                            "interactive PTY disabled in --privsep daemon (use --sandbox for interactive shells)",
                        ));
                    }
                    if code == 0x1000_006E {
                        return Err(RtErr::Msg("session closed: certificate or grant expired"));
                    }
                    if code == 0x1000_006F {
                        return Err(RtErr::Msg("session closed: authorization revoked"));
                    }
                    exit_code = code;
                    done = true;
                    break;
                }
                _ => {}
            }
        }
        if done {
            break;
        }
        if !did_work {
            std::thread::sleep(Duration::from_millis(4));
        }
    }
    if !saw_server_frame {
        return Err(RtErr::Msg(
            "server closed raw PTY before opening (if server uses --privsep, switch to --sandbox)",
        ));
    }
    Ok(exit_code.min(255) as u8)
}

/// Programmatic raw-PTY client exchange (used by automated tests without needing a real TTY).
#[inline(never)]
pub fn run_raw_pty_scripted(
    target_spec: &str,
    key_or_agent: &str,
    expected_server_pub: [u8; 32],
    cert_bytes: &[u8],
    input: &[u8],
) -> Result<(u32, Vec<u8>), String> {
    run_raw_pty_scripted_inner(target_spec, key_or_agent, expected_server_pub, cert_bytes, input)
        .map_err(fmt_rt_err)
}

#[inline(never)]
fn run_raw_pty_scripted_inner(
    target_spec: &str,
    key_or_agent: &str,
    expected_server_pub: [u8; 32],
    cert_bytes: &[u8],
    input: &[u8],
) -> Result<(u32, Vec<u8>), RtErr> {
    let (mut ch, _) = connect_pq_tcp_with_cert(
        target_spec,
        4443,
        key_or_agent,
        expected_server_pub,
        CAP_PTY,
        "raw",
        cert_bytes,
    )?;
    ch.send_frame(&Mote2Frame::ChanOpen {
        chan_id: 1,
        kind: CHAN_KIND_RAW_PTY,
        target_host: "24x80".into(),
        target_port: 0,
    })?;
    let mut off = 0usize;
    while off < input.len() {
        let take = (input.len() - off).min(MAX_TCP_EXT_DATA);
        ch.send_frame(&Mote2Frame::ChanData {
            chan_id: 1,
            offset: 0,
            eof: false,
            data: input[off..off + take].to_vec(),
        })?;
        off += take;
    }
    let _ = ch.conn.set_read_timeout(Some(Duration::from_secs(10)));
    let mut captured = Vec::new();
    let mut code = 0u32;
    while let Some(frame) = ch.recv_frame()? {
        match frame {
            Mote2Frame::ChanData {
                chan_id: 1,
                offset: 0,
                eof,
                data,
            } => {
                if captured.len().saturating_add(data.len()) <= 4 * 1024 * 1024 {
                    captured.extend_from_slice(&data);
                }
                if eof {
                    break;
                }
            }
            Mote2Frame::ChanClose { chan_id: 1, code: c } => {
                code = c;
                break;
            }
            _ => {}
        }
    }
    Ok((code, captured))
}

// ============================================================================
// 8. `MoteCert` Capability Parsing, Loading & Formatting (`mote cert`)
// ============================================================================

#[cold]
#[inline(never)]
pub fn parse_caps_csv(spec: &str) -> Result<u32, String> {
    let mut mask = 0u32;
    for tok in spec.split(',').map(|s| s.trim()).filter(|s| !s.is_empty()) {
        match tok {
            "pty" => mask |= CAP_PTY,
            "exec" => mask |= CAP_EXEC,
            "fwd" | "port-fwd" => mask |= CAP_PORT_FWD,
            "cp" | "bulk-cp" => mask |= CAP_BULK_CP,
            "ro" | "read-only" => mask |= CAP_READ_ONLY,
            "agent" => mask |= CAP_AGENT_STREAM,
            "collab" => mask |= CAP_COLLAB_WRITE,
            "all" => mask |= CAP_ALL_INTERACTIVE | CAP_READ_ONLY | CAP_AGENT_STREAM | CAP_COLLAB_WRITE,
            _ => return Err("unknown capability in --caps".into()),
        }
    }
    if mask == 0 {
        return Err("certificate requires at least one capability".into());
    }
    Ok(mask)
}

#[cold]
#[inline(never)]
pub fn format_caps_mask(mask: u32) -> String {
    let mut out = String::new();
    for (bit, name) in [
        (CAP_PTY, "pty"),
        (CAP_EXEC, "exec"),
        (CAP_PORT_FWD, "fwd"),
        (CAP_BULK_CP, "cp"),
        (CAP_READ_ONLY, "ro"),
        (CAP_AGENT_STREAM, "agent"),
        (CAP_COLLAB_WRITE, "collab"),
    ] {
        if (mask & bit) != 0 {
            if !out.is_empty() {
                out.push(',');
            }
            out.push_str(name);
        }
    }
    if out.is_empty() {
        out.push_str("none");
    }
    out
}

#[cold]
#[inline(never)]
pub fn load_cert_file(path: &str) -> Result<Vec<u8>, String> {
    load_cert_file_inner(path).map_err(fmt_rt_err)
}

#[cold]
#[inline(never)]
fn load_cert_file_inner(path: &str) -> Result<Vec<u8>, RtErr> {
    let mut f = File::open(path).map_err(|e| RtErr::Io("open cert", e))?;
    let mut raw = Vec::new();
    let mut buf = [0u8; 1024];
    loop {
        let n = f.read(&mut buf).map_err(|e| RtErr::Io("read cert", e))?;
        if n == 0 {
            break;
        }
        if raw.len() + n > 4096 {
            return Err(RtErr::Msg("certificate file exceeds 4096 bytes"));
        }
        raw.extend_from_slice(&buf[..n]);
    }
    let _ = MoteCert::decode(&raw)?;
    Ok(raw)
}

#[cold]
#[inline(never)]
pub fn load_subject_pubkey(arg: &str) -> Result<[u8; 32], String> {
    if let Ok(pk) = hex_decode_32(arg.trim()) {
        return Ok(pk);
    }
    if let Ok(txt) = read_text_bounded(arg, MAX_AUTH_FILE_BYTES, "read subject pub") {
        let (ed_keys, sk_keys) = crate::openssh_compat::parse_authorized_keys_all(&txt)
            .map_err(|e| e.to_string())?;
        if let Some(first) = ed_keys.first() {
            return Ok(*first);
        }
        if let Some(first_sk) = sk_keys.first() {
            return Ok(first_sk.pub_key);
        }
    }
    Err("subject must be a 64-hex Ed25519 public key or .pub file".into())
}

#[cold]
#[inline(never)]
pub fn issue_cert_to_file(
    ca_key: &IdentityKey,
    subject_pub: [u8; 32],
    serial: u64,
    ttl_secs: u64,
    caps_mask: u32,
    allowed_cmd_prefix: &str,
    out_path: &Path,
) -> Result<MoteCert, String> {
    issue_cert_to_file_inner(
        ca_key,
        subject_pub,
        serial,
        ttl_secs,
        caps_mask,
        allowed_cmd_prefix,
        out_path,
    )
    .map_err(fmt_rt_err)
}

#[cold]
#[inline(never)]
fn issue_cert_to_file_inner(
    ca_key: &IdentityKey,
    subject_pub: [u8; 32],
    serial: u64,
    ttl_secs: u64,
    caps_mask: u32,
    allowed_cmd_prefix: &str,
    out_path: &Path,
) -> Result<MoteCert, RtErr> {
    if ttl_secs == 0 {
        return Err(RtErr::Msg("certificate --ttl must be >= 1 second"));
    }
    if !allowed_cmd_prefix.is_empty()
        && crate::mote2_crypto::authorize_capability(
            CAP_EXEC,
            CAP_EXEC,
            allowed_cmd_prefix,
            allowed_cmd_prefix,
        )
        .is_err()
    {
        return Err(RtErr::Msg(
            "invalid --cmd-prefix: contains disallowed shell metacharacters or control bytes",
        ));
    }
    let now_s = wall_unix_seconds();
    let valid_before_s = now_s
        .checked_add(ttl_secs)
        .ok_or("certificate ttl overflow")?;
    let cert = MoteCert::issue(
        ca_key,
        subject_pub,
        serial,
        now_s,
        valid_before_s,
        caps_mask,
        allowed_cmd_prefix,
    )?;
    let encoded = cert.encode()?;
    let mut f = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(out_path)
        .map_err(|e| RtErr::Io("write cert", e))?;
    f.write_all(&encoded)
        .map_err(|e| RtErr::Io("write cert", e))?;
    f.flush().map_err(|e| RtErr::Io("flush cert", e))?;
    Ok(cert)
}
