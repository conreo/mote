//! Live MOTE/2 Cross-Platform Runtime (Linux, macOS, Windows):
//! - Binary-clean non-interactive `exec-serve` / `exec` over TCP/443 PQ hybrid handshake
//!   (R1 direct argv for restricted grants, R2 UTC `SystemTime`, R7 binary stdout+stderr,
//!   R8 concurrent bounded 16 MiB pipe drain, R9 single-shot immediate exit & `req_id` correlation)
//! - OpenSSH `ssh-ed25519` key & `authorized_keys` loader + `SSH_AUTH_SOCK` agent support
//! - Optional `MOTE_KNOWN_HOSTS` host-key & `@revoked` verification
//! - MOTE/2 benchmark report (`bench-v2`) with warmed PQ handshake & AEAD round-trip medians

use std::collections::VecDeque;
use std::fs::File;
use std::io::{self, IsTerminal, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use zeroize::{Zeroize, Zeroizing};

use crate::crypto::{random_bytes, CryptoError, IdentityKey, MAX_UDP_PACKET};
use crate::dict::DictCodec;
use crate::mote2_crypto::{
    authorize_capability, compute_audit_hash, decode_cookie_retry, split_safe_argv, verify_ed25519,
    ClientHandshakeV2, HandshakeReassembler, Mote2CryptoError, MoteCert, SealV2Flags,
    SessionKeysV2, CAP_ALL_INTERACTIVE, CAP_EXEC, HS2_MSG_CLIENT_CONFIRM, HS2_MSG_CLIENT_HELLO,
    HS2_MSG_SERVER_HELLO, MAX_TCP_PACKET, PKT_V2_HANDSHAKE_FRAG, PKT_V2_PUBKEY_PROBE, PROTO_V2,
};
use crate::mote2_features::{
    decode_mote2_frame, encode_mote2_frame, format_agent_record_json, Mote2DaemonHub, Mote2Frame,
    TcpFrameBuffer, MAX_TCP_EXT_DATA, OWNER_HUMAN, STREAM_STDERR, STREAM_STDIN, STREAM_STDOUT,
};
use crate::openssh_compat::{
    format_openssh_ed25519_pub, parse_authorized_keys_all, parse_authorized_keys_mixed,
    parse_openssh_ed25519_private_key_prompt, parse_openssh_sk_ed25519_key_handle_pub,
    parse_openssh_sk_ed25519_pub, parse_target_spec, resolve_host_addr, resolve_ssh_config,
    ssh_agent_list_identities, ssh_agent_sign_ed25519, ssh_agent_sign_sk_ed25519,
    verify_known_hosts, AgentIdentity, OpenSshError, SkAuthorizedKey, SkEd25519PubKey,
};
use crate::session::ProtocolError;
use crate::varint::{hex_decode_32, CodecError};

pub const MAX_EXEC_CAPTURE_BYTES: usize = 16_777_216;
const MAX_KEY_FILE_BYTES: usize = 65_536;
pub(crate) const MAX_AUTH_FILE_BYTES: usize = 1_048_576;
pub(crate) const EXEC_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
pub(crate) const EXEC_IO_TIMEOUT: Duration = Duration::from_secs(30);

static CLIENT_BATCH_MODE: AtomicBool = AtomicBool::new(false);
static CLIENT_QUIET_MODE: AtomicBool = AtomicBool::new(false);
static CLIENT_STDIN_NULL: AtomicBool = AtomicBool::new(false);
static CLIENT_CONNECT_TIMEOUT_SECS: AtomicU64 = AtomicU64::new(0);

pub fn set_client_batch_mode(enabled: bool) {
    CLIENT_BATCH_MODE.store(enabled, Ordering::Release);
}

pub fn client_batch_mode() -> bool {
    CLIENT_BATCH_MODE.load(Ordering::Acquire)
}

pub fn set_client_quiet_mode(enabled: bool) {
    CLIENT_QUIET_MODE.store(enabled, Ordering::Release);
}

pub fn client_quiet_mode() -> bool {
    CLIENT_QUIET_MODE.load(Ordering::Acquire)
}

pub fn set_client_stdin_null(enabled: bool) {
    CLIENT_STDIN_NULL.store(enabled, Ordering::Release);
}

pub fn client_stdin_null() -> bool {
    CLIENT_STDIN_NULL.load(Ordering::Acquire)
}

pub fn set_client_connect_timeout(timeout: Option<Duration>) {
    let secs = timeout.map(|d| d.as_secs().clamp(1, 3600)).unwrap_or(0);
    CLIENT_CONNECT_TIMEOUT_SECS.store(secs, Ordering::Release);
}

pub fn client_connect_timeout_override() -> Option<Duration> {
    let secs = CLIENT_CONNECT_TIMEOUT_SECS.load(Ordering::Acquire);
    (secs > 0).then(|| Duration::from_secs(secs))
}

pub fn client_connect_timeout() -> Duration {
    client_connect_timeout_override().unwrap_or(EXEC_HANDSHAKE_TIMEOUT)
}

pub(crate) enum RtErr {
    Io(&'static str, io::Error),
    V2(Mote2CryptoError),
    V1(CryptoError),
    Ssh(OpenSshError),
    Codec(CodecError),
    Proto(ProtocolError),
    Msg(&'static str),
    Owned(String),
}

impl From<Mote2CryptoError> for RtErr {
    fn from(e: Mote2CryptoError) -> Self {
        Self::V2(e)
    }
}
impl From<CryptoError> for RtErr {
    fn from(e: CryptoError) -> Self {
        Self::V1(e)
    }
}
impl From<OpenSshError> for RtErr {
    fn from(e: OpenSshError) -> Self {
        Self::Ssh(e)
    }
}
impl From<CodecError> for RtErr {
    fn from(e: CodecError) -> Self {
        Self::Codec(e)
    }
}
impl From<ProtocolError> for RtErr {
    fn from(e: ProtocolError) -> Self {
        Self::Proto(e)
    }
}
impl From<&'static str> for RtErr {
    fn from(s: &'static str) -> Self {
        Self::Msg(s)
    }
}
impl From<String> for RtErr {
    fn from(s: String) -> Self {
        Self::Owned(s)
    }
}

#[cold]
#[inline(never)]
pub(crate) fn fmt_rt_err(e: RtErr) -> String {
    match e {
        RtErr::Io(ctx, ioe) => format!("{ctx}: {ioe}"),
        RtErr::V2(err) => err.to_string(),
        RtErr::V1(err) => err.to_string(),
        RtErr::Ssh(err) => err.to_string(),
        RtErr::Codec(err) => err.to_string(),
        RtErr::Proto(err) => err.to_string(),
        RtErr::Msg(s) => s.to_owned(),
        RtErr::Owned(s) => s,
    }
}

pub(crate) fn wall_unix_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub(crate) fn is_would_block(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut | io::ErrorKind::Interrupted
    )
}

pub(crate) fn addr_tag(a: SocketAddr) -> u64 {
    let mut h: u64 = 14695981039346656037;
    match a {
        SocketAddr::V4(v4) => {
            h = (h ^ 4).wrapping_mul(1099511628211);
            for b in v4.ip().octets() {
                h = (h ^ (b as u64)).wrapping_mul(1099511628211);
            }
        }
        SocketAddr::V6(v6) => {
            h = (h ^ 6).wrapping_mul(1099511628211);
            for b in v6.ip().octets() {
                h = (h ^ (b as u64)).wrapping_mul(1099511628211);
            }
        }
    }
    for b in a.port().to_le_bytes() {
        h = (h ^ (b as u64)).wrapping_mul(1099511628211);
    }
    h
}

pub fn read_text_file_bounded(path: &std::path::Path, limit: usize) -> Option<String> {
    path.to_str()
        .and_then(|s| read_text_bounded(s, limit, "read").ok())
}

#[cold]
#[inline(never)]
pub(crate) fn read_text_bounded(
    path: &str,
    max_bytes: usize,
    ctx: &'static str,
) -> Result<String, RtErr> {
    let mut f = File::open(path).map_err(|e| RtErr::Io(ctx, e))?;
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        match f.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                if buf.len().saturating_add(n) > max_bytes {
                    buf.zeroize();
                    return Err(RtErr::Msg("file exceeds size limit"));
                }
                buf.extend_from_slice(&chunk[..n]);
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => {
                buf.zeroize();
                return Err(RtErr::Io(ctx, e));
            }
        }
    }
    String::from_utf8(buf).map_err(|e| {
        e.into_bytes().zeroize();
        RtErr::Msg("invalid UTF-8")
    })
}

#[cold]
#[inline(never)]
pub fn load_identity_any(path: &str) -> Result<IdentityKey, String> {
    let mut text = read_text_bounded(path, MAX_KEY_FILE_BYTES, "read key").map_err(fmt_rt_err)?;
    let is_openssh = text
        .lines()
        .any(|l| l.trim() == "-----BEGIN OPENSSH PRIVATE KEY-----");
    let res = if is_openssh {
        let mut prompt_blocked: Option<&'static str> = None;
        let mut get_pass = || {
            if let Ok(env_p) = std::env::var("MOTE_KEY_PASSPHRASE") {
                Some(Zeroizing::new(env_p))
            } else if client_batch_mode() {
                prompt_blocked = Some(
                    "encrypted private key cannot prompt for passphrase in batch mode (set MOTE_KEY_PASSPHRASE or use ssh-agent)",
                );
                None
            } else if client_stdin_null() || !io::stdin().is_terminal() {
                prompt_blocked = Some(
                    "encrypted private key cannot prompt for passphrase without an interactive TTY (set MOTE_KEY_PASSPHRASE or use ssh-agent)",
                );
                None
            } else {
                let mut prompt = String::with_capacity(28 + path.len());
                prompt.push_str("Enter passphrase for key '");
                prompt.push_str(path);
                prompt.push_str("': ");
                crate::pty_sys::read_passphrase_no_echo(&prompt).ok()
            }
        };
        match parse_openssh_ed25519_private_key_prompt(&text, &mut get_pass) {
            Ok(id) => Ok(id),
            Err(OpenSshError::EncryptedKeyRequiresAgent) => match prompt_blocked {
                Some(msg) => Err(msg.to_owned()),
                None => Err(fmt_rt_err(OpenSshError::EncryptedKeyRequiresAgent.into())),
            },
            Err(e) => Err(fmt_rt_err(e.into())),
        }
    } else {
        hex_decode_32(&text)
            .map(IdentityKey::from_seed)
            .map_err(|e| fmt_rt_err(e.into()))
    };
    text.zeroize();
    res
}

pub fn load_authorized_keys_any(path: &str) -> Result<Vec<[u8; 32]>, String> {
    let text =
        read_text_bounded(path, MAX_AUTH_FILE_BYTES, "read auth keys").map_err(fmt_rt_err)?;
    parse_authorized_keys_mixed(&text).map_err(|e| fmt_rt_err(e.into()))
}

pub fn load_authorized_keys_full(
    path: &str,
) -> Result<(Vec<[u8; 32]>, Vec<SkAuthorizedKey>), String> {
    let text =
        read_text_bounded(path, MAX_AUTH_FILE_BYTES, "read auth keys").map_err(fmt_rt_err)?;
    parse_authorized_keys_all(&text).map_err(|e| fmt_rt_err(e.into()))
}

#[cfg(unix)]
mod exec_sys {
    use super::*;
    use std::ffi::CString;

    fn set_cloexec(fd: libc::c_int) {
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
        if flags >= 0 {
            let _ = unsafe { libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC) };
        }
    }

    fn set_nonblock(fd: libc::c_int) {
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        if flags >= 0 {
            let _ = unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) };
        }
    }

    fn make_pipe_cloexec() -> Result<[libc::c_int; 2], RtErr> {
        let mut fds = [-1 as libc::c_int; 2];
        if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
            return Err(RtErr::Io("pipe exec", io::Error::last_os_error()));
        }
        set_cloexec(fds[0]);
        set_cloexec(fds[1]);
        Ok(fds)
    }

    fn reap_child(pid: libc::pid_t) -> Result<libc::c_int, RtErr> {
        let mut status: libc::c_int = 0;
        loop {
            let r = unsafe { libc::waitpid(pid, &mut status, 0) };
            if r == pid {
                return Ok(status);
            }
            if r < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(RtErr::Io("wait exec", err));
            }
        }
    }

    fn read_fd_nonblock(
        fd: libc::c_int,
        dst: &mut Vec<u8>,
        open: &mut bool,
        chunk: &mut [u8; 8192],
        limit: usize,
    ) -> Result<(), &'static str> {
        loop {
            let n = unsafe { libc::read(fd, chunk.as_mut_ptr().cast(), chunk.len()) };
            if n > 0 {
                let n = n as usize;
                if dst.len().saturating_add(n) > limit {
                    return Err("exec output exceeded capture limit");
                }
                dst.extend_from_slice(&chunk[..n]);
            } else if n == 0 {
                *open = false;
                return Ok(());
            } else {
                match io::Error::last_os_error().kind() {
                    io::ErrorKind::WouldBlock => return Ok(()),
                    io::ErrorKind::Interrupted => continue,
                    _ => return Err("exec pipe read failed"),
                }
            }
        }
    }

    /// Ensures `fd` is >= 3 before dup2 onto stdio slots 0/1/2 so closed standard fds cannot collide.
    unsafe fn ensure_above_stdio(fd: libc::c_int) -> libc::c_int {
        if fd < 3 {
            let nfd = libc::fcntl(fd, libc::F_DUPFD, 3);
            if nfd >= 0 {
                libc::close(fd);
                return nfd;
            }
        }
        fd
    }

    fn close_pipe(p: [libc::c_int; 2]) {
        unsafe {
            libc::close(p[0]);
            libc::close(p[1]);
        }
    }

    #[cold]
    #[inline(never)]
    pub(super) fn run_exec_inner(
        command: &str,
        restricted: bool,
        stdin_data: &[u8],
        mut cancel: Option<&mut dyn FnMut() -> bool>,
    ) -> Result<(u32, Vec<u8>, Vec<u8>), RtErr> {
        if cancel.as_deref_mut().is_some_and(|c| c()) {
            return Err(RtErr::Msg("session revoked"));
        }
        let mut cargs: Vec<CString> = Vec::new();
        let mut ptrs: Vec<*const libc::c_char> = Vec::new();
        if restricted {
            for tok in split_safe_argv(command)? {
                cargs.push(CString::new(tok).map_err(|_| RtErr::Msg("invalid NUL in command"))?);
            }
            ptrs.reserve(cargs.len() + 1);
            for a in &cargs {
                ptrs.push(a.as_ptr());
            }
        } else {
            let sh = crate::pty_sys::resolve_default_shell();
            cargs.push(CString::new(sh).map_err(|_| RtErr::Msg("invalid NUL in shell"))?);
            cargs.push(CString::new(command).map_err(|_| RtErr::Msg("invalid NUL in command"))?);
            ptrs.push(cargs[0].as_ptr());
            ptrs.push(c"-c".as_ptr());
            ptrs.push(cargs[1].as_ptr());
        }
        ptrs.push(core::ptr::null());

        let in_p = if !stdin_data.is_empty() {
            Some(make_pipe_cloexec()?)
        } else {
            None
        };
        let mut opened: Vec<[libc::c_int; 2]> = Vec::with_capacity(4);
        if let Some(ip) = in_p {
            opened.push(ip);
        }
        let mut next_pipe = || -> Result<[libc::c_int; 2], RtErr> {
            match make_pipe_cloexec() {
                Ok(p) => {
                    opened.push(p);
                    Ok(p)
                }
                Err(e) => {
                    for p in opened.drain(..) {
                        close_pipe(p);
                    }
                    Err(e)
                }
            }
        };
        let out_p = next_pipe()?;
        let err_p = next_pipe()?;
        let exec_p = next_pipe()?;

        let pid = unsafe { libc::fork() };
        if pid < 0 {
            let err = io::Error::last_os_error();
            for p in opened {
                close_pipe(p);
            }
            return Err(RtErr::Io("spawn exec", err));
        }

        if pid == 0 {
            unsafe {
                libc::close(out_p[0]);
                libc::close(err_p[0]);
                libc::close(exec_p[0]);
                if let Some(ip) = in_p {
                    libc::close(ip[1]);
                }

                let ir = in_p.map(|ip| ensure_above_stdio(ip[0]));
                let ow = ensure_above_stdio(out_p[1]);
                let ew = ensure_above_stdio(err_p[1]);
                let xw = ensure_above_stdio(exec_p[1]);
                set_cloexec(xw);

                if let Some(rfd) = ir {
                    let _ = libc::dup2(rfd, 0);
                    libc::close(rfd);
                } else {
                    let dn = libc::open(c"/dev/null".as_ptr(), libc::O_RDONLY);
                    if dn > 0 {
                        let _ = libc::dup2(dn, 0);
                        libc::close(dn);
                    }
                }
                let _ = libc::dup2(ow, 1);
                let _ = libc::dup2(ew, 2);
                libc::close(ow);
                libc::close(ew);

                libc::execvp(ptrs[0], ptrs.as_ptr());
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
            libc::close(err_p[1]);
            libc::close(exec_p[1]);
            if let Some(ip) = in_p {
                libc::close(ip[0]);
            }
        }

        // Check if child reported an execvp errno before closing exec_p[0].
        let mut errno_bytes = [0u8; 4];
        let mut got_errno = 0usize;
        while got_errno < 4 {
            let n = unsafe {
                libc::read(
                    exec_p[0],
                    errno_bytes[got_errno..].as_mut_ptr().cast(),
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

        if got_errno == 4 {
            unsafe {
                if let Some(ip) = in_p {
                    libc::close(ip[1]);
                }
                libc::close(out_p[0]);
                libc::close(err_p[0]);
            }
            let _ = reap_child(pid);
            let child_err = io::Error::from_raw_os_error(i32::from_ne_bytes(errno_bytes));
            return Err(RtErr::Io("spawn exec", child_err));
        }

        let mut in_fd = in_p.map(|ip| {
            set_nonblock(ip[1]);
            ip[1]
        });
        let mut in_off = 0usize;
        let out_fd = out_p[0];
        let err_fd = err_p[0];
        set_nonblock(out_fd);
        set_nonblock(err_fd);

        let mut out_buf = Vec::new();
        let mut err_buf = Vec::new();
        let mut out_open = true;
        let mut err_open = true;
        let mut chunk = [0u8; 8192];
        let mut drain_err: Option<&'static str> = None;

        let poll_timeout_ms = if cancel.is_some() { 50 } else { -1 };
        while (in_fd.is_some() || out_open || err_open) && drain_err.is_none() {
            if cancel.as_deref_mut().is_some_and(|c| c()) {
                drain_err = Some("session revoked");
                break;
            }
            let mut pfds = [
                libc::pollfd {
                    fd: -1,
                    events: 0,
                    revents: 0,
                };
                3
            ];
            let mut nfds = 0usize;
            let in_slot = if let Some(fd) = in_fd {
                pfds[nfds] = libc::pollfd {
                    fd,
                    events: libc::POLLOUT,
                    revents: 0,
                };
                let s = nfds;
                nfds += 1;
                Some(s)
            } else {
                None
            };
            let out_slot = if out_open {
                pfds[nfds] = libc::pollfd {
                    fd: out_fd,
                    events: libc::POLLIN,
                    revents: 0,
                };
                let s = nfds;
                nfds += 1;
                Some(s)
            } else {
                None
            };
            let err_slot = if err_open {
                pfds[nfds] = libc::pollfd {
                    fd: err_fd,
                    events: libc::POLLIN,
                    revents: 0,
                };
                let s = nfds;
                nfds += 1;
                Some(s)
            } else {
                None
            };
            let rc = unsafe { libc::poll(pfds.as_mut_ptr(), nfds as libc::nfds_t, poll_timeout_ms) };
            if rc == 0 {
                continue;
            }
            if rc < 0 {
                if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                drain_err = Some("exec poll failed");
                break;
            }
            if let (Some(s), Some(fd)) = (in_slot, in_fd) {
                if pfds[s].revents != 0 {
                    if (pfds[s].revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL)) != 0 {
                        unsafe { libc::close(fd) };
                        in_fd = None;
                    } else if in_off < stdin_data.len() {
                        let w = unsafe {
                            libc::write(
                                fd,
                                stdin_data[in_off..].as_ptr().cast(),
                                (stdin_data.len() - in_off).min(16_384),
                            )
                        };
                        if w > 0 {
                            in_off += w as usize;
                            if in_off >= stdin_data.len() {
                                unsafe { libc::close(fd) };
                                in_fd = None;
                            }
                        } else if w < 0 {
                            let k = io::Error::last_os_error().kind();
                            if k != io::ErrorKind::WouldBlock && k != io::ErrorKind::Interrupted {
                                unsafe { libc::close(fd) };
                                in_fd = None;
                            }
                        }
                    } else {
                        unsafe { libc::close(fd) };
                        in_fd = None;
                    }
                }
            }
            if let Some(s) = out_slot {
                if pfds[s].revents != 0 {
                    if (pfds[s].revents & libc::POLLNVAL) != 0 {
                        drain_err = Some("exec pipe read failed");
                    } else if let Err(msg) = read_fd_nonblock(
                        out_fd,
                        &mut out_buf,
                        &mut out_open,
                        &mut chunk,
                        MAX_EXEC_CAPTURE_BYTES,
                    ) {
                        drain_err = Some(msg);
                    }
                }
            }
            if drain_err.is_none() {
                if let Some(s) = err_slot {
                    if pfds[s].revents != 0 {
                        if (pfds[s].revents & libc::POLLNVAL) != 0 {
                            drain_err = Some("exec pipe read failed");
                        } else if let Err(msg) = read_fd_nonblock(
                            err_fd,
                            &mut err_buf,
                            &mut err_open,
                            &mut chunk,
                            MAX_EXEC_CAPTURE_BYTES,
                        ) {
                            drain_err = Some(msg);
                        }
                    }
                }
            }
        }

        unsafe {
            if let Some(fd) = in_fd {
                libc::close(fd);
            }
            libc::close(out_fd);
            libc::close(err_fd);
        }

        if let Some(msg) = drain_err {
            unsafe { libc::kill(pid, libc::SIGKILL) };
            let _ = reap_child(pid);
            return Err(RtErr::Msg(msg));
        }

        let status = reap_child(pid)?;
        let code = if libc::WIFEXITED(status) {
            libc::WEXITSTATUS(status) as u32
        } else if libc::WIFSIGNALED(status) {
            128u32.saturating_add(libc::WTERMSIG(status) as u32)
        } else {
            1
        };
        Ok((code, out_buf, err_buf))
    }
}

#[cfg(not(unix))]
mod exec_sys {
    use super::*;
    use std::process::{ChildStderr, ChildStdout, Command, Stdio};
    use std::sync::Mutex;

    fn read_pipe_bounded<R: Read>(mut reader: R, limit: usize) -> Result<Vec<u8>, &'static str> {
        let mut out = Vec::new();
        let mut chunk = [0u8; 8192];
        loop {
            match reader.read(&mut chunk) {
                Ok(0) => return Ok(out),
                Ok(n) => {
                    if out.len().saturating_add(n) > limit {
                        return Err("exec output exceeded capture limit");
                    }
                    out.extend_from_slice(&chunk[..n]);
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => return Err("exec pipe read failed"),
            }
        }
    }

    fn drain_child_pipes_bounded(
        child: &mut std::process::Child,
        stdout_pipe: ChildStdout,
        stderr_pipe: ChildStderr,
        limit: usize,
    ) -> Result<(Vec<u8>, Vec<u8>), RtErr> {
        let child_mu = Mutex::new(child);
        let (stdout_res, stderr_res) = std::thread::scope(|s| {
            let err_handle = s.spawn(|| {
                let r = read_pipe_bounded(stderr_pipe, limit);
                if r.is_err() {
                    if let Ok(mut c) = child_mu.lock() {
                        let _ = c.kill();
                    }
                }
                r
            });
            let out_r = read_pipe_bounded(stdout_pipe, limit);
            if out_r.is_err() {
                if let Ok(mut c) = child_mu.lock() {
                    let _ = c.kill();
                }
            }
            let err_r = err_handle
                .join()
                .unwrap_or(Err("exec stderr reader panicked"));
            (out_r, err_r)
        });
        let child = child_mu
            .into_inner()
            .map_err(|_| RtErr::Msg("exec process lock poisoned"))?;
        match (stdout_res, stderr_res) {
            (Ok(o), Ok(e)) => Ok((o, e)),
            (Err(msg), _) | (_, Err(msg)) => {
                let _ = child.kill();
                let _ = child.wait();
                Err(RtErr::Msg(msg))
            }
        }
    }

    pub(super) fn run_exec_inner(
        command: &str,
        restricted: bool,
        stdin_data: &[u8],
        mut cancel: Option<&mut dyn FnMut() -> bool>,
    ) -> Result<(u32, Vec<u8>, Vec<u8>), RtErr> {
        if cancel.as_deref_mut().is_some_and(|c| c()) {
            return Err(RtErr::Msg("session revoked"));
        }
        let mut cmd = if restricted {
            let argv = split_safe_argv(command)?;
            let mut c = Command::new(argv[0]);
            for a in &argv[1..] {
                c.arg(a);
            }
            c
        } else {
            let mut c = Command::new("cmd.exe");
            c.arg("/C").arg(command);
            c
        };
        let mut child = cmd
            .stdin(if stdin_data.is_empty() {
                Stdio::null()
            } else {
                Stdio::piped()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| RtErr::Io("spawn exec", e))?;
        let stdin_pipe = child.stdin.take();
        let stdout_pipe = child.stdout.take().ok_or("missing exec stdout pipe")?;
        let stderr_pipe = child.stderr.take().ok_or("missing exec stderr pipe")?;
        let (stdout_b, stderr_b) = std::thread::scope(|s| {
            if let Some(mut sp) = stdin_pipe {
                s.spawn(move || {
                    let _ = sp.write_all(stdin_data);
                });
            }
            drain_child_pipes_bounded(&mut child, stdout_pipe, stderr_pipe, MAX_EXEC_CAPTURE_BYTES)
        })?;
        let status = child.wait().map_err(|e| RtErr::Io("wait exec", e))?;
        Ok((status.code().unwrap_or(1) as u32, stdout_b, stderr_b))
    }
}

/// R1 + R8: Runs a non-interactive command draining stdout & stderr concurrently via OS pipes
/// with a strict 16 MiB per-stream capture ceiling (failing closed on overflow, direct argv
/// without shell when `restricted == true`).
pub fn run_noninteractive_exec(
    command: &str,
    restricted: bool,
) -> Result<(u32, Vec<u8>, Vec<u8>), String> {
    exec_sys::run_exec_inner(command, restricted, &[], None).map_err(fmt_rt_err)
}

pub fn run_noninteractive_exec_with_stdin(
    command: &str,
    restricted: bool,
    stdin_data: &[u8],
) -> Result<(u32, Vec<u8>, Vec<u8>), String> {
    exec_sys::run_exec_inner(command, restricted, stdin_data, None).map_err(fmt_rt_err)
}

#[cfg(unix)]
pub(crate) fn run_noninteractive_exec_cancellable(
    command: &str,
    restricted: bool,
    stdin_data: &[u8],
    cancel: &mut dyn FnMut() -> bool,
) -> Result<(u32, Vec<u8>, Vec<u8>), String> {
    exec_sys::run_exec_inner(command, restricted, stdin_data, Some(cancel)).map_err(fmt_rt_err)
}

static LOOPBACK_JUMP_MAP: std::sync::OnceLock<
    std::sync::Mutex<Vec<(SocketAddr, String, u16)>>,
> = std::sync::OnceLock::new();

fn jump_map() -> &'static std::sync::Mutex<Vec<(SocketAddr, String, u16)>> {
    LOOPBACK_JUMP_MAP.get_or_init(|| std::sync::Mutex::new(Vec::new()))
}

/// Scoped registry mapping a local ProxyJump relay socket (`127.0.0.1:<ephemeral>`) to its
/// logical destination `(host, port)` across all spawned worker threads (`-L`, `-D`, `cp`, `exec`).
pub struct LogicalKnownHostsGuard {
    relay_addr: SocketAddr,
}

impl LogicalKnownHostsGuard {
    pub fn enter(relay_addr: SocketAddr, host: String, port: u16) -> Self {
        if let Ok(mut g) = jump_map().lock() {
            g.retain(|(a, _, _)| *a != relay_addr);
            g.push((relay_addr, host, port));
        }
        Self { relay_addr }
    }
}

impl Drop for LogicalKnownHostsGuard {
    fn drop(&mut self) {
        if let Ok(mut g) = jump_map().lock() {
            g.retain(|(a, _, _)| *a != self.relay_addr);
        }
    }
}

#[inline(never)]
pub(crate) fn verify_env_known_hosts(
    host: &str,
    port: u16,
    expected_server_pub: &[u8; 32],
) -> Result<(), RtErr> {
    if let Ok(kh_path) = std::env::var("MOTE_KNOWN_HOSTS") {
        let trimmed = kh_path.trim();
        if !trimmed.is_empty() {
            let kh_text = read_text_bounded(trimmed, MAX_AUTH_FILE_BYTES, "read known_hosts")?;
            let mapped = host.parse::<std::net::IpAddr>().ok().and_then(|ip| {
                let sa = SocketAddr::new(ip, port);
                jump_map()
                    .lock()
                    .ok()?
                    .iter()
                    .find(|(a, _, _)| *a == sa)
                    .map(|(_, lh, lp)| (lh.clone(), *lp))
            });
            if let Some((lhost, lport)) = mapped {
                verify_known_hosts(&kh_text, &lhost, lport, expected_server_pub)?;
            } else {
                verify_known_hosts(&kh_text, host, port, expected_server_pub)?;
            }
        }
    }
    Ok(())
}

pub(crate) enum ClientAuthSource {
    Local(IdentityKey),
    AgentEd25519(String, [u8; 32]),
    AgentSkEd25519(String, SkEd25519PubKey),
}

#[cold]
#[inline(never)]
pub(crate) fn resolve_client_auth(key_or_agent: &str) -> Result<ClientAuthSource, RtErr> {
    if key_or_agent == "grant" {
        let tok = Zeroizing::new(
            std::env::var("MOTE_GRANT").map_err(|_| "MOTE_GRANT environment variable not set")?,
        );
        let decoded = crate::pairing::decode_ephemeral_grant(&tok, wall_unix_seconds())
            .map_err(RtErr::Owned)?;
        return Ok(ClientAuthSource::Local(decoded.ephemeral_id));
    }
    if key_or_agent == "agent" {
        let sock = std::env::var("SSH_AUTH_SOCK").map_err(|_| "SSH_AUTH_SOCK not set")?;
        let ids = ssh_agent_list_identities(&sock)?;
        return match ids.into_iter().next() {
            Some(AgentIdentity::Ed25519(pk)) => Ok(ClientAuthSource::AgentEd25519(sock, pk)),
            Some(AgentIdentity::SkEd25519(sk)) => Ok(ClientAuthSource::AgentSkEd25519(sock, sk)),
            None => Err(RtErr::Msg("no ssh-ed25519 or sk-ssh-ed25519 key in ssh-agent")),
        };
    }
    let mut text = read_text_bounded(key_or_agent, MAX_KEY_FILE_BYTES, "read key")?;
    let sk_opt = if text
        .lines()
        .any(|l| l.trim() == "-----BEGIN OPENSSH PRIVATE KEY-----")
    {
        parse_openssh_sk_ed25519_key_handle_pub(&text).ok()
    } else if text.contains(crate::openssh_compat::SK_ED25519_ALGO) {
        parse_openssh_sk_ed25519_pub(text.trim())
            .ok()
            .map(|a| SkEd25519PubKey {
                pub_key: a.pub_key,
                application: a.application,
            })
    } else {
        None
    };
    text.zeroize();
    if let Some(sk) = sk_opt {
        let sock = std::env::var("SSH_AUTH_SOCK")
            .map_err(|_| "FIDO2 hardware key requires ssh-agent (SSH_AUTH_SOCK not set)")?;
        return Ok(ClientAuthSource::AgentSkEd25519(sock, sk));
    }
    Ok(ClientAuthSource::Local(load_identity_any(key_or_agent)?))
}

#[inline(never)]
#[allow(clippy::too_many_arguments)]
pub(crate) fn build_pq_client_hello(
    auth: &ClientAuthSource,
    expected_server_pub: [u8; 32],
    nonce: [u8; 16],
    cookie: [u8; 16],
    requested_caps: u32,
    session_name: &str,
    cert_bytes: &[u8],
) -> Result<(ClientHandshakeV2, Vec<Vec<u8>>), RtErr> {
    let x_sk = Zeroizing::new(random_bytes::<32>()?);
    let kem_d = Zeroizing::new(random_bytes::<32>()?);
    let kem_z = Zeroizing::new(random_bytes::<32>()?);
    match auth {
        ClientAuthSource::AgentEd25519(sock_path, pub_key) => {
            let (mut hs, sign_msg) = ClientHandshakeV2::prepare_external(
                *pub_key,
                expected_server_pub,
                *x_sk,
                *kem_d,
                *kem_z,
                nonce,
                cookie,
                requested_caps,
                session_name,
                cert_bytes,
            )?;
            let sig = ssh_agent_sign_ed25519(sock_path, pub_key, &sign_msg)?;
            let frags = hs.attach_external_sig(&sig)?;
            Ok((hs, frags))
        }
        ClientAuthSource::AgentSkEd25519(sock_path, sk_key) => {
            let (mut hs, sign_msg) = ClientHandshakeV2::prepare_external_sk(
                sk_key.pub_key,
                expected_server_pub,
                *x_sk,
                *kem_d,
                *kem_z,
                nonce,
                cookie,
                requested_caps,
                session_name,
                cert_bytes,
            )?;
            let sk_sig = ssh_agent_sign_sk_ed25519(sock_path, sk_key, &sign_msg)?;
            let frags = hs.attach_external_sk_sig(&sk_key.application, &sk_sig)?;
            Ok((hs, frags))
        }
        ClientAuthSource::Local(cid) => Ok(ClientHandshakeV2::start(
            cid,
            expected_server_pub,
            *x_sk,
            *kem_d,
            *kem_z,
            nonce,
            cookie,
            requested_caps,
            session_name,
            cert_bytes,
        )?),
    }
}

#[inline(never)]
pub(crate) fn write_tcp_frame(conn: &mut TcpStream, pkt: &[u8]) -> Result<(), RtErr> {
    if pkt.is_empty() || pkt.len() > MAX_TCP_PACKET {
        return Err(RtErr::V2(Mote2CryptoError::PacketTooLarge));
    }
    let len_hdr = (pkt.len() as u16).to_be_bytes();
    conn.write_all(&len_hdr)
        .map_err(|e| RtErr::Io("tcp send", e))?;
    conn.write_all(pkt).map_err(|e| RtErr::Io("tcp send", e))
}

/// Stateful encrypted TCP/443 MOTE/2 channel holding reusable buffers in one place.
pub(crate) struct TcpV2Channel {
    pub conn: TcpStream,
    pub keys: SessionKeysV2,
    pub codec: DictCodec,
    pub tb: TcpFrameBuffer,
    pub pending: VecDeque<Vec<u8>>,
    pub epoch: Instant,
    pub is_server: bool,
    raw_buf: Vec<u8>,
    comp_buf: Vec<u8>,
    pkt_buf: Vec<u8>,
    open_buf: Vec<u8>,
    decomp_buf: Vec<u8>,
    rx_buf: [u8; 8192],
}

#[inline(never)]
pub(crate) fn new_daemon_hub(
    server_id: IdentityKey,
    cookie_secret: [u8; 32],
    require_cookie: bool,
    authorized_clients: Vec<[u8; 32]>,
    trusted_cas: Vec<[u8; 32]>,
) -> Mote2DaemonHub {
    Mote2DaemonHub::new(
        server_id,
        cookie_secret,
        require_cookie,
        authorized_clients,
        trusted_cas,
    )
}

impl TcpV2Channel {
    #[inline(never)]
    pub fn new(
        conn: TcpStream,
        keys: SessionKeysV2,
        tb: TcpFrameBuffer,
        pending: VecDeque<Vec<u8>>,
        epoch: Instant,
        is_server: bool,
    ) -> Self {
        Self {
            conn,
            keys,
            codec: DictCodec::new(),
            tb,
            pending,
            epoch,
            is_server,
            raw_buf: Vec::new(),
            comp_buf: Vec::new(),
            pkt_buf: Vec::new(),
            open_buf: Vec::new(),
            decomp_buf: Vec::new(),
            rx_buf: [0u8; 8192],
        }
    }

    #[inline(never)]
    pub fn send_frame(&mut self, frame: &Mote2Frame) -> Result<(), RtErr> {
        let now_us = self.epoch.elapsed().as_micros() as u64;
        self.raw_buf.clear();
        encode_mote2_frame(frame, &mut self.raw_buf);
        let comp = self.codec.compress_into(&self.raw_buf, &mut self.comp_buf);
        let wire: &[u8] = if comp { &self.comp_buf } else { &self.raw_buf };
        self.keys.seal_tcp_packet_policy_into(
            SealV2Flags {
                is_server: self.is_server,
                compressed: comp,
            },
            wire,
            now_us,
            &mut self.pkt_buf,
        )?;
        write_tcp_frame(&mut self.conn, &self.pkt_buf)
    }

    #[inline(never)]
    pub fn open_pkt(&mut self, pkt: &[u8]) -> Result<Mote2Frame, RtErr> {
        let now_us = self.epoch.elapsed().as_micros() as u64;
        let (_, _, is_comp) =
            self.keys
                .open_tcp_packet_into(self.is_server, pkt, now_us, &mut self.open_buf)?;
        let plain: &[u8] = if is_comp {
            self.codec
                .decompress_zstd_into(&self.open_buf, &mut self.decomp_buf)?;
            &self.decomp_buf
        } else {
            &self.open_buf
        };
        Ok(decode_mote2_frame(plain)?)
    }

    #[inline(never)]
    pub fn open_raw_payload(&mut self, pkt: &[u8]) -> Result<(u32, u64, Vec<u8>), RtErr> {
        let now_us = self.epoch.elapsed().as_micros() as u64;
        let (ep, num, is_comp) =
            self.keys
                .open_tcp_packet_into(self.is_server, pkt, now_us, &mut self.open_buf)?;
        let plain = if is_comp {
            self.codec
                .decompress_zstd_into(&self.open_buf, &mut self.decomp_buf)?;
            self.decomp_buf.clone()
        } else {
            self.open_buf.clone()
        };
        Ok((ep, num, plain))
    }

    #[inline(never)]
    pub fn recv_raw_pkt(&mut self) -> Result<Option<Vec<u8>>, RtErr> {
        loop {
            if let Some(p) = self.pending.pop_front() {
                return Ok(Some(p));
            }
            let n = self
                .conn
                .read(&mut self.rx_buf)
                .map_err(|e| RtErr::Io("tcp recv", e))?;
            if n == 0 {
                return Ok(None);
            }
            for p in self.tb.push_and_drain(&self.rx_buf[..n])? {
                self.pending.push_back(p);
            }
        }
    }

    #[inline(never)]
    pub fn recv_frame(&mut self) -> Result<Option<Mote2Frame>, RtErr> {
        let Some(p) = self.recv_raw_pkt()? else {
            return Ok(None);
        };
        Ok(Some(self.open_pkt(&p)?))
    }

    #[inline(never)]
    pub fn poll_read_nonblocking(&mut self) -> Result<Option<usize>, RtErr> {
        poll_tcp_nb(&mut self.conn, &mut self.tb, &mut self.pending, &mut self.rx_buf)
    }
}

#[inline(never)]
pub(crate) fn poll_tcp_nb(
    conn: &mut TcpStream,
    tb: &mut TcpFrameBuffer,
    pending: &mut VecDeque<Vec<u8>>,
    rx_buf: &mut [u8],
) -> Result<Option<usize>, RtErr> {
    match conn.read(rx_buf) {
        Ok(0) => Ok(None),
        Ok(n) => {
            for p in tb.push_and_drain(&rx_buf[..n])? {
                pending.push_back(p);
            }
            Ok(Some(n))
        }
        Err(e) if is_would_block(&e) => Ok(Some(0)),
        Err(e) => Err(RtErr::Io("tcp recv", e)),
    }
}

pub(crate) struct ConfirmedClientMeta {
    pub client_pub: [u8; 32],
    pub auth_identity: crate::v03_ops::SessionAuthIdentity,
    pub session_name: String,
    pub granted_caps: u32,
    pub allowed_cmd_prefix: String,
    pub used_cert: bool,
    pub cert_valid_before_s: Option<u64>,
}

/// Complete server-side PQ handshake over TCP, returning confirmed client metadata,
/// `confirm_mac`, and ready `TcpV2Channel` (preserving any pipelined post-confirm frames).
#[cold]
#[inline(never)]
#[allow(clippy::type_complexity)]
pub(crate) fn accept_pq_tcp_handshake(
    mut conn: TcpStream,
    server_id: IdentityKey,
    authorized_clients: Vec<[u8; 32]>,
    authorized_sk_clients: Vec<SkAuthorizedKey>,
    trusted_cas: Vec<[u8; 32]>,
    stop: Option<&AtomicBool>,
) -> Result<Option<(ConfirmedClientMeta, Zeroizing<[u8; 32]>, TcpV2Channel)>, RtErr> {
    let _ = conn.set_nonblocking(false);
    let _ = conn.set_nodelay(true);
    let _ = conn.set_read_timeout(Some(EXEC_HANDSHAKE_TIMEOUT));
    let _ = conn.set_write_timeout(Some(EXEC_IO_TIMEOUT));
    let server_pub = server_id.public;

    let cookie_sec = Zeroizing::new(random_bytes::<32>()?);
    let mut hub = new_daemon_hub(
        server_id,
        *cookie_sec,
        false,
        authorized_clients,
        trusted_cas,
    );
    hub.authorized_sk_clients = authorized_sk_clients;
    let epoch = Instant::now();
    let mut tb = TcpFrameBuffer::new();
    let mut pending: VecDeque<Vec<u8>> = VecDeque::new();
    let mut rx = [0u8; 4096];
    let mut saw_ch = false;

    let prov = loop {
        if stop.is_some_and(|s| s.load(Ordering::Relaxed)) {
            return Ok(None);
        }
        if pending.is_empty() {
            let elapsed = epoch.elapsed();
            if elapsed >= EXEC_HANDSHAKE_TIMEOUT {
                return Err(RtErr::Msg("tcp handshake timeout"));
            }
            let _ = conn.set_read_timeout(Some(EXEC_HANDSHAKE_TIMEOUT - elapsed));
            let n = conn.read(&mut rx).map_err(|e| RtErr::Io("tcp recv", e))?;
            if n == 0 {
                return Ok(None);
            }
            for p in tb.push_and_drain(&rx[..n])? {
                pending.push_back(p);
            }
        }
        let now_us = epoch.elapsed().as_micros() as u64;
        let now_s = wall_unix_seconds();

        let mut confirmed = None;
        while let Some(p) = pending.pop_front() {
            if !saw_ch && p.len() == 2 && p[0] == PKT_V2_PUBKEY_PROBE && p[1] == PROTO_V2 {
                let mut resp = [0u8; 34];
                resp[0] = PKT_V2_PUBKEY_PROBE;
                resp[1] = PROTO_V2;
                resp[2..34].copy_from_slice(&server_pub);
                write_tcp_frame(&mut conn, &resp)?;
                let _ = conn.flush();
                return Ok(None);
            }
            if p.is_empty() || p[0] != PKT_V2_HANDSHAKE_FRAG {
                return Err(RtErr::Msg("unexpected packet before handshake confirm"));
            }
            if let Some((mtype, hsid, body)) = hub.reassembler.push(1, &p, now_us)? {
                if mtype == HS2_MSG_CLIENT_HELLO {
                    if saw_ch {
                        return Err(RtErr::Msg("duplicate ClientHello2"));
                    }
                    saw_ch = true;
                    let sx = Zeroizing::new(random_bytes::<32>()?);
                    let km = Zeroizing::new(random_bytes::<32>()?);
                    let sn = random_bytes::<16>()?;
                    let shf = hub.on_client_hello2(&body, hsid, 1, *sx, *km, sn, now_us, now_s)?;
                    for sf in &shf {
                        write_tcp_frame(&mut conn, sf)?;
                    }
                } else if mtype == HS2_MSG_CLIENT_CONFIRM {
                    confirmed = Some(hub.take_confirmed_provisional(&body, 1, now_us, now_s, false)?);
                    break;
                } else {
                    return Err(RtErr::Msg("unexpected handshake message"));
                }
            }
        }
        if let Some(c) = confirmed {
            break c;
        }
    };

    let _ = conn.set_read_timeout(Some(EXEC_IO_TIMEOUT));
    let confirm_mac = prov.confirm_mac;
    let meta = ConfirmedClientMeta {
        client_pub: prov.client_pub,
        auth_identity: prov.auth_identity,
        session_name: prov.session_name,
        granted_caps: prov.granted_caps,
        allowed_cmd_prefix: prov.allowed_cmd_prefix,
        used_cert: prov.cert_valid_before_s.is_some(),
        cert_valid_before_s: prov.cert_valid_before_s,
    };
    let ch = TcpV2Channel::new(conn, prov.keys, tb, pending, epoch, true);
    Ok(Some((meta, confirm_mac, ch)))
}

#[cold]
#[inline(never)]
pub(crate) fn connect_pq_tcp_with_cert(
    target_spec: &str,
    default_port: u16,
    key_or_agent: &str,
    expected_server_pub: [u8; 32],
    requested_caps: u32,
    session_name: &str,
    cert_bytes: &[u8],
) -> Result<(TcpV2Channel, Vec<u8>), RtErr> {
    connect_pq_tcp_with_cert_timeout(
        target_spec,
        default_port,
        key_or_agent,
        expected_server_pub,
        requested_caps,
        session_name,
        cert_bytes,
        None,
    )
}

#[cold]
#[inline(never)]
#[allow(clippy::too_many_arguments)]
pub(crate) fn connect_pq_tcp_with_cert_timeout(
    target_spec: &str,
    default_port: u16,
    key_or_agent: &str,
    expected_server_pub: [u8; 32],
    requested_caps: u32,
    session_name: &str,
    cert_bytes: &[u8],
    timeout_override: Option<Duration>,
) -> Result<(TcpV2Channel, Vec<u8>), RtErr> {
    let pt = parse_target_spec(target_spec, default_port)?;
    verify_env_known_hosts(&pt.host, pt.port, &expected_server_pub)?;
    let addr = resolve_host_addr(&pt.host, pt.port)?;

    let auth = resolve_client_auth(key_or_agent)?;
    let nonce = random_bytes::<16>()?;
    let (hs, ch_frags) = build_pq_client_hello(
        &auth,
        expected_server_pub,
        nonce,
        [0u8; 16],
        requested_caps,
        session_name,
        cert_bytes,
    )?;

    let hs_timeout = timeout_override.unwrap_or_else(client_connect_timeout);
    let hs_start = Instant::now();
    let mut conn = TcpStream::connect_timeout(&addr, hs_timeout)
        .map_err(|e| RtErr::Io("tcp connect", e))?;
    let _ = conn.set_nodelay(true);
    let rem_init = hs_timeout.saturating_sub(hs_start.elapsed());
    if rem_init.is_zero() {
        return Err(RtErr::Msg("MOTE/2 handshake timeout"));
    }
    let _ = conn.set_read_timeout(Some(rem_init));
    let _ = conn.set_write_timeout(Some(rem_init));

    for f in &ch_frags {
        write_tcp_frame(&mut conn, f)?;
    }

    let epoch = Instant::now();
    let mut tb = TcpFrameBuffer::new();
    let mut reasm = HandshakeReassembler::new();
    let mut rx = [0u8; 4096];
    let sh_bytes = loop {
        let elapsed = hs_start.elapsed();
        if elapsed >= hs_timeout {
            return Err(RtErr::Msg("MOTE/2 handshake timeout"));
        }
        let _ = conn.set_read_timeout(Some(hs_timeout - elapsed));
        let n = conn.read(&mut rx).map_err(|e| RtErr::Io("tcp recv", e))?;
        if n == 0 {
            return Err(RtErr::Msg("unexpected EOF during MOTE/2 handshake"));
        }
        let pkts = tb.push_and_drain(&rx[..n])?;
        let now_us = epoch.elapsed().as_micros() as u64;
        let mut found = None;
        for p in pkts {
            if p.is_empty() || p[0] != PKT_V2_HANDSHAKE_FRAG {
                return Err(RtErr::Msg("unexpected packet during MOTE/2 handshake"));
            }
            if let Some((mtype, hsid, body)) = reasm.push(1, &p, now_us)? {
                if mtype != HS2_MSG_SERVER_HELLO || hsid != hs.hs_id {
                    return Err(RtErr::Msg("unexpected ServerHello2"));
                }
                found = Some(body);
                break;
            }
        }
        if let Some(b) = found {
            break b;
        }
    };

    let now_est = epoch.elapsed().as_micros() as u64;
    let (keys, _, cc_frags) = hs.finish(&sh_bytes, now_est)?;
    for cf in &cc_frags {
        write_tcp_frame(&mut conn, cf)?;
    }
    let cc_first = cc_frags.into_iter().next().unwrap_or_default();
    let _ = conn.set_read_timeout(Some(EXEC_IO_TIMEOUT));
    let _ = conn.set_write_timeout(Some(EXEC_IO_TIMEOUT));
    Ok((
        TcpV2Channel::new(conn, keys, tb, VecDeque::new(), epoch, false),
        cc_first,
    ))
}

#[inline(never)]
pub(crate) fn serve_tcp_exec_req(
    ch: &mut TcpV2Channel,
    req_id: u64,
    command: &str,
    restricted: bool,
) -> Result<(), RtErr> {
    let _ = serve_tcp_exec_req_with_broker(ch, req_id, command, restricted, None, None)?;
    Ok(())
}

#[cold]
#[inline(never)]
pub(crate) fn serve_tcp_exec_req_with_broker(
    ch: &mut TcpV2Channel,
    req_id: u64,
    command: &str,
    restricted: bool,
    broker: Option<&crate::privsep::ExecBrokerClient>,
    mut rev: Option<&mut crate::v03_ops::SessionRevocationGuard<'_>>,
) -> Result<Vec<u8>, RtErr> {
    if rev
        .as_deref_mut()
        .is_some_and(crate::v03_ops::SessionRevocationGuard::is_revoked)
    {
        return Err(RtErr::Msg("session revoked"));
    }
    let mut stdin_buf = Vec::new();
    let mut stdin_done = false;
    let stdin_start = Instant::now();
    let poll_step = if rev.is_some() {
        Duration::from_millis(50)
    } else {
        EXEC_IO_TIMEOUT
    };
    let _ = ch.conn.set_read_timeout(Some(poll_step));

    while !stdin_done {
        if rev
            .as_deref_mut()
            .is_some_and(crate::v03_ops::SessionRevocationGuard::is_revoked)
        {
            return Err(RtErr::Msg("session revoked"));
        }
        if stdin_start.elapsed() >= EXEC_IO_TIMEOUT {
            return Err(RtErr::Msg("exec stdin timeout"));
        }
        if ch.pending.is_empty() {
            match ch.poll_read_nonblocking() {
                Ok(None) => return Err(RtErr::Msg("unexpected EOF before exec stdin EOF")),
                Ok(Some(0)) => {
                    if rev.is_none() {
                        return Err(RtErr::Msg("exec stdin timeout"));
                    }
                    continue;
                }
                Ok(Some(_)) => {}
                Err(e) => return Err(e),
            }
        }
        while let Some(p) = ch.pending.pop_front() {
            match ch.open_pkt(&p)? {
                Mote2Frame::ExecData {
                    req_id: rid,
                    stream: STREAM_STDIN,
                    eof,
                    data,
                } if rid == req_id => {
                    if stdin_buf.len().saturating_add(data.len()) > MAX_EXEC_CAPTURE_BYTES {
                        return Err(RtErr::Msg("exec stdin exceeded capture limit"));
                    }
                    stdin_buf.extend_from_slice(&data);
                    if eof {
                        stdin_done = true;
                        break;
                    }
                }
                _ => return Err(RtErr::Msg("unexpected frame during exec stdin")),
            }
        }
    }
    let _ = ch.conn.set_read_timeout(Some(EXEC_IO_TIMEOUT));

    if rev
        .as_deref_mut()
        .is_some_and(crate::v03_ops::SessionRevocationGuard::is_revoked)
    {
        return Err(RtErr::Msg("session revoked"));
    }

    let (code, stdout_b, stderr_b) = match (broker, rev.as_deref_mut()) {
        (Some(b), Some(r)) => {
            let mut check = || r.is_revoked();
            b.run_exec_cancellable(command, restricted, &stdin_buf, Some(&mut check))
                .map_err(RtErr::Owned)?
        }
        (Some(b), None) => b
            .run_exec(command, restricted, &stdin_buf)
            .map_err(RtErr::Owned)?,
        (None, Some(r)) => {
            let mut check = || r.is_revoked();
            exec_sys::run_exec_inner(command, restricted, &stdin_buf, Some(&mut check))?
        }
        (None, None) => exec_sys::run_exec_inner(command, restricted, &stdin_buf, None)?,
    };
    if rev.is_some_and(crate::v03_ops::SessionRevocationGuard::is_revoked) {
        return Err(RtErr::Msg("session revoked"));
    }
    for (stream, bytes) in [(STREAM_STDOUT, &stdout_b), (STREAM_STDERR, &stderr_b)] {
        let mut off = 0usize;
        while off < bytes.len() {
            let take = (bytes.len() - off).min(MAX_TCP_EXT_DATA);
            let eof = off + take >= bytes.len();
            ch.send_frame(&Mote2Frame::ExecData {
                req_id,
                stream,
                eof,
                data: bytes[off..off + take].to_vec(),
            })?;
            off += take;
        }
    }
    ch.send_frame(&Mote2Frame::ExecExit {
        req_id,
        exit_code: code,
    })?;
    let _ = ch.conn.flush();
    Ok(stdout_b)
}

pub fn run_mote2_tcp_exec_server(
    bind_addr: SocketAddr,
    server_id: IdentityKey,
    authorized_clients: Vec<[u8; 32]>,
    trusted_cas: Vec<[u8; 32]>,
) -> Result<(), String> {
    run_mote2_tcp_exec_server_inner(bind_addr, server_id, authorized_clients, trusted_cas)
        .map_err(fmt_rt_err)
}

#[cold]
#[inline(never)]
fn run_mote2_tcp_exec_server_inner(
    bind_addr: SocketAddr,
    server_id: IdentityKey,
    authorized_clients: Vec<[u8; 32]>,
    trusted_cas: Vec<[u8; 32]>,
) -> Result<(), RtErr> {
    if authorized_clients.is_empty() && trusted_cas.is_empty() {
        return Err(RtErr::V2(Mote2CryptoError::UnauthorizedPeer));
    }
    let listener = TcpListener::bind(bind_addr).map_err(|e| RtErr::Io("tcp bind", e))?;
    let (conn, _) = listener.accept().map_err(|e| RtErr::Io("tcp accept", e))?;
    let Some((link, _mac, mut ch)) = accept_pq_tcp_handshake(
        conn,
        server_id,
        authorized_clients,
        Vec::new(),
        trusted_cas,
        None,
    )?
    else {
        return Ok(());
    };
    let Some(frame) = ch.recv_frame()? else {
        return Ok(());
    };
    if let Mote2Frame::ExecReq { req_id, command } = frame {
        authorize_capability(
            link.granted_caps,
            CAP_EXEC,
            &link.allowed_cmd_prefix,
            &command,
        )?;
        let restricted = !link.allowed_cmd_prefix.is_empty();
        return serve_tcp_exec_req(&mut ch, req_id, &command, restricted);
    }
    Err(RtErr::Msg("unexpected MOTE/2 exec-serve frame"))
}

pub fn run_mote2_tcp_exec_client(
    target_spec: &str,
    key_path: &str,
    expected_server_pub: [u8; 32],
    command: &str,
) -> Result<u8, String> {
    run_mote2_tcp_exec_client_with_stdin(target_spec, key_path, expected_server_pub, command, &[])
}

pub fn run_mote2_tcp_exec_client_with_stdin(
    target_spec: &str,
    key_path: &str,
    expected_server_pub: [u8; 32],
    command: &str,
    stdin_data: &[u8],
) -> Result<u8, String> {
    run_mote2_tcp_exec_client_with_options(
        target_spec,
        key_path,
        expected_server_pub,
        command,
        stdin_data,
        &[],
    )
}

pub fn run_mote2_tcp_exec_client_with_options(
    target_spec: &str,
    key_path: &str,
    expected_server_pub: [u8; 32],
    command: &str,
    stdin_data: &[u8],
    cert_bytes: &[u8],
) -> Result<u8, String> {
    run_mote2_tcp_exec_client_inner(
        target_spec,
        key_path,
        expected_server_pub,
        command,
        stdin_data,
        cert_bytes,
    )
    .map_err(fmt_rt_err)
}

#[cold]
#[inline(never)]
fn run_mote2_tcp_exec_client_inner(
    target_spec: &str,
    key_path: &str,
    expected_server_pub: [u8; 32],
    command: &str,
    stdin_data: &[u8],
    cert_bytes: &[u8],
) -> Result<u8, RtErr> {
    let (mut ch, _) = connect_pq_tcp_with_cert(
        target_spec,
        4242,
        key_path,
        expected_server_pub,
        CAP_EXEC,
        "exec",
        cert_bytes,
    )?;

    ch.send_frame(&Mote2Frame::ExecReq {
        req_id: 1,
        command: command.to_owned(),
    })?;

    let mut in_off = 0usize;
    loop {
        let take = (stdin_data.len() - in_off).min(MAX_TCP_EXT_DATA);
        let eof = in_off + take >= stdin_data.len();
        ch.send_frame(&Mote2Frame::ExecData {
            req_id: 1,
            stream: STREAM_STDIN,
            eof,
            data: stdin_data[in_off..in_off + take].to_vec(),
        })?;
        in_off += take;
        if eof {
            break;
        }
    }

    let _ = ch.conn.set_read_timeout(None);

    let mut out_io = io::stdout().lock();
    let mut err_io = io::stderr().lock();
    loop {
        let Some(frame) = ch.recv_frame()? else {
            return Err(RtErr::Msg("unexpected EOF before ExecExit"));
        };
        match frame {
            Mote2Frame::ExecData {
                req_id: 1,
                stream: STREAM_STDOUT,
                data,
                ..
            } => out_io
                .write_all(&data)
                .map_err(|e| RtErr::Io("stdout", e))?,
            Mote2Frame::ExecData {
                req_id: 1,
                stream: STREAM_STDERR,
                data,
                ..
            } => err_io
                .write_all(&data)
                .map_err(|e| RtErr::Io("stderr", e))?,
            Mote2Frame::ExecExit {
                req_id: 1,
                exit_code,
            } => {
                let _ = out_io.flush();
                let _ = err_io.flush();
                return Ok(exit_code.min(255) as u8);
            }
            _ => return Err(RtErr::Msg("unexpected MOTE/2 exec frame")),
        }
    }
}

#[inline(never)]
pub fn sort_u64_small(v: &mut [u64]) {
    let mut gap = v.len() / 2;
    while gap > 0 {
        for i in gap..v.len() {
            let x = v[i];
            let mut j = i;
            while j >= gap && v[j - gap] > x {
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
fn feed_v2_frags(
    reasm: &mut HandshakeReassembler,
    frags: &[Vec<u8>],
    now: u64,
) -> Result<(u64, Vec<u8>, usize), RtErr> {
    let mut wire = 0usize;
    let mut got = None;
    for f in frags {
        wire += f.len();
        if let Some((_, hsid, body)) = reasm.push(1, f, now)? {
            got = Some((hsid, body));
        }
    }
    let (hsid, body) = got.ok_or("missing handshake msg")?;
    Ok((hsid, body, wire))
}

/// Shared in-memory PQ ML-KEM-768 + X25519 + Ed25519 3-message handshake helper used by both
/// `mote bench` and `mote bench-v2`.
#[cold]
#[inline(never)]
#[allow(clippy::type_complexity)]
pub fn bench_pq_handshake_pair(
    cli_id: &IdentityKey,
    srv_id: IdentityKey,
    trusted_cas: Vec<[u8; 32]>,
    cnonce: [u8; 16],
    snonce: [u8; 16],
    require_cookie: bool,
    cert_bytes: &[u8],
) -> Result<(SessionKeysV2, SessionKeysV2, [u8; 32], Vec<u8>, usize, usize), String> {
    bench_pq_handshake_pair_inner(
        cli_id,
        srv_id,
        trusted_cas,
        cnonce,
        snonce,
        require_cookie,
        cert_bytes,
    )
    .map_err(fmt_rt_err)
}

#[cold]
#[inline(never)]
#[allow(clippy::type_complexity)]
fn bench_pq_handshake_pair_inner(
    cli_id: &IdentityKey,
    srv_id: IdentityKey,
    trusted_cas: Vec<[u8; 32]>,
    cnonce: [u8; 16],
    snonce: [u8; 16],
    require_cookie: bool,
    cert_bytes: &[u8],
) -> Result<(SessionKeysV2, SessionKeysV2, [u8; 32], Vec<u8>, usize, usize), RtErr> {
    let srv_pub = srv_id.public;
    let mut hub = new_daemon_hub(
        srv_id,
        [0x99; 32],
        require_cookie,
        vec![cli_id.public],
        trusted_cas,
    );
    let mut cookie = [0u8; 16];
    let mut cookie_bytes = 0usize;
    let mut wire = 0usize;
    let (hs, sh_frags) = loop {
        let now = if cookie_bytes == 0 && require_cookie {
            1000
        } else {
            2000
        };
        let (hs, ch_frags) = ClientHandshakeV2::start(
            cli_id,
            srv_pub,
            [0xA4; 32],
            [0xA5; 32],
            [0xA6; 32],
            cnonce,
            cookie,
            CAP_ALL_INTERACTIVE,
            "main",
            cert_bytes,
        )?;
        let (hsid, ch_b, w1) = feed_v2_frags(&mut hub.reassembler, &ch_frags, now)?;
        let resp = hub.on_client_hello2(&ch_b, hsid, 1, [0xC4; 32], [0xC5; 32], snonce, now, 500)?;
        if now == 1000 {
            cookie_bytes = resp[0].len();
            cookie = decode_cookie_retry(&resp[0])?.1;
            continue;
        }
        wire += w1;
        break (hs, resp);
    };
    let mut cr = HandshakeReassembler::new();
    let (_, sh_b, w2) = feed_v2_frags(&mut cr, &sh_frags, 2500)?;
    let (cli_keys, _, cc_frags) = hs.finish(&sh_b, 3000)?;
    let (_, cc_b, w3) = feed_v2_frags(&mut hub.reassembler, &cc_frags, 3100)?;
    let (srv_keys, _, confirm_mac) = hub.take_confirmed_interactive(&cc_b, 1, 3100, 500)?;
    let cc0 = cc_frags.into_iter().next().unwrap_or_default();
    Ok((cli_keys, srv_keys, confirm_mac, cc0, wire + w2 + w3, cookie_bytes))
}

pub fn run_mote2_benchmark_report() -> Result<(), String> {
    run_mote2_benchmark_report_inner().map_err(fmt_rt_err)
}

struct BenchScratch {
    codec: DictCodec,
    raw_f: Vec<u8>,
    comp_f: Vec<u8>,
    pkt: Vec<u8>,
    open: Vec<u8>,
    decomp: Vec<u8>,
}

#[cold]
#[inline(never)]
fn bench_roundtrip_frame(
    sender: &mut SessionKeysV2,
    receiver: &mut SessionKeysV2,
    is_server: bool,
    frame: &Mote2Frame,
    now_us: u64,
    b: &mut BenchScratch,
) -> Result<(), RtErr> {
    b.raw_f.clear();
    encode_mote2_frame(frame, &mut b.raw_f);
    let comp = b.codec.compress_into(&b.raw_f, &mut b.comp_f);
    let wire: &[u8] = if comp { &b.comp_f } else { &b.raw_f };
    sender.seal_packet_policy_into(
        SealV2Flags {
            is_server,
            compressed: comp,
        },
        wire,
        now_us,
        &mut b.pkt,
    )?;
    let (_, _, is_c) = receiver.open_packet_into(!is_server, &b.pkt, now_us + 5, &mut b.open)?;
    let plain: &[u8] = if is_c {
        b.codec.decompress_zstd_into(&b.open, &mut b.decomp)?;
        &b.decomp
    } else {
        &b.open
    };
    let _ = decode_mote2_frame(plain)?;
    Ok(())
}

#[cold]
#[inline(never)]
fn run_mote2_benchmark_report_inner() -> Result<(), RtErr> {
    let srv_id = IdentityKey::from_seed([0x21; 32]);
    let ca_id = IdentityKey::from_seed([0x31; 32]);
    let cli_id = IdentityKey::from_seed([0x41; 32]);
    let srv_pub = srv_id.public;
    let ca_pub = ca_id.public;

    let mut pub_line = format_openssh_ed25519_pub(&cli_id.public, "mote2@host");
    pub_line.push('\n');
    let _ = parse_authorized_keys_mixed(&pub_line)?;
    let cfg = resolve_ssh_config("Host prod\n HostName 127.0.0.1\n Port 4242\n", "prod");
    let mut kh = String::from("[127.0.0.1]:4242 ");
    kh.push_str(&format_openssh_ed25519_pub(&srv_pub, ""));
    kh.push('\n');
    verify_known_hosts(&kh, &cfg.hostname, cfg.port, &srv_pub)?;

    let cert = MoteCert::issue(&ca_id, cli_id.public, 1, 0, 9999, CAP_ALL_INTERACTIVE, "")?;
    let cert_bytes = cert.encode()?;

    let t0 = Instant::now();
    let t_hs = Instant::now();
    let (mut cli_keys, mut srv_keys, _, _, hs_bytes, cookie_bytes) = bench_pq_handshake_pair_inner(
        &cli_id,
        IdentityKey::from_seed([0x21; 32]),
        vec![ca_pub],
        [0xB1; 16],
        [0xC6; 16],
        true,
        &cert_bytes,
    )?;
    let hs_us = t_hs.elapsed().as_micros() as u64;

    cli_keys.rekey_advance(false, 4000)?;
    let mut b = BenchScratch {
        codec: DictCodec::new(),
        raw_f: Vec::with_capacity(64),
        comp_f: Vec::with_capacity(64),
        pkt: Vec::with_capacity(MAX_UDP_PACKET),
        open: Vec::with_capacity(MAX_UDP_PACKET),
        decomp: Vec::with_capacity(MAX_UDP_PACKET),
    };

    let agent_js = format_agent_record_json("main", 1, OWNER_HUMAN, "/", "ready");
    let eh = compute_audit_hash(&[0u8; 32], 1, 4000, cli_keys.cid, "human", "auth_ok", "main");
    let sig = srv_id.sign(&eh);
    let audit_ok = verify_ed25519(&srv_pub, &eh, &sig);
    let total_us = t0.elapsed().as_micros() as u64;

    const PQ_ITERS: usize = 50;
    let mut pq_ns = [0u64; PQ_ITERS];
    for (i, slot) in pq_ns.iter_mut().enumerate() {
        let cn = [(i as u8).wrapping_add(1); 16];
        let sn = [(i as u8).wrapping_add(0x81); 16];
        let t_it = Instant::now();
        let _ = bench_pq_handshake_pair_inner(
            &cli_id,
            IdentityKey::from_seed([0x21; 32]),
            vec![ca_pub],
            cn,
            sn,
            false,
            &cert_bytes,
        )?;
        *slot = t_it.elapsed().as_nanos() as u64;
    }
    sort_u64_small(&mut pq_ns);
    let pq_med_ns = pq_ns[PQ_ITERS / 2];

    let req_frame = Mote2Frame::ExecData {
        req_id: 1,
        stream: STREAM_STDIN,
        eof: false,
        data: vec![0x4Du8; 128],
    };
    let resp_frame = Mote2Frame::ExecData {
        req_id: 1,
        stream: STREAM_STDOUT,
        eof: false,
        data: vec![0x54u8; 128],
    };
    const AEAD_ITERS: usize = 1000;
    let mut aead_ns = vec![0u64; AEAD_ITERS];
    let mut now_t = 10_000u64;
    for slot in &mut aead_ns {
        now_t += 100;
        let t_it = Instant::now();
        bench_roundtrip_frame(&mut cli_keys, &mut srv_keys, false, &req_frame, now_t, &mut b)?;
        bench_roundtrip_frame(
            &mut srv_keys,
            &mut cli_keys,
            true,
            &resp_frame,
            now_t + 20,
            &mut b,
        )?;
        *slot = t_it.elapsed().as_nanos() as u64;
    }
    sort_u64_small(&mut aead_ns);
    let aead_med_ns = aead_ns[AEAD_ITERS / 2];
    let aead_p95_ns = aead_ns[(AEAD_ITERS * 95) / 100];

    println!(
        "MOTE/2 Post-Quantum + OpenSSH-Key-Reuse Report [Rust Production]\n\
         =================================================================\n\
         \x20 ML-KEM-768 + X25519 PQ handshake: {hs_bytes} bytes ({hs_us} us, <=1200B MTU frags)\n\
         \x20 Stateless cookie retry size:      {cookie_bytes} bytes\n\
         \x20 Rekey epoch verified:             epoch={}\n\
         \x20 Agent stream JSON bytes:          {} bytes\n\
         \x20 Signed AuditLog verified?:        {audit_ok} (total {total_us} us)\n\
         Steady-State MOTE/2 Microbenchmarks (warmed):\n\
         \x20 PQ handshake 3-msg (50x med):     {}.{} us ({hs_bytes} bytes)\n\
         \x20 AEAD frame RTT (1000x med/p95):   {}.{} / {}.{} us",
        cli_keys.epoch,
        agent_js.len(),
        pq_med_ns / 1000,
        (pq_med_ns % 1000) / 100,
        aead_med_ns / 1000,
        (aead_med_ns % 1000) / 100,
        aead_p95_ns / 1000,
        (aead_p95_ns % 1000) / 100,
    );
    Ok(())
}
