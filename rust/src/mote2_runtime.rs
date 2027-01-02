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
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
#[cfg(unix)]
use std::os::fd::AsRawFd;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc;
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
    TcpFrameBuffer, EXEC_SIG_HUP, EXEC_SIG_INT, EXEC_SIG_KILL, EXEC_SIG_TERM, MAX_BLOB_SIZE,
    MAX_TCP_EXT_DATA, OWNER_HUMAN, STREAM_STDERR, STREAM_STDIN, STREAM_STDOUT, V2_FRAME_EXEC_DATA,
};
use crate::openssh_compat::{
    format_openssh_ed25519_pub, parse_authorized_keys_all, parse_authorized_keys_mixed,
    parse_authorized_keys_with_users, parse_openssh_ed25519_private_key_prompt,
    parse_openssh_sk_ed25519_key_handle_pub, parse_openssh_sk_ed25519_pub, parse_target_spec,
    resolve_host_addr, resolve_ssh_config, ssh_agent_list_identities, ssh_agent_sign_ed25519,
    ssh_agent_sign_sk_ed25519, verify_known_hosts, AgentIdentity, KeyPolicy, KeyPolicyBinding,
    KeyUserBinding, OpenSshError, ParsedAuthorizedKeys, SkAuthorizedKey, SkEd25519PubKey,
};
use crate::privsep::HostSigner;
use crate::session::ProtocolError;
use crate::varint::{encode_varint, hex_decode_32, CodecError};

pub const MAX_EXEC_CAPTURE_BYTES: usize = 16_777_216;
const MAX_EXEC_TX_BUF: usize = 131_072;
const MAX_EXEC_STDIN_BUF: usize = 65_536;
const MAX_KEY_FILE_BYTES: usize = 65_536;
pub(crate) const MAX_AUTH_FILE_BYTES: usize = 1_048_576;
pub(crate) const EXEC_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
pub(crate) const EXEC_IO_TIMEOUT: Duration = Duration::from_secs(30);

/// Ignore `SIGPIPE` on Unix so broken pipes/sockets return `EPIPE` instead of terminating
/// long-lived daemons, monitors, or streaming clients.
pub fn ignore_sigpipe() {
    #[cfg(unix)]
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_IGN);
    }
}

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

pub fn load_authorized_keys_with_users(
    path: &str,
    allow_root: bool,
) -> Result<ParsedAuthorizedKeys, String> {
    let text =
        read_text_bounded(path, MAX_AUTH_FILE_BYTES, "read auth keys").map_err(fmt_rt_err)?;
    parse_authorized_keys_with_users(&text, allow_root).map_err(|e| fmt_rt_err(e.into()))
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
        let (r, w) = crate::pty_sys::make_cloexec_pipe()
            .map_err(|e| RtErr::Io("pipe exec", e))?;
        Ok([r, w])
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
        target_user: Option<&str>,
        allow_root: bool,
    ) -> Result<(u32, Vec<u8>, Vec<u8>), RtErr> {
        if cancel.as_deref_mut().is_some_and(|c| c()) {
            return Err(RtErr::Msg("session revoked"));
        }
        crate::pty_sys::validate_root_exec_target(
            unsafe { libc::geteuid() },
            target_user,
            allow_root,
        )
        .map_err(RtErr::Msg)?;
        let user_creds = match target_user {
            Some(u) => Some(
                crate::pty_sys::resolve_target_user_creds(u, allow_root)
                    .map_err(|e| RtErr::Owned(e.to_string()))?,
            ),
            None => None,
        };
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

    /// Full-duplex non-blocking child process handle with separate stdin/stdout/stderr pipes,
    /// direct `execvp` for restricted grants, and guaranteed kill+reap on drop.
    pub(crate) struct StreamingExecProcess {
        pid: libc::pid_t,
        stdin_fd: Option<libc::c_int>,
        stdout_fd: Option<libc::c_int>,
        stderr_fd: Option<libc::c_int>,
        exit_code: Option<u32>,
        reaped: bool,
    }

    impl StreamingExecProcess {
        #[cold]
        #[inline(never)]
        pub(crate) fn spawn_with_env(
            command: &str,
            restricted: bool,
            target_user: Option<&str>,
            allow_root: bool,
            agent_sock: Option<&str>,
        ) -> Result<Self, RtErr> {
            let agent_sock_c = match agent_sock {
                Some(s) => Some(
                    CString::new(s).map_err(|_| RtErr::Msg("invalid NUL in agent socket path"))?,
                ),
                None => None,
            };
            crate::pty_sys::validate_root_exec_target(
                unsafe { libc::geteuid() },
                target_user,
                allow_root,
            )
            .map_err(RtErr::Msg)?;
            let user_creds = match target_user {
                Some(u) => Some(
                    crate::pty_sys::resolve_target_user_creds(u, allow_root)
                        .map_err(|e| RtErr::Owned(e.to_string()))?,
                ),
                None => None,
            };
            let mut cargs: Vec<CString> = Vec::new();
            let mut ptrs: Vec<*const libc::c_char> = Vec::new();
            if restricted {
                for tok in split_safe_argv(command)? {
                    cargs.push(
                        CString::new(tok).map_err(|_| RtErr::Msg("invalid NUL in command"))?,
                    );
                }
                ptrs.reserve(cargs.len() + 1);
                for a in &cargs {
                    ptrs.push(a.as_ptr());
                }
            } else {
                let sh = crate::pty_sys::resolve_default_shell();
                cargs.push(CString::new(sh).map_err(|_| RtErr::Msg("invalid NUL in shell"))?);
                cargs.push(
                    CString::new(command).map_err(|_| RtErr::Msg("invalid NUL in command"))?,
                );
                ptrs.push(cargs[0].as_ptr());
                ptrs.push(c"-c".as_ptr());
                ptrs.push(cargs[1].as_ptr());
            }
            ptrs.push(core::ptr::null());

            let mut opened: Vec<[libc::c_int; 2]> = Vec::with_capacity(4);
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
            let in_p = next_pipe()?;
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
                    let _ = libc::setpgid(0, 0);
                    libc::close(in_p[1]);
                    libc::close(out_p[0]);
                    libc::close(err_p[0]);
                    libc::close(exec_p[0]);

                    let ir = ensure_above_stdio(in_p[0]);
                    let ow = ensure_above_stdio(out_p[1]);
                    let ew = ensure_above_stdio(err_p[1]);
                    let xw = ensure_above_stdio(exec_p[1]);
                    set_cloexec(xw);

                    let _ = libc::dup2(ir, 0);
                    let _ = libc::dup2(ow, 1);
                    let _ = libc::dup2(ew, 2);
                    libc::close(ir);
                    libc::close(ow);
                    libc::close(ew);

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
                    if let Some(ref sock_c) = agent_sock_c {
                        let _ = libc::setenv(c"SSH_AUTH_SOCK".as_ptr(), sock_c.as_ptr(), 1);
                    }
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
                libc::close(in_p[0]);
                libc::close(out_p[1]);
                libc::close(err_p[1]);
                libc::close(exec_p[1]);
            }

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
                } else if n == 0 || io::Error::last_os_error().kind() != io::ErrorKind::Interrupted
                {
                    break;
                }
            }
            unsafe { libc::close(exec_p[0]) };

            if got_errno == 4 {
                unsafe {
                    libc::close(in_p[1]);
                    libc::close(out_p[0]);
                    libc::close(err_p[0]);
                }
                let _ = reap_child(pid);
                let child_err = io::Error::from_raw_os_error(i32::from_ne_bytes(errno_bytes));
                return Err(RtErr::Io("spawn exec", child_err));
            }

            set_nonblock(in_p[1]);
            set_nonblock(out_p[0]);
            set_nonblock(err_p[0]);

            Ok(Self {
                pid,
                stdin_fd: Some(in_p[1]),
                stdout_fd: Some(out_p[0]),
                stderr_fd: Some(err_p[0]),
                exit_code: None,
                reaped: false,
            })
        }

        pub(crate) fn stdin_fd(&self) -> Option<libc::c_int> {
            self.stdin_fd
        }

        pub(crate) fn stdout_fd(&self) -> Option<libc::c_int> {
            self.stdout_fd
        }

        pub(crate) fn stderr_fd(&self) -> Option<libc::c_int> {
            self.stderr_fd
        }

        pub(crate) fn close_stdin(&mut self) {
            if let Some(fd) = self.stdin_fd.take() {
                unsafe { libc::close(fd) };
            }
        }

        pub(crate) fn write_stdin_nonblocking(&mut self, data: &[u8]) -> io::Result<usize> {
            let Some(fd) = self.stdin_fd else {
                return Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "exec stdin closed",
                ));
            };
            if data.is_empty() {
                return Ok(0);
            }
            loop {
                let n = unsafe {
                    libc::write(fd, data.as_ptr().cast(), data.len().min(65_536))
                };
                if n > 0 {
                    return Ok(n as usize);
                }
                if n == 0 {
                    return Err(io::Error::from(io::ErrorKind::WouldBlock));
                }
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                if err.kind() == io::ErrorKind::WouldBlock {
                    return Err(err);
                }
                self.close_stdin();
                return Err(err);
            }
        }

        fn read_pipe_fd(fd_slot: &mut Option<libc::c_int>, buf: &mut [u8]) -> io::Result<usize> {
            let Some(fd) = *fd_slot else {
                return Ok(0);
            };
            loop {
                let n = unsafe { libc::read(fd, buf.as_mut_ptr().cast(), buf.len()) };
                if n > 0 {
                    return Ok(n as usize);
                }
                if n == 0 {
                    if let Some(cfd) = fd_slot.take() {
                        unsafe { libc::close(cfd) };
                    }
                    return Ok(0);
                }
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                if err.kind() == io::ErrorKind::WouldBlock {
                    return Err(err);
                }
                if let Some(cfd) = fd_slot.take() {
                    unsafe { libc::close(cfd) };
                }
                return Err(err);
            }
        }

        pub(crate) fn read_stdout_nonblocking(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            Self::read_pipe_fd(&mut self.stdout_fd, buf)
        }

        pub(crate) fn read_stderr_nonblocking(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            Self::read_pipe_fd(&mut self.stderr_fd, buf)
        }

        pub(crate) fn send_signal(&self, sig: u8) -> io::Result<()> {
            if self.reaped || self.exit_code.is_some() {
                return Ok(());
            }
            let signo = match sig {
                EXEC_SIG_INT => libc::SIGINT,
                EXEC_SIG_TERM => libc::SIGTERM,
                EXEC_SIG_HUP => libc::SIGHUP,
                EXEC_SIG_KILL => libc::SIGKILL,
                _ => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "invalid exec signal code",
                    ));
                }
            };
            // Signal the child's entire process group (pgid == pid via setpgid(0, 0)).
            let rc = unsafe { libc::killpg(self.pid, signo) };
            if rc != 0 {
                let err = io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::ESRCH) {
                    let rc2 = unsafe { libc::kill(self.pid, signo) };
                    if rc2 != 0 && io::Error::last_os_error().raw_os_error() != Some(libc::ESRCH) {
                        return Err(io::Error::last_os_error());
                    }
                    return Ok(());
                }
                return Err(err);
            }
            Ok(())
        }

        pub(crate) fn try_wait(&mut self) -> Option<u32> {
            if let Some(code) = self.exit_code {
                return Some(code);
            }
            if self.reaped {
                return Some(1);
            }
            let mut status: libc::c_int = 0;
            loop {
                let r = unsafe { libc::waitpid(self.pid, &mut status, libc::WNOHANG) };
                if r == self.pid {
                    self.reaped = true;
                    let code = if libc::WIFEXITED(status) {
                        libc::WEXITSTATUS(status) as u32
                    } else if libc::WIFSIGNALED(status) {
                        128u32.saturating_add(libc::WTERMSIG(status) as u32)
                    } else {
                        1
                    };
                    self.exit_code = Some(code);
                    return Some(code);
                }
                if r == 0 {
                    return None;
                }
                if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                self.reaped = true;
                self.exit_code = Some(1);
                return Some(1);
            }
        }
    }

    impl Drop for StreamingExecProcess {
        fn drop(&mut self) {
            self.close_stdin();
            if let Some(fd) = self.stdout_fd.take() {
                unsafe { libc::close(fd) };
            }
            if let Some(fd) = self.stderr_fd.take() {
                unsafe { libc::close(fd) };
            }
            if !self.reaped {
                unsafe {
                    let _ = libc::kill(-self.pid, libc::SIGKILL);
                    let _ = libc::kill(self.pid, libc::SIGKILL);
                }
                let _ = reap_child(self.pid);
                self.reaped = true;
            }
        }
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
        target_user: Option<&str>,
        allow_root: bool,
    ) -> Result<(u32, Vec<u8>, Vec<u8>), RtErr> {
        if cancel.as_deref_mut().is_some_and(|c| c()) {
            return Err(RtErr::Msg("session revoked"));
        }
        if let Some(u) = target_user {
            crate::pty_sys::validate_target_user_access(u, allow_root)
                .map_err(|e| RtErr::Owned(e.to_string()))?;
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

    /// Full-duplex streaming child process handle for non-Unix targets (Windows), using bounded
    /// `sync_channel` pipe pump threads (total <= 192 KiB) and guaranteed kill+reap on drop.
    pub(crate) struct StreamingExecProcess {
        child: std::process::Child,
        stdin_tx: Option<mpsc::SyncSender<Vec<u8>>>,
        stdout_rx: Option<mpsc::Receiver<Vec<u8>>>,
        stdout_cur: Vec<u8>,
        stdout_off: usize,
        stderr_rx: Option<mpsc::Receiver<Vec<u8>>>,
        stderr_cur: Vec<u8>,
        stderr_off: usize,
        exit_code: Option<u32>,
        reaped: bool,
    }

    impl StreamingExecProcess {
        #[cold]
        #[inline(never)]
        pub(crate) fn spawn_with_env(
            command: &str,
            restricted: bool,
            target_user: Option<&str>,
            allow_root: bool,
            agent_sock: Option<&str>,
        ) -> Result<Self, RtErr> {
            if let Some(u) = target_user {
                crate::pty_sys::validate_target_user_access(u, allow_root)
                    .map_err(|e| RtErr::Owned(e.to_string()))?;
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
            if let Some(sock) = agent_sock {
                cmd.env("SSH_AUTH_SOCK", sock);
            }
            let mut child = cmd
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .map_err(|e| RtErr::Io("spawn exec", e))?;
            let mut stdin_pipe = child.stdin.take().ok_or("missing exec stdin pipe")?;
            let mut stdout_pipe = child.stdout.take().ok_or("missing exec stdout pipe")?;
            let mut stderr_pipe = child.stderr.take().ok_or("missing exec stderr pipe")?;

            let (stdin_tx, stdin_rx) = mpsc::sync_channel::<Vec<u8>>(4);
            std::thread::spawn(move || {
                while let Ok(chunk) = stdin_rx.recv() {
                    if stdin_pipe.write_all(&chunk).is_err() {
                        break;
                    }
                }
            });

            let (stdout_tx, stdout_rx) = mpsc::sync_channel::<Vec<u8>>(4);
            std::thread::spawn(move || {
                let mut buf = vec![0u8; MAX_TCP_EXT_DATA];
                loop {
                    match stdout_pipe.read(&mut buf) {
                        Ok(0) => break,
                        Ok(n) => {
                            if stdout_tx.send(buf[..n].to_vec()).is_err() {
                                break;
                            }
                        }
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                        Err(_) => break,
                    }
                }
            });

            let (stderr_tx, stderr_rx) = mpsc::sync_channel::<Vec<u8>>(4);
            std::thread::spawn(move || {
                let mut buf = vec![0u8; MAX_TCP_EXT_DATA];
                loop {
                    match stderr_pipe.read(&mut buf) {
                        Ok(0) => break,
                        Ok(n) => {
                            if stderr_tx.send(buf[..n].to_vec()).is_err() {
                                break;
                            }
                        }
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                        Err(_) => break,
                    }
                }
            });

            Ok(Self {
                child,
                stdin_tx: Some(stdin_tx),
                stdout_rx: Some(stdout_rx),
                stdout_cur: Vec::new(),
                stdout_off: 0,
                stderr_rx: Some(stderr_rx),
                stderr_cur: Vec::new(),
                stderr_off: 0,
                exit_code: None,
                reaped: false,
            })
        }

        pub(crate) fn close_stdin(&mut self) {
            self.stdin_tx = None;
        }

        pub(crate) fn write_stdin_nonblocking(&mut self, data: &[u8]) -> io::Result<usize> {
            let Some(tx) = self.stdin_tx.as_ref() else {
                return Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "exec stdin closed",
                ));
            };
            if data.is_empty() {
                return Ok(0);
            }
            let take = data.len().min(MAX_TCP_EXT_DATA);
            match tx.try_send(data[..take].to_vec()) {
                Ok(()) => Ok(take),
                Err(mpsc::TrySendError::Full(_)) => Err(io::Error::from(io::ErrorKind::WouldBlock)),
                Err(mpsc::TrySendError::Disconnected(_)) => {
                    self.stdin_tx = None;
                    Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "exec stdin closed",
                    ))
                }
            }
        }

        fn read_chan_nonblocking(
            rx_opt: &mut Option<mpsc::Receiver<Vec<u8>>>,
            cur: &mut Vec<u8>,
            off: &mut usize,
            buf: &mut [u8],
        ) -> io::Result<usize> {
            if *off < cur.len() {
                let n = buf.len().min(cur.len() - *off);
                buf[..n].copy_from_slice(&cur[*off..*off + n]);
                *off += n;
                if *off == cur.len() {
                    cur.clear();
                    *off = 0;
                }
                return Ok(n);
            }
            let Some(rx) = rx_opt.as_ref() else {
                return Ok(0);
            };
            match rx.try_recv() {
                Ok(chunk) => {
                    let n = buf.len().min(chunk.len());
                    buf[..n].copy_from_slice(&chunk[..n]);
                    if n < chunk.len() {
                        *cur = chunk;
                        *off = n;
                    }
                    Ok(n)
                }
                Err(mpsc::TryRecvError::Empty) => Err(io::Error::from(io::ErrorKind::WouldBlock)),
                Err(mpsc::TryRecvError::Disconnected) => {
                    *rx_opt = None;
                    Ok(0)
                }
            }
        }

        pub(crate) fn read_stdout_nonblocking(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            Self::read_chan_nonblocking(
                &mut self.stdout_rx,
                &mut self.stdout_cur,
                &mut self.stdout_off,
                buf,
            )
        }

        pub(crate) fn read_stderr_nonblocking(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            Self::read_chan_nonblocking(
                &mut self.stderr_rx,
                &mut self.stderr_cur,
                &mut self.stderr_off,
                buf,
            )
        }

        pub(crate) fn send_signal(&self, sig: u8) -> io::Result<()> {
            if self.reaped || self.exit_code.is_some() {
                return Ok(());
            }
            match sig {
                EXEC_SIG_TERM | EXEC_SIG_KILL => {
                    #[cfg(windows)]
                    {
                        use std::os::windows::io::AsRawHandle;
                        let rc = unsafe {
                            windows_sys::Win32::System::Threading::TerminateProcess(
                                self.child.as_raw_handle(),
                                128u32.saturating_add(sig as u32),
                            )
                        };
                        if rc == 0 {
                            return Err(io::Error::last_os_error());
                        }
                    }
                    Ok(())
                }
                EXEC_SIG_INT | EXEC_SIG_HUP => Ok(()),
                _ => Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "invalid exec signal code",
                )),
            }
        }

        pub(crate) fn try_wait(&mut self) -> Option<u32> {
            if let Some(code) = self.exit_code {
                return Some(code);
            }
            if self.reaped {
                return Some(1);
            }
            match self.child.try_wait() {
                Ok(Some(st)) => {
                    self.reaped = true;
                    let code = st.code().unwrap_or(1) as u32;
                    self.exit_code = Some(code);
                    Some(code)
                }
                Ok(None) => None,
                Err(_) => {
                    self.reaped = true;
                    self.exit_code = Some(1);
                    Some(1)
                }
            }
        }
    }

    impl Drop for StreamingExecProcess {
        fn drop(&mut self) {
            self.stdin_tx = None;
            self.stdout_rx = None;
            self.stderr_rx = None;
            if !self.reaped {
                let _ = self.child.kill();
                let _ = self.child.wait();
                self.reaped = true;
            }
        }
    }
}

pub(crate) use exec_sys::StreamingExecProcess;

/// R1 + R8: Runs a non-interactive command draining stdout & stderr concurrently via OS pipes
/// with a strict 16 MiB per-stream capture ceiling (failing closed on overflow, direct argv
/// without shell when `restricted == true`).
pub fn run_noninteractive_exec(
    command: &str,
    restricted: bool,
) -> Result<(u32, Vec<u8>, Vec<u8>), String> {
    exec_sys::run_exec_inner(command, restricted, &[], None, None, false).map_err(fmt_rt_err)
}

pub fn run_noninteractive_exec_with_stdin(
    command: &str,
    restricted: bool,
    stdin_data: &[u8],
) -> Result<(u32, Vec<u8>, Vec<u8>), String> {
    exec_sys::run_exec_inner(command, restricted, stdin_data, None, None, false).map_err(fmt_rt_err)
}

#[cfg(unix)]
pub(crate) fn run_noninteractive_exec_cancellable_as_user(
    command: &str,
    restricted: bool,
    stdin_data: &[u8],
    cancel: &mut dyn FnMut() -> bool,
    target_user: Option<&str>,
    allow_root: bool,
) -> Result<(u32, Vec<u8>, Vec<u8>), String> {
    exec_sys::run_exec_inner(
        command,
        restricted,
        stdin_data,
        Some(cancel),
        target_user,
        allow_root,
    )
    .map_err(fmt_rt_err)
}

pub fn run_noninteractive_exec_with_stdin_as_user(
    command: &str,
    restricted: bool,
    stdin_data: &[u8],
    target_user: Option<&str>,
    allow_root: bool,
) -> Result<(u32, Vec<u8>, Vec<u8>), String> {
    exec_sys::run_exec_inner(command, restricted, stdin_data, None, target_user, allow_root)
        .map_err(fmt_rt_err)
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

#[inline(never)]
pub(crate) fn new_daemon_hub_with_signer(
    server_signer: HostSigner,
    cookie_secret: [u8; 32],
    require_cookie: bool,
    authorized_clients: Vec<[u8; 32]>,
    trusted_cas: Vec<[u8; 32]>,
) -> Mote2DaemonHub {
    Mote2DaemonHub::new_with_signer(
        server_signer,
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
    pub fn seal_frame_into(
        &mut self,
        frame: &Mote2Frame,
        compress: bool,
        wire_out: &mut Vec<u8>,
    ) -> Result<(), RtErr> {
        let now_us = self.epoch.elapsed().as_micros() as u64;
        self.raw_buf.clear();
        encode_mote2_frame(frame, &mut self.raw_buf);
        let comp = compress && self.codec.compress_into(&self.raw_buf, &mut self.comp_buf);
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
        if self.pkt_buf.is_empty() || self.pkt_buf.len() > MAX_TCP_PACKET {
            return Err(RtErr::V2(Mote2CryptoError::PacketTooLarge));
        }
        wire_out.extend_from_slice(&(self.pkt_buf.len() as u16).to_be_bytes());
        wire_out.extend_from_slice(&self.pkt_buf);
        Ok(())
    }

    #[inline(never)]
    pub fn seal_exec_data_into(
        &mut self,
        req_id: u64,
        stream: u8,
        eof: bool,
        data: &[u8],
        wire_out: &mut Vec<u8>,
    ) -> Result<(), RtErr> {
        debug_assert!(data.len() <= MAX_TCP_EXT_DATA);
        let now_us = self.epoch.elapsed().as_micros() as u64;
        self.raw_buf.clear();
        self.raw_buf.reserve(16 + data.len());
        self.raw_buf.push(V2_FRAME_EXEC_DATA);
        encode_varint(&mut self.raw_buf, req_id);
        self.raw_buf.push(stream);
        self.raw_buf.push(u8::from(eof));
        encode_varint(&mut self.raw_buf, data.len() as u64);
        self.raw_buf.extend_from_slice(data);
        self.keys.seal_tcp_packet_policy_into(
            SealV2Flags {
                is_server: self.is_server,
                compressed: false,
            },
            &self.raw_buf,
            now_us,
            &mut self.pkt_buf,
        )?;
        if self.pkt_buf.is_empty() || self.pkt_buf.len() > MAX_TCP_PACKET {
            return Err(RtErr::V2(Mote2CryptoError::PacketTooLarge));
        }
        wire_out.extend_from_slice(&(self.pkt_buf.len() as u16).to_be_bytes());
        wire_out.extend_from_slice(&self.pkt_buf);
        Ok(())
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
    pub target_user: Option<String>,
    pub key_policy: KeyPolicy,
    pub used_cert: bool,
    pub cert_valid_before_s: Option<u64>,
}

/// Complete server-side PQ handshake over TCP, returning confirmed client metadata,
/// `confirm_mac`, and ready `TcpV2Channel` (preserving any pipelined post-confirm frames).
#[cold]
#[inline(never)]
#[allow(clippy::too_many_arguments, clippy::type_complexity)]
pub(crate) fn accept_pq_tcp_handshake(
    mut conn: TcpStream,
    server_signer: HostSigner,
    authorized_clients: Vec<[u8; 32]>,
    authorized_sk_clients: Vec<SkAuthorizedKey>,
    key_users: Vec<KeyUserBinding>,
    key_policies: Vec<KeyPolicyBinding>,
    trusted_cas: Vec<[u8; 32]>,
    auth_store: Option<&crate::v03_ops::SharedAuthStore>,
    stop: Option<&AtomicBool>,
) -> Result<Option<(ConfirmedClientMeta, Zeroizing<[u8; 32]>, TcpV2Channel)>, RtErr> {
    let _ = conn.set_nonblocking(false);
    let _ = conn.set_nodelay(true);
    let _ = conn.set_read_timeout(Some(EXEC_HANDSHAKE_TIMEOUT));
    let _ = conn.set_write_timeout(Some(EXEC_IO_TIMEOUT));
    let server_pub = server_signer.public();

    let cookie_sec = Zeroizing::new(random_bytes::<32>()?);
    let mut hub = new_daemon_hub_with_signer(
        server_signer,
        *cookie_sec,
        false,
        authorized_clients,
        trusted_cas,
    );
    hub.authorized_sk_clients = authorized_sk_clients;
    hub.key_users = key_users;
    hub.key_policies = key_policies;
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
                    let shf = if let Some(store) = auth_store {
                        let dyn_fn = |pk: &[u8; 32]| {
                            crate::v03_ops::resolve_dynamic_auth_for_key(store, pk)
                        };
                        hub.on_client_hello2_with_dynamic(
                            &body,
                            hsid,
                            1,
                            *sx,
                            *km,
                            sn,
                            now_us,
                            now_s,
                            Some(&dyn_fn),
                        )?
                    } else {
                        hub.on_client_hello2(&body, hsid, 1, *sx, *km, sn, now_us, now_s)?
                    };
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
        target_user: prov.target_user,
        key_policy: prov.key_policy,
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

pub(crate) fn flush_tcp_tx(
    conn: &mut TcpStream,
    tx_buf: &mut Vec<u8>,
    tx_off: &mut usize,
) -> io::Result<bool> {
    let mut progressed = false;
    while *tx_off < tx_buf.len() {
        match conn.write(&tx_buf[*tx_off..]) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "tcp stream write zero",
                ));
            }
            Ok(n) => {
                *tx_off += n;
                progressed = true;
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) if is_would_block(&e) => break,
            Err(e) => return Err(e),
        }
    }
    if *tx_off == tx_buf.len() {
        tx_buf.clear();
        *tx_off = 0;
    } else if *tx_off >= 16_384 {
        tx_buf.drain(..*tx_off);
        *tx_off = 0;
    }
    Ok(progressed)
}

fn flush_tcp_tx_all_nonblocking(
    conn: &mut TcpStream,
    tx_buf: &mut Vec<u8>,
    tx_off: &mut usize,
    stall_timeout: Duration,
) -> Result<(), RtErr> {
    let mut last_progress = Instant::now();
    while *tx_off < tx_buf.len() {
        match flush_tcp_tx(conn, tx_buf, tx_off) {
            Ok(true) => {
                last_progress = Instant::now();
            }
            Ok(false) => {
                if last_progress.elapsed() >= stall_timeout {
                    return Err(RtErr::Msg("tcp exec final flush timeout"));
                }
                #[cfg(unix)]
                {
                    let mut pfd = libc::pollfd {
                        fd: conn.as_raw_fd(),
                        events: libc::POLLOUT,
                        revents: 0,
                    };
                    let _ = unsafe { libc::poll(&mut pfd, 1, 50) };
                }
                #[cfg(not(unix))]
                {
                    std::thread::sleep(Duration::from_millis(2));
                }
            }
            Err(e) => return Err(RtErr::Io("tcp send", e)),
        }
    }
    Ok(())
}

/// Half-close write direction and drain incoming bytes briefly after sending final `ExecExit`
/// so TCP `close()` does not emit an RST when the peer is still flushing stdin bytes.
pub(crate) fn graceful_drain_after_exit(conn: &mut TcpStream) {
    let _ = conn.shutdown(Shutdown::Write);
    let deadline = Instant::now() + Duration::from_millis(500);
    let mut sink = [0u8; 4096];
    let mut drained = 0usize;
    while Instant::now() < deadline && drained < 4 * 1024 * 1024 {
        match conn.read(&mut sink) {
            Ok(0) => break,
            Ok(n) => drained = drained.saturating_add(n),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) if is_would_block(&e) => {
                #[cfg(unix)]
                {
                    let rem = deadline
                        .saturating_duration_since(Instant::now())
                        .as_millis()
                        .min(50) as libc::c_int;
                    if rem <= 0 {
                        break;
                    }
                    let mut pfd = libc::pollfd {
                        fd: conn.as_raw_fd(),
                        events: libc::POLLIN,
                        revents: 0,
                    };
                    let _ = unsafe { libc::poll(&mut pfd, 1, rem) };
                }
                #[cfg(not(unix))]
                {
                    std::thread::sleep(Duration::from_millis(2));
                }
            }
            Err(_) => break,
        }
    }
}

pub(crate) enum ExecBackend {
    Local(StreamingExecProcess),
    Broker(crate::privsep::BrokerExecStream),
}

impl ExecBackend {
    pub(crate) fn spawn(
        command: &str,
        restricted: bool,
        broker: Option<&crate::privsep::ExecBrokerClient>,
        target_user: Option<&str>,
        allow_root: bool,
    ) -> Result<Self, RtErr> {
        Self::spawn_with_env(command, restricted, broker, target_user, allow_root, None)
    }

    pub(crate) fn spawn_with_env(
        command: &str,
        restricted: bool,
        broker: Option<&crate::privsep::ExecBrokerClient>,
        target_user: Option<&str>,
        allow_root: bool,
        agent_sock: Option<&str>,
    ) -> Result<Self, RtErr> {
        match broker {
            Some(b) => b
                .spawn_exec_stream_with_env_inner(command, restricted, target_user, agent_sock)
                .map(Self::Broker),
            None => StreamingExecProcess::spawn_with_env(
                command,
                restricted,
                target_user,
                allow_root,
                agent_sock,
            )
            .map(Self::Local),
        }
    }

    pub(crate) fn pump(&mut self) {
        if let Self::Broker(b) = self {
            b.pump_io();
        }
    }

    pub(crate) fn write_stdin_nonblocking(&mut self, data: &[u8]) -> io::Result<usize> {
        match self {
            Self::Local(p) => p.write_stdin_nonblocking(data),
            Self::Broker(b) => b.write_stdin_nonblocking(data),
        }
    }

    pub(crate) fn close_stdin(&mut self) {
        match self {
            Self::Local(p) => p.close_stdin(),
            Self::Broker(b) => b.send_stdin_eof(),
        }
    }

    pub(crate) fn send_signal(&mut self, sig: u8) -> io::Result<()> {
        match self {
            Self::Local(p) => p.send_signal(sig),
            Self::Broker(b) => b.send_signal(sig),
        }
    }

    pub(crate) fn read_stdout_nonblocking(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Local(p) => p.read_stdout_nonblocking(buf),
            Self::Broker(b) => b.read_stdout_nonblocking(buf),
        }
    }

    pub(crate) fn read_stderr_nonblocking(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Local(p) => p.read_stderr_nonblocking(buf),
            Self::Broker(b) => b.read_stderr_nonblocking(buf),
        }
    }

    pub(crate) fn try_wait(&mut self) -> Option<u32> {
        match self {
            Self::Local(p) => p.try_wait(),
            Self::Broker(b) => b.try_wait(),
        }
    }

    pub(crate) fn is_aborted(&self) -> bool {
        match self {
            Self::Local(_) => false,
            Self::Broker(b) => b.is_aborted(),
        }
    }

    pub(crate) fn has_buffered_output(&self) -> bool {
        match self {
            Self::Local(_) => false,
            Self::Broker(b) => b.has_buffered_output(),
        }
    }
}

#[inline(never)]
pub(crate) fn serve_tcp_exec_req(
    ch: &mut TcpV2Channel,
    req_id: u64,
    command: &str,
    restricted: bool,
) -> Result<(), RtErr> {
    let _ = serve_tcp_exec_req_with_broker(
        ch,
        req_id,
        command,
        restricted,
        None,
        None,
        false,
        || {},
        None,
    )?;
    Ok(())
}

#[cold]
#[inline(never)]
#[allow(clippy::too_many_arguments)]
pub(crate) fn serve_tcp_exec_req_with_broker<F: FnOnce()>(
    ch: &mut TcpV2Channel,
    req_id: u64,
    command: &str,
    restricted: bool,
    broker: Option<&crate::privsep::ExecBrokerClient>,
    target_user: Option<&str>,
    allow_root: bool,
    on_exec_ok: F,
    mut rev: Option<&mut crate::v03_ops::SessionRevocationGuard<'_>>,
) -> Result<Vec<u8>, RtErr> {
    ignore_sigpipe();
    if rev
        .as_deref_mut()
        .is_some_and(crate::v03_ops::SessionRevocationGuard::is_revoked)
    {
        return Err(RtErr::Msg("session revoked"));
    }
    let mut backend = ExecBackend::spawn(command, restricted, broker, target_user, allow_root)?;
    on_exec_ok();

    let _ = ch.conn.set_read_timeout(None);
    let _ = ch.conn.set_write_timeout(None);
    let _ = ch.conn.set_nodelay(true);
    ch.conn
        .set_nonblocking(true)
        .map_err(|e| RtErr::Io("tcp nonblocking", e))?;

    let mut tx_buf: Vec<u8> = Vec::with_capacity(32_768);
    let mut tx_off = 0usize;
    let mut pending_stdin: Vec<u8> = Vec::with_capacity(32_768);
    let mut stdin_off = 0usize;
    let mut client_stdin_eof = false;
    let mut client_disconnected = false;
    let mut backend_stdin_closed = false;
    let mut stdout_eof = false;
    let mut stderr_eof = false;
    let mut exit_code: Option<u32> = None;
    let mut blob_capture: Option<Vec<u8>> = Some(Vec::new());
    let mut io_chunk = [0u8; MAX_TCP_EXT_DATA];
    let mut rx_tmp = [0u8; 16_384];
    let mut client_supports_stdin_window = false;
    let mut stdin_credit_unacked = 0usize;

    loop {
        if rev
            .as_deref_mut()
            .is_some_and(crate::v03_ops::SessionRevocationGuard::is_revoked)
        {
            return Err(RtErr::Msg("session revoked"));
        }
        let mut did_work = false;
        backend.pump();

        // 1. Flush queued stdin bytes to child/broker non-blockingly.
        let mut local_drained = 0usize;
        if !backend_stdin_closed {
            while stdin_off < pending_stdin.len() {
                match backend.write_stdin_nonblocking(&pending_stdin[stdin_off..]) {
                    Ok(0) => break,
                    Ok(n) => {
                        stdin_off += n;
                        local_drained = local_drained.saturating_add(n);
                        did_work = true;
                    }
                    Err(e) if is_would_block(&e) => break,
                    Err(_) => {
                        backend.close_stdin();
                        backend_stdin_closed = true;
                        pending_stdin.clear();
                        stdin_off = 0;
                        did_work = true;
                        break;
                    }
                }
            }
            if stdin_off == pending_stdin.len() {
                pending_stdin.clear();
                stdin_off = 0;
            } else if stdin_off >= 16_384 {
                pending_stdin.drain(..stdin_off);
                stdin_off = 0;
            }
            if client_stdin_eof && pending_stdin.is_empty() && !backend_stdin_closed {
                backend.close_stdin();
                backend_stdin_closed = true;
                did_work = true;
            }
        }
        let credit_drained = match &mut backend {
            ExecBackend::Local(_) => local_drained,
            ExecBackend::Broker(b) => b.take_stdin_credit(),
        };
        if credit_drained > 0 {
            did_work = true;
            stdin_credit_unacked = stdin_credit_unacked.saturating_add(credit_drained);
        }
        if client_supports_stdin_window
            && !backend_stdin_closed
            && (stdin_credit_unacked >= 16_384
                || (stdin_credit_unacked > 0 && pending_stdin.is_empty()))
            && tx_buf.len().saturating_sub(tx_off) < MAX_EXEC_TX_BUF
        {
            let credit = (stdin_credit_unacked as u32).to_le_bytes();
            stdin_credit_unacked = 0;
            ch.seal_exec_data_into(req_id, STREAM_STDIN, false, &credit, &mut tx_buf)?;
            did_work = true;
        }

        // 2. Flush encrypted TX packets to client socket non-blockingly.
        match flush_tcp_tx(&mut ch.conn, &mut tx_buf, &mut tx_off) {
            Ok(p) => did_work |= p,
            Err(_) => {
                // Client disconnected on write: drop backend to kill & reap child cleanly.
                return Ok(Vec::new());
            }
        }

        // 3. Read & decode client STDIN/signal frames. When the client opted into STREAM_STDIN
        // windowing, keep the TCP socket readable (up to the 4x DoS cap) so ExecSignal and TCP
        // EOF arrive immediately even while child stdin is stalled.
        let can_accept_stdin = client_supports_stdin_window
            || backend_stdin_closed
            || pending_stdin.len().saturating_sub(stdin_off) < MAX_EXEC_STDIN_BUF;
        if !client_disconnected && can_accept_stdin {
            for _ in 0..8 {
                if ch.pending.len() >= 4 {
                    break;
                }
                match poll_tcp_nb(&mut ch.conn, &mut ch.tb, &mut ch.pending, &mut rx_tmp) {
                    Ok(None) => {
                        client_disconnected = true;
                        did_work = true;
                        break;
                    }
                    Ok(Some(0)) => break,
                    Ok(Some(_)) => did_work = true,
                    Err(_) => {
                        client_disconnected = true;
                        did_work = true;
                        break;
                    }
                }
            }
            while client_supports_stdin_window
                || backend_stdin_closed
                || pending_stdin.len().saturating_sub(stdin_off) < MAX_EXEC_STDIN_BUF
            {
                let Some(pkt) = ch.pending.pop_front() else {
                    break;
                };
                did_work = true;
                match ch.open_pkt(&pkt)? {
                    Mote2Frame::ExecData {
                        req_id: rid,
                        stream: STREAM_STDIN,
                        eof,
                        data,
                    } if rid == req_id => {
                        if data.is_empty() && !eof && !client_supports_stdin_window {
                            client_supports_stdin_window = true;
                            ch.seal_exec_data_into(
                                req_id,
                                STREAM_STDIN,
                                false,
                                &0u32.to_le_bytes(),
                                &mut tx_buf,
                            )?;
                        }
                        if !data.is_empty() && !backend_stdin_closed && !client_stdin_eof {
                            if client_supports_stdin_window
                                && pending_stdin
                                    .len()
                                    .saturating_sub(stdin_off)
                                    .saturating_add(data.len())
                                    > MAX_EXEC_STDIN_BUF * 4
                            {
                                return Err(RtErr::Msg("exec stdin window exceeded"));
                            }
                            pending_stdin.extend_from_slice(&data);
                            let mut drained_now = 0usize;
                            while stdin_off < pending_stdin.len() {
                                match backend.write_stdin_nonblocking(&pending_stdin[stdin_off..]) {
                                    Ok(0) => break,
                                    Ok(n) => {
                                        stdin_off += n;
                                        drained_now = drained_now.saturating_add(n);
                                    }
                                    Err(e) if is_would_block(&e) => break,
                                    Err(_) => {
                                        backend.close_stdin();
                                        backend_stdin_closed = true;
                                        pending_stdin.clear();
                                        stdin_off = 0;
                                        break;
                                    }
                                }
                            }
                            let c_now = match &mut backend {
                                ExecBackend::Local(_) => drained_now,
                                ExecBackend::Broker(b) => b.take_stdin_credit(),
                            };
                            stdin_credit_unacked = stdin_credit_unacked.saturating_add(c_now);
                            if stdin_off == pending_stdin.len() {
                                pending_stdin.clear();
                                stdin_off = 0;
                            } else if stdin_off >= 16_384 {
                                pending_stdin.drain(..stdin_off);
                                stdin_off = 0;
                            }
                        }
                        if eof {
                            client_stdin_eof = true;
                            if pending_stdin.is_empty() && !backend_stdin_closed {
                                backend.close_stdin();
                                backend_stdin_closed = true;
                            }
                        }
                    }
                    Mote2Frame::ExecSignal {
                        req_id: rid,
                        signal,
                    } if rid == req_id => {
                        let _ = backend.send_signal(signal);
                    }
                    _ => return Err(RtErr::Msg("unexpected frame during exec")),
                }
            }
        }

        if client_disconnected {
            // Client dropped connection before ExecExit: drop backend to kill & reap child!
            return Ok(Vec::new());
        }

        // 4. Read child/broker stdout & stderr into bounded encrypted TX buffer.
        if !stdout_eof && tx_buf.len().saturating_sub(tx_off) < MAX_EXEC_TX_BUF {
            for _ in 0..8 {
                if tx_buf.len().saturating_sub(tx_off) >= MAX_EXEC_TX_BUF {
                    break;
                }
                match backend.read_stdout_nonblocking(&mut io_chunk) {
                    Ok(0) => {
                        stdout_eof = true;
                        did_work = true;
                        ch.seal_exec_data_into(req_id, STREAM_STDOUT, true, &[], &mut tx_buf)?;
                        break;
                    }
                    Ok(n) => {
                        did_work = true;
                        if let Some(ref mut cap) = blob_capture {
                            if cap.len().saturating_add(n) <= MAX_BLOB_SIZE {
                                cap.extend_from_slice(&io_chunk[..n]);
                            } else {
                                blob_capture = None;
                            }
                        }
                        ch.seal_exec_data_into(
                            req_id,
                            STREAM_STDOUT,
                            false,
                            &io_chunk[..n],
                            &mut tx_buf,
                        )?;
                    }
                    Err(e) if is_would_block(&e) => break,
                    Err(_) => {
                        stdout_eof = true;
                        did_work = true;
                        ch.seal_exec_data_into(req_id, STREAM_STDOUT, true, &[], &mut tx_buf)?;
                        break;
                    }
                }
            }
        }

        if !stderr_eof && tx_buf.len().saturating_sub(tx_off) < MAX_EXEC_TX_BUF {
            for _ in 0..8 {
                if tx_buf.len().saturating_sub(tx_off) >= MAX_EXEC_TX_BUF {
                    break;
                }
                match backend.read_stderr_nonblocking(&mut io_chunk) {
                    Ok(0) => {
                        stderr_eof = true;
                        did_work = true;
                        ch.seal_exec_data_into(req_id, STREAM_STDERR, true, &[], &mut tx_buf)?;
                        break;
                    }
                    Ok(n) => {
                        did_work = true;
                        ch.seal_exec_data_into(
                            req_id,
                            STREAM_STDERR,
                            false,
                            &io_chunk[..n],
                            &mut tx_buf,
                        )?;
                    }
                    Err(e) if is_would_block(&e) => break,
                    Err(_) => {
                        stderr_eof = true;
                        did_work = true;
                        ch.seal_exec_data_into(req_id, STREAM_STDERR, true, &[], &mut tx_buf)?;
                        break;
                    }
                }
            }
        }

        // Flush newly sealed stdout/stderr immediately for low-latency streaming.
        match flush_tcp_tx(&mut ch.conn, &mut tx_buf, &mut tx_off) {
            Ok(p) => did_work |= p,
            Err(_) => return Ok(Vec::new()),
        }

        if exit_code.is_none() {
            if let Some(code) = backend.try_wait() {
                exit_code = Some(code);
                did_work = true;
            }
        }

        if stdout_eof && stderr_eof {
            if let Some(code) = exit_code {
                ch.seal_frame_into(
                    &Mote2Frame::ExecExit {
                        req_id,
                        exit_code: code,
                    },
                    false,
                    &mut tx_buf,
                )?;
                flush_tcp_tx_all_nonblocking(&mut ch.conn, &mut tx_buf, &mut tx_off, EXEC_IO_TIMEOUT)?;
                graceful_drain_after_exit(&mut ch.conn);
                let _ = ch.conn.set_nonblocking(false);
                return Ok(blob_capture.unwrap_or_default());
            }
            if backend.is_aborted() {
                return Err(RtErr::Msg("privsep exec broker disconnected"));
            }
        }

        let has_ready_pending = !ch.pending.is_empty()
            && (client_supports_stdin_window
                || backend_stdin_closed
                || pending_stdin.len().saturating_sub(stdin_off) < MAX_EXEC_STDIN_BUF);
        let has_ready_out = backend.has_buffered_output()
            && tx_buf.len().saturating_sub(tx_off) < MAX_EXEC_TX_BUF;

        if !did_work && !has_ready_pending && !has_ready_out {
            #[cfg(unix)]
            {
                let mut pfds = [
                    libc::pollfd {
                        fd: -1,
                        events: 0,
                        revents: 0,
                    };
                    4
                ];
                let mut nfds = 0usize;

                #[cfg(any(target_os = "linux", target_os = "android"))]
                const POLL_PEER_HUP: i16 = libc::POLLRDHUP;
                #[cfg(not(any(target_os = "linux", target_os = "android")))]
                const POLL_PEER_HUP: i16 = 0;

                let mut conn_ev = POLL_PEER_HUP;
                if client_supports_stdin_window
                    || backend_stdin_closed
                    || pending_stdin.len().saturating_sub(stdin_off) < MAX_EXEC_STDIN_BUF
                {
                    conn_ev |= libc::POLLIN;
                }
                if tx_off < tx_buf.len() {
                    conn_ev |= libc::POLLOUT;
                }
                pfds[nfds] = libc::pollfd {
                    fd: ch.conn.as_raw_fd(),
                    events: conn_ev,
                    revents: 0,
                };
                nfds += 1;

                let tx_room = tx_buf.len().saturating_sub(tx_off) < MAX_EXEC_TX_BUF;
                match &backend {
                    ExecBackend::Local(p) => {
                        if !backend_stdin_closed && stdin_off < pending_stdin.len() {
                            if let Some(fd) = p.stdin_fd() {
                                pfds[nfds] = libc::pollfd {
                                    fd,
                                    events: libc::POLLOUT,
                                    revents: 0,
                                };
                                nfds += 1;
                            }
                        }
                        if !stdout_eof && tx_room {
                            if let Some(fd) = p.stdout_fd() {
                                pfds[nfds] = libc::pollfd {
                                    fd,
                                    events: libc::POLLIN,
                                    revents: 0,
                                };
                                nfds += 1;
                            }
                        }
                        if !stderr_eof && tx_room {
                            if let Some(fd) = p.stderr_fd() {
                                pfds[nfds] = libc::pollfd {
                                    fd,
                                    events: libc::POLLIN,
                                    revents: 0,
                                };
                                nfds += 1;
                            }
                        }
                    }
                    ExecBackend::Broker(b) => {
                        let mut b_ev = 0i16;
                        if b.wants_rx() {
                            b_ev |= libc::POLLIN;
                        }
                        if b.has_pending_tx()
                            || (!backend_stdin_closed
                                && stdin_off < pending_stdin.len()
                                && b.can_accept_stdin())
                        {
                            b_ev |= libc::POLLOUT;
                        }
                        if b_ev != 0 {
                            pfds[nfds] = libc::pollfd {
                                fd: b.raw_fd(),
                                events: b_ev,
                                revents: 0,
                            };
                            nfds += 1;
                        }
                    }
                }

                let timeout_ms = if stdout_eof && stderr_eof && exit_code.is_none() {
                    5
                } else {
                    50
                };
                let prc =
                    unsafe { libc::poll(pfds.as_mut_ptr(), nfds as libc::nfds_t, timeout_ms) };
                if prc > 0
                    && (pfds[0].revents
                        & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL | POLL_PEER_HUP))
                        != 0
                    && (pfds[0].revents & libc::POLLIN) == 0
                {
                    return Ok(Vec::new());
                }
            }
            #[cfg(not(unix))]
            {
                std::thread::sleep(Duration::from_millis(1));
            }
        }
    }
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
    ignore_sigpipe();
    if authorized_clients.is_empty() && trusted_cas.is_empty() {
        return Err(RtErr::V2(Mote2CryptoError::UnauthorizedPeer));
    }
    let listener = TcpListener::bind(bind_addr).map_err(|e| RtErr::Io("tcp bind", e))?;
    let (conn, _) = listener.accept().map_err(|e| RtErr::Io("tcp accept", e))?;
    let Some((link, _mac, mut ch)) = accept_pq_tcp_handshake(
        conn,
        HostSigner::Local(server_id),
        authorized_clients,
        Vec::new(),
        Vec::new(),
        Vec::new(),
        trusted_cas,
        None,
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

#[cfg(unix)]
struct WakeReadGuard(libc::c_int);

#[cfg(unix)]
impl WakeReadGuard {
    fn fd(&self) -> libc::c_int {
        self.0
    }

    fn drain(&self) {
        let mut sink = [0u8; 64];
        loop {
            let n = unsafe { libc::read(self.0, sink.as_mut_ptr().cast(), sink.len()) };
            if n <= 0 {
                break;
            }
        }
    }
}

#[cfg(unix)]
impl Drop for WakeReadGuard {
    fn drop(&mut self) {
        unsafe { libc::close(self.0) };
    }
}

#[cfg(unix)]
struct WakeWriteGuard(libc::c_int);

#[cfg(unix)]
impl WakeWriteGuard {
    fn notify(&self) {
        let b = [1u8; 1];
        let _ = unsafe { libc::write(self.0, b.as_ptr().cast(), 1) };
    }
}

#[cfg(unix)]
impl Drop for WakeWriteGuard {
    fn drop(&mut self) {
        unsafe { libc::close(self.0) };
    }
}

#[cfg(unix)]
fn make_wake_pipe() -> Option<(WakeReadGuard, WakeWriteGuard)> {
    let (r, w) = crate::pty_sys::make_cloexec_pipe().ok()?;
    for fd in [r, w] {
        unsafe {
            let fl2 = libc::fcntl(fd, libc::F_GETFL);
            if fl2 >= 0 {
                let _ = libc::fcntl(fd, libc::F_SETFL, fl2 | libc::O_NONBLOCK);
            }
        }
    }
    Some((WakeReadGuard(r), WakeWriteGuard(w)))
}

enum StdinChunkMsg {
    Data(Vec<u8>),
    Eof,
    Err,
}

enum ClientStdinSrc<'a> {
    Empty,
    Slice {
        data: &'a [u8],
        off: usize,
    },
    Channel {
        rx: mpsc::Receiver<StdinChunkMsg>,
        pool_tx: mpsc::SyncSender<Vec<u8>>,
        #[cfg(unix)]
        wake_r: Option<WakeReadGuard>,
    },
}

/// Full-duplex streaming MOTE/2 TCP `exec` client: streams `stdin_reader` (if `Some`) in
/// `<= MAX_TCP_EXT_DATA` chunks concurrently while delivering `STREAM_STDOUT` and `STREAM_STDERR`
/// to `stdout_writer` / `stderr_writer` in real time, with bounded memory and zero total stream
/// size or session wall-clock cap.
#[allow(clippy::too_many_arguments)]
pub fn run_mote2_tcp_exec_client_streaming<R, W1, W2>(
    target_spec: &str,
    key_path: &str,
    expected_server_pub: [u8; 32],
    command: &str,
    cert_bytes: &[u8],
    stdin_reader: Option<R>,
    stdout_writer: W1,
    stderr_writer: W2,
) -> Result<u8, String>
where
    R: Read + Send + 'static,
    W1: Write,
    W2: Write,
{
    let stdin_src = match stdin_reader {
        None => ClientStdinSrc::Empty,
        Some(mut reader) => {
            let (data_tx, data_rx) = mpsc::sync_channel::<StdinChunkMsg>(4);
            let (pool_tx, pool_rx) = mpsc::sync_channel::<Vec<u8>>(4);
            for _ in 0..4 {
                let _ = pool_tx.send(vec![0u8; MAX_TCP_EXT_DATA]);
            }
            #[cfg(unix)]
            let (wake_r, wake_w) = match make_wake_pipe() {
                Some((r, w)) => (Some(r), Some(w)),
                None => (None, None),
            };
            std::thread::spawn(move || {
                #[cfg(unix)]
                let wake_w = wake_w;
                while let Ok(mut buf) = pool_rx.recv() {
                    if buf.len() != MAX_TCP_EXT_DATA {
                        buf.resize(MAX_TCP_EXT_DATA, 0);
                    }
                    loop {
                        match reader.read(&mut buf) {
                            Ok(0) => {
                                let _ = data_tx.send(StdinChunkMsg::Eof);
                                #[cfg(unix)]
                                if let Some(ref w) = wake_w {
                                    w.notify();
                                }
                                return;
                            }
                            Ok(n) => {
                                buf.truncate(n);
                                if data_tx.send(StdinChunkMsg::Data(buf)).is_err() {
                                    return;
                                }
                                #[cfg(unix)]
                                if let Some(ref w) = wake_w {
                                    w.notify();
                                }
                                break;
                            }
                            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                            Err(_) => {
                                let _ = data_tx.send(StdinChunkMsg::Err);
                                #[cfg(unix)]
                                if let Some(ref w) = wake_w {
                                    w.notify();
                                }
                                return;
                            }
                        }
                    }
                }
            });
            ClientStdinSrc::Channel {
                rx: data_rx,
                pool_tx,
                #[cfg(unix)]
                wake_r,
            }
        }
    };

    run_mote2_tcp_exec_client_duplex(
        target_spec,
        key_path,
        expected_server_pub,
        command,
        cert_bytes,
        stdin_src,
        stdout_writer,
        stderr_writer,
    )
    .map_err(fmt_rt_err)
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
    let stdin_src = if stdin_data.is_empty() {
        ClientStdinSrc::Empty
    } else {
        ClientStdinSrc::Slice {
            data: stdin_data,
            off: 0,
        }
    };
    run_mote2_tcp_exec_client_duplex(
        target_spec,
        key_path,
        expected_server_pub,
        command,
        cert_bytes,
        stdin_src,
        io::stdout().lock(),
        io::stderr().lock(),
    )
}

#[allow(dead_code)]
pub(crate) enum ExecClientSignalAction {
    Send(u8),
    ForceExit(u8),
}

#[cfg(unix)]
mod client_exec_sig {
    use super::{ExecClientSignalAction, EXEC_SIG_INT, EXEC_SIG_TERM};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Mutex, OnceLock};

    static INT_COUNT: AtomicUsize = AtomicUsize::new(0);
    static TERM_COUNT: AtomicUsize = AtomicUsize::new(0);

    extern "C" fn on_exec_signal(sig: libc::c_int) {
        if sig == libc::SIGINT {
            INT_COUNT.fetch_add(1, Ordering::Release);
        } else if sig == libc::SIGTERM {
            TERM_COUNT.fetch_add(1, Ordering::Release);
        }
    }

    struct SavedHandlers {
        refcount: usize,
        old_int: libc::sigaction,
        old_term: libc::sigaction,
    }

    fn lock_state() -> &'static Mutex<Option<SavedHandlers>> {
        static STATE: OnceLock<Mutex<Option<SavedHandlers>>> = OnceLock::new();
        STATE.get_or_init(|| Mutex::new(None))
    }

    pub(crate) struct ExecSignalGuard {
        seen_int: usize,
        seen_term: usize,
        sent_int: bool,
        sent_term: bool,
    }

    impl ExecSignalGuard {
        pub(crate) fn install() -> Self {
            if let Ok(mut guard) = lock_state().lock() {
                match guard.as_mut() {
                    Some(st) => st.refcount += 1,
                    None => unsafe {
                        let mut sa: libc::sigaction = core::mem::zeroed();
                        sa.sa_sigaction = on_exec_signal as *const () as usize;
                        sa.sa_flags = 0; // no SA_RESTART so poll() wakes immediately on signal
                        let _ = libc::sigemptyset(&mut sa.sa_mask);
                        let mut old_int: libc::sigaction = core::mem::zeroed();
                        let mut old_term: libc::sigaction = core::mem::zeroed();
                        let _ = libc::sigaction(libc::SIGINT, &sa, &mut old_int);
                        let _ = libc::sigaction(libc::SIGTERM, &sa, &mut old_term);
                        *guard = Some(SavedHandlers {
                            refcount: 1,
                            old_int,
                            old_term,
                        });
                    },
                }
            }
            Self {
                seen_int: INT_COUNT.load(Ordering::Acquire),
                seen_term: TERM_COUNT.load(Ordering::Acquire),
                sent_int: false,
                sent_term: false,
            }
        }

        pub(crate) fn poll(&mut self) -> Option<ExecClientSignalAction> {
            let cur_int = INT_COUNT.load(Ordering::Acquire);
            if cur_int != self.seen_int {
                let delta = cur_int.wrapping_sub(self.seen_int);
                self.seen_int = cur_int;
                if self.sent_int || delta >= 2 {
                    return Some(ExecClientSignalAction::ForceExit(130));
                }
                self.sent_int = true;
                return Some(ExecClientSignalAction::Send(EXEC_SIG_INT));
            }
            let cur_term = TERM_COUNT.load(Ordering::Acquire);
            if cur_term != self.seen_term {
                let delta = cur_term.wrapping_sub(self.seen_term);
                self.seen_term = cur_term;
                if self.sent_term || delta >= 2 {
                    return Some(ExecClientSignalAction::ForceExit(143));
                }
                self.sent_term = true;
                return Some(ExecClientSignalAction::Send(EXEC_SIG_TERM));
            }
            None
        }
    }

    impl Drop for ExecSignalGuard {
        fn drop(&mut self) {
            if let Ok(mut guard) = lock_state().lock() {
                let should_restore = if let Some(st) = guard.as_mut() {
                    st.refcount = st.refcount.saturating_sub(1);
                    st.refcount == 0
                } else {
                    false
                };
                if should_restore {
                    if let Some(st) = guard.take() {
                        unsafe {
                            let _ = libc::sigaction(libc::SIGINT, &st.old_int, core::ptr::null_mut());
                            let _ =
                                libc::sigaction(libc::SIGTERM, &st.old_term, core::ptr::null_mut());
                        }
                    }
                }
            }
        }
    }
}

#[cfg(not(unix))]
mod client_exec_sig {
    use super::ExecClientSignalAction;

    pub(crate) struct ExecSignalGuard;

    impl ExecSignalGuard {
        pub(crate) fn install() -> Self {
            Self
        }

        pub(crate) fn poll(&mut self) -> Option<ExecClientSignalAction> {
            None
        }
    }
}

pub(crate) use client_exec_sig::ExecSignalGuard;

#[cold]
#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn run_mote2_tcp_exec_client_duplex<W1: Write, W2: Write>(
    target_spec: &str,
    key_path: &str,
    expected_server_pub: [u8; 32],
    command: &str,
    cert_bytes: &[u8],
    mut stdin_src: ClientStdinSrc<'_>,
    mut out_io: W1,
    mut err_io: W2,
) -> Result<u8, RtErr> {
    ignore_sigpipe();
    let hs_start = Instant::now();
    let (mut ch, _) = connect_pq_tcp_with_cert(
        target_spec,
        4242,
        key_path,
        expected_server_pub,
        CAP_EXEC,
        "exec",
        cert_bytes,
    )?;
    let probe_timeout = Duration::from_millis(2_000)
        .max(hs_start.elapsed().saturating_mul(4))
        .min(Duration::from_secs(10));

    let _ = ch.conn.set_read_timeout(None);
    let _ = ch.conn.set_write_timeout(None);
    let _ = ch.conn.set_nodelay(true);
    ch.conn
        .set_nonblocking(true)
        .map_err(|e| RtErr::Io("tcp nonblocking", e))?;

    let mut sig_guard = ExecSignalGuard::install();

    enum StdinWindowState {
        Probing { sent_at: Instant, in_flight: usize },
        Active { window: usize },
        Legacy,
    }

    let mut tx_buf: Vec<u8> = Vec::with_capacity(32_768);
    let mut tx_off = 0usize;
    let mut tx_closed = false;
    let mut stdin_eof = false;
    let mut win_state = StdinWindowState::Legacy;
    let mut total_stdin_sent: u64 = 0;
    let mut total_stdin_credited: u64 = 0;
    let mut pending_chunk: Option<(Vec<u8>, usize)> = None;
    let mut pending_chan_eof = false;

    ch.seal_frame_into(
        &Mote2Frame::ExecReq {
            req_id: 1,
            command: command.to_owned(),
        },
        false,
        &mut tx_buf,
    )?;
    if matches!(stdin_src, ClientStdinSrc::Empty) {
        ch.seal_exec_data_into(1, STREAM_STDIN, true, &[], &mut tx_buf)?;
        stdin_eof = true;
    } else {
        // 0-byte non-EOF STREAM_STDIN probe: backward-compatible no-op on legacy servers,
        // opts into real child-pipe credit windowing on servers that support it so TCP
        // buffers never saturate on stalled stdin (keeping SIGINT and SIGKILL instant).
        ch.seal_exec_data_into(1, STREAM_STDIN, false, &[], &mut tx_buf)?;
        win_state = StdinWindowState::Probing {
            sent_at: Instant::now(),
            in_flight: 0,
        };
    }
    if flush_tcp_tx(&mut ch.conn, &mut tx_buf, &mut tx_off).is_err() {
        tx_closed = true;
        stdin_eof = true;
        tx_buf.clear();
        tx_off = 0;
    }

    let mut rx_tmp = [0u8; 16_384];
    loop {
        let mut did_work = false;

        // If probing a legacy server that never ACKs STREAM_STDIN windowing, fall back
        // to unwindowed TCP streaming after an RTT-scaled grace period (2s..=10s) once the
        // initial 64 KiB is in flight. If a late ACK arrives afterwards, we immediately
        // re-enter Active windowing using total_stdin_sent / total_stdin_credited.
        if let StdinWindowState::Probing { sent_at, in_flight } = win_state {
            if in_flight >= MAX_EXEC_STDIN_BUF && sent_at.elapsed() >= probe_timeout {
                win_state = StdinWindowState::Legacy;
                did_work = true;
            }
        }

        // 0. Forward local SIGINT / SIGTERM as encrypted V2_FRAME_EXEC_SIGNAL (2nd press force-exits).
        if let Some(action) = sig_guard.poll() {
            match action {
                ExecClientSignalAction::Send(sig_code) => {
                    if !tx_closed {
                        ch.seal_frame_into(
                            &Mote2Frame::ExecSignal {
                                req_id: 1,
                                signal: sig_code,
                            },
                            false,
                            &mut tx_buf,
                        )?;
                        did_work = true;
                    }
                }
                ExecClientSignalAction::ForceExit(code) => {
                    let _ = out_io.flush();
                    let _ = err_io.flush();
                    return Ok(code);
                }
            }
        }

        let win_budget = |st: &StdinWindowState| -> usize {
            match *st {
                StdinWindowState::Probing { in_flight, .. } => {
                    MAX_EXEC_STDIN_BUF.saturating_sub(in_flight)
                }
                StdinWindowState::Active { window } => window,
                StdinWindowState::Legacy => MAX_TCP_EXT_DATA,
            }
        };
        let consume_win = |st: &mut StdinWindowState, sent: &mut u64, n: usize| {
            *sent = sent.saturating_add(n as u64);
            match st {
                StdinWindowState::Probing { in_flight, .. } => {
                    *in_flight = in_flight.saturating_add(n);
                }
                StdinWindowState::Active { window } => {
                    *window = window.saturating_sub(n);
                }
                StdinWindowState::Legacy => {}
            }
        };

        // 1. Pull available stdin chunks into bounded encrypted TX buffer (respecting stdin window).
        if !stdin_eof && !tx_closed && tx_buf.len().saturating_sub(tx_off) < MAX_EXEC_TX_BUF {
            match &mut stdin_src {
                ClientStdinSrc::Empty => {
                    ch.seal_exec_data_into(1, STREAM_STDIN, true, &[], &mut tx_buf)?;
                    stdin_eof = true;
                    did_work = true;
                }
                ClientStdinSrc::Slice { data, off } => {
                    for _ in 0..8 {
                        let avail_w = win_budget(&win_state);
                        if avail_w == 0 || tx_buf.len().saturating_sub(tx_off) >= MAX_EXEC_TX_BUF {
                            break;
                        }
                        let take = (data.len() - *off).min(MAX_TCP_EXT_DATA).min(avail_w);
                        let eof = *off + take >= data.len();
                        ch.seal_exec_data_into(
                            1,
                            STREAM_STDIN,
                            eof,
                            &data[*off..*off + take],
                            &mut tx_buf,
                        )?;
                        *off += take;
                        consume_win(&mut win_state, &mut total_stdin_sent, take);
                        did_work = true;
                        if eof {
                            stdin_eof = true;
                            break;
                        }
                    }
                }
                ClientStdinSrc::Channel {
                    rx,
                    pool_tx,
                    #[cfg(unix)]
                    wake_r,
                } => {
                    #[cfg(unix)]
                    if let Some(ref w) = wake_r {
                        w.drain();
                    }
                    for _ in 0..8 {
                        if tx_buf.len().saturating_sub(tx_off) >= MAX_EXEC_TX_BUF {
                            break;
                        }
                        if pending_chunk.is_none() && !pending_chan_eof {
                            if win_budget(&win_state) == 0 {
                                break;
                            }
                            match rx.try_recv() {
                                Ok(StdinChunkMsg::Data(buf)) => {
                                    if !buf.is_empty() {
                                        pending_chunk = Some((buf, 0));
                                    } else {
                                        let _ = pool_tx.try_send(buf);
                                    }
                                }
                                Ok(StdinChunkMsg::Eof | StdinChunkMsg::Err)
                                | Err(mpsc::TryRecvError::Disconnected) => {
                                    pending_chan_eof = true;
                                }
                                Err(mpsc::TryRecvError::Empty) => break,
                            }
                        }
                        if let Some((buf, mut off)) = pending_chunk.take() {
                            let avail_w = win_budget(&win_state);
                            if avail_w == 0 {
                                pending_chunk = Some((buf, off));
                                break;
                            }
                            let take = (buf.len() - off).min(MAX_TCP_EXT_DATA).min(avail_w);
                            ch.seal_exec_data_into(
                                1,
                                STREAM_STDIN,
                                false,
                                &buf[off..off + take],
                                &mut tx_buf,
                            )?;
                            off += take;
                            consume_win(&mut win_state, &mut total_stdin_sent, take);
                            did_work = true;
                            if off < buf.len() {
                                pending_chunk = Some((buf, off));
                                break;
                            } else {
                                let _ = pool_tx.try_send(buf);
                            }
                        } else if pending_chan_eof {
                            ch.seal_exec_data_into(1, STREAM_STDIN, true, &[], &mut tx_buf)?;
                            stdin_eof = true;
                            did_work = true;
                            break;
                        }
                    }
                }
            }
        }

        // 2. Flush encrypted TX bytes to server non-blockingly.
        if !tx_closed && tx_off < tx_buf.len() {
            match flush_tcp_tx(&mut ch.conn, &mut tx_buf, &mut tx_off) {
                Ok(p) => did_work |= p,
                Err(_) => {
                    // Server may have exited early & closed write half: keep draining reads!
                    tx_closed = true;
                    stdin_eof = true;
                    tx_buf.clear();
                    tx_off = 0;
                    did_work = true;
                }
            }
        }

        // 3. Read encrypted frames from server non-blockingly.
        let mut rx_eof = false;
        let mut rx_err: Option<RtErr> = None;
        for _ in 0..8 {
            if ch.pending.len() >= 4 {
                break;
            }
            match poll_tcp_nb(&mut ch.conn, &mut ch.tb, &mut ch.pending, &mut rx_tmp) {
                Ok(None) => {
                    rx_eof = true;
                    break;
                }
                Ok(Some(0)) => break,
                Ok(Some(_)) => did_work = true,
                Err(e) => {
                    rx_err = Some(e);
                    break;
                }
            }
        }

        // 4. Decode and stream STDOUT / STDERR / ExecExit in real time.
        let mut out_dirty = false;
        let mut err_dirty = false;
        while let Some(pkt) = ch.pending.pop_front() {
            did_work = true;
            match ch.open_pkt(&pkt)? {
                Mote2Frame::ExecData {
                    req_id: 1,
                    stream: STREAM_STDOUT,
                    data,
                    ..
                } => {
                    if !data.is_empty() {
                        out_io
                            .write_all(&data)
                            .map_err(|e| RtErr::Io("stdout", e))?;
                        out_dirty = true;
                    }
                }
                Mote2Frame::ExecData {
                    req_id: 1,
                    stream: STREAM_STDERR,
                    data,
                    ..
                } => {
                    if !data.is_empty() {
                        err_io
                            .write_all(&data)
                            .map_err(|e| RtErr::Io("stderr", e))?;
                        err_dirty = true;
                    }
                }
                Mote2Frame::ExecData {
                    req_id: 1,
                    stream: STREAM_STDIN,
                    data,
                    ..
                } if data.len() == 4 => {
                    let credit = u32::from_le_bytes(data[..4].try_into().unwrap()) as usize;
                    total_stdin_credited = total_stdin_credited.saturating_add(credit as u64);
                    let rem = (MAX_EXEC_STDIN_BUF as u64)
                        .saturating_add(total_stdin_credited)
                        .saturating_sub(total_stdin_sent)
                        .min(usize::MAX as u64) as usize;
                    win_state = StdinWindowState::Active { window: rem };
                }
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
        if out_dirty {
            out_io.flush().map_err(|e| RtErr::Io("stdout", e))?;
        }
        if err_dirty {
            err_io.flush().map_err(|e| RtErr::Io("stderr", e))?;
        }

        if rx_eof {
            return Err(RtErr::Msg("unexpected EOF before ExecExit"));
        }
        if let Some(e) = rx_err {
            return Err(e);
        }

        // 5. Wait efficiently for socket readability/writability or new stdin bytes.
        let tx_has_room = !stdin_eof
            && !tx_closed
            && tx_buf.len().saturating_sub(tx_off) < MAX_EXEC_TX_BUF
            && win_budget(&win_state) > 0
            && pending_chunk.is_none();
        if !did_work {
            #[cfg(unix)]
            {
                let mut pfds = [
                    libc::pollfd {
                        fd: ch.conn.as_raw_fd(),
                        events: libc::POLLIN
                            | if !tx_closed && tx_off < tx_buf.len() {
                                libc::POLLOUT
                            } else {
                                0
                            },
                        revents: 0,
                    },
                    libc::pollfd {
                        fd: -1,
                        events: 0,
                        revents: 0,
                    },
                ];
                let mut nfds: libc::nfds_t = 1;
                if tx_has_room {
                    if let ClientStdinSrc::Channel {
                        wake_r: Some(ref w),
                        ..
                    } = stdin_src
                    {
                        pfds[1] = libc::pollfd {
                            fd: w.fd(),
                            events: libc::POLLIN,
                            revents: 0,
                        };
                        nfds = 2;
                    }
                }
                let poll_ms = if matches!(win_state, StdinWindowState::Probing { .. }) {
                    25
                } else {
                    50
                };
                let _ = unsafe { libc::poll(pfds.as_mut_ptr(), nfds, poll_ms) };
            }
            #[cfg(not(unix))]
            {
                let _ = tx_has_room;
                std::thread::sleep(Duration::from_millis(1));
            }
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
