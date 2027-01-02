//! Connection Multiplexing (`ControlMaster` / `ControlPersist` / `-M` / `-S` / `-O check|exit`).
//!
//! Architecture:
//! - A single master process holds one authenticated post-quantum MOTE/2 TCP channel
//!   (`ML-KEM-768 + X25519 + Ed25519`) in daemon mux mode (`CHAN_KIND_MUX_PING` -> `"MUX1"`).
//! - Local client commands talk to the master over a private Unix domain socket (`0700` parent,
//!   `0600` socket, symlink/world-writable paths rejected fail-closed, peer UID verified via
//!   `SO_PEERCRED` on Linux/Android and `getpeereid` on macOS/BSD) using the lightweight
//!   `MTMX` framing protocol (`CHECK`, `EXIT`, `EXEC`, `TCP_FWD`), achieving sub-millisecond
//!   command reuse with zero repeat PQ handshakes.
//! - On non-Unix targets (Windows), option parsing and `ControlPath=none` compile and work
//!   cleanly, while Unix socket master/client operations fail closed with a clear message.

use std::io::{Read, Write};
use std::net::SocketAddr;
use std::sync::{atomic::AtomicBool, Arc};
use std::time::Duration;

#[cfg(unix)]
use std::fs;
#[cfg(unix)]
use std::io;
#[cfg(unix)]
use std::net::{Shutdown, TcpListener, TcpStream};
#[cfg(unix)]
use std::os::fd::AsRawFd;
#[cfg(unix)]
use std::os::unix::ffi::OsStrExt;
#[cfg(unix)]
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
#[cfg(unix)]
use std::os::unix::net::{UnixListener, UnixStream};
#[cfg(unix)]
use std::path::{Path, PathBuf};
#[cfg(unix)]
use std::sync::atomic::Ordering;
#[cfg(unix)]
use std::sync::mpsc;
#[cfg(unix)]
use std::time::Instant;

#[cfg(unix)]
use crate::agent_fwd::{verify_unix_peer_uid, ClientAgentProxy};
#[cfg(unix)]
use crate::daemon::enable_tcp_keepalive;
#[cfg(unix)]
use crate::mote2_crypto::CAP_ALL_INTERACTIVE;
#[cfg(unix)]
use crate::mote2_features::{
    is_valid_exec_signal, Mote2Frame, CHAN_KIND_AGENT_FWD, CHAN_KIND_MUX_PING, CHAN_KIND_TCP_FWD,
    EXEC_SIG_TERM, MAX_TCP_EXT_DATA, STREAM_STDERR, STREAM_STDIN, STREAM_STDOUT,
};
#[cfg(unix)]
use crate::mote2_runtime::{
    client_batch_mode, client_quiet_mode, connect_pq_tcp_with_cert_timeout, flush_tcp_tx,
    fmt_rt_err, ignore_sigpipe, is_would_block, poll_tcp_nb, set_client_batch_mode,
    set_client_connect_timeout, set_client_quiet_mode, ExecClientSignalAction, ExecSignalGuard,
    RtErr,
};
#[cfg(unix)]
use crate::v03_ops::{create_dir_all_mode, fmt_sock_addr, push_u64_str};

pub const MTMX_MAGIC: &[u8; 4] = b"MTMX";
pub const MTMX_VERSION: u8 = 1;
pub const MTMX_OP_CHECK: u8 = 1;
pub const MTMX_OP_EXIT: u8 = 2;
pub const MTMX_OP_EXEC: u8 = 3;
pub const MTMX_OP_TCP_FWD: u8 = 4;

#[cfg(unix)]
const MTMX_TAG_EXEC_REQ: u8 = 0x01;
#[cfg(unix)]
const MTMX_TAG_STDIN: u8 = 0x02;
#[cfg(unix)]
const MTMX_TAG_STDIN_EOF: u8 = 0x03;
#[cfg(unix)]
const MTMX_TAG_TCP_FWD_REQ: u8 = 0x04;
#[cfg(unix)]
const MTMX_TAG_AGENT_RESP: u8 = 0x05;
#[cfg(unix)]
const MTMX_TAG_FWD_DATA: u8 = 0x06;
#[cfg(unix)]
const MTMX_TAG_FWD_EOF: u8 = 0x07;
#[cfg(unix)]
const MTMX_TAG_SIGNAL: u8 = 0x15;

#[cfg(unix)]
const MTMX_TAG_OK: u8 = 0x80;
#[cfg(unix)]
const MTMX_TAG_STDOUT: u8 = 0x81;
#[cfg(unix)]
const MTMX_TAG_STDERR: u8 = 0x82;
#[cfg(unix)]
const MTMX_TAG_EXIT: u8 = 0x83;
#[cfg(unix)]
const MTMX_TAG_STDIN_WINDOW: u8 = 0x89;
#[cfg(unix)]
const MTMX_TAG_ERR: u8 = 0x84;
#[cfg(unix)]
const MTMX_TAG_AGENT_REQ: u8 = 0x85;
#[cfg(unix)]
const MTMX_TAG_FWD_DATA_S: u8 = 0x86;
#[cfg(unix)]
const MTMX_TAG_FWD_EOF_S: u8 = 0x87;
#[cfg(unix)]
const MTMX_TAG_FWD_CLOSE: u8 = 0x88;

#[cfg(unix)]
const MTMX_MAX_PAYLOAD: usize = 65_536;
#[cfg(unix)]
const MTMX_MAX_LOCAL_CLIENTS: usize = 64;
#[cfg(unix)]
const MTMX_MAX_PQ_TX_BUF: usize = 262_144;
#[cfg(unix)]
const MTMX_MAX_LOCAL_TX_BUF: usize = 262_144;
#[cfg(unix)]
const MTMX_MAX_PENDING_STDIN_BUF: usize = 65_536;
#[cfg(unix)]
const MTMX_KEEPALIVE_IDLE: Duration = Duration::from_secs(30);
#[cfg(unix)]
const MTMX_KEEPALIVE_TIMEOUT: Duration = Duration::from_secs(15);
#[cfg(unix)]
const BOOTSTRAP_MAGIC: &[u8; 4] = b"MTMB";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ControlMasterMode {
    #[default]
    No,
    Yes,
    Auto,
    AutoAsk,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ControlPersist {
    #[default]
    No,
    Yes,
    Seconds(u64),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ControlCommand {
    Check,
    Exit,
}

pub struct ControlMasterConfig {
    pub target_spec: String,
    pub key_or_agent: String,
    pub expected_server_pub: [u8; 32],
    pub cert_bytes: Vec<u8>,
    pub control_path: String,
    pub persist: ControlPersist,
    pub connect_timeout: Option<Duration>,
}

pub fn parse_control_master(val: &str) -> Result<ControlMasterMode, String> {
    match val.trim().to_ascii_lowercase().as_str() {
        "no" | "false" => Ok(ControlMasterMode::No),
        "yes" | "true" => Ok(ControlMasterMode::Yes),
        "auto" => Ok(ControlMasterMode::Auto),
        "autoask" | "ask" => Ok(ControlMasterMode::AutoAsk),
        _ => Err(format!(
            "invalid ControlMaster value '{val}' (expected yes|no|auto|autoask)"
        )),
    }
}

pub fn parse_control_persist(val: &str) -> Result<ControlPersist, String> {
    let s = val.trim().to_ascii_lowercase();
    match s.as_str() {
        "no" | "false" | "0" => return Ok(ControlPersist::No),
        "yes" | "true" => return Ok(ControlPersist::Yes),
        _ => {}
    }
    if let Ok(secs) = s.parse::<u64>() {
        if secs == 0 {
            return Ok(ControlPersist::No);
        }
        return Ok(ControlPersist::Seconds(secs.min(365 * 86_400)));
    }
    // Parse OpenSSH duration suffixes such as `60s`, `5m`, `1h`, `1m30s`.
    let bytes = s.as_bytes();
    let mut i = 0usize;
    let mut total: u64 = 0;
    while i < bytes.len() {
        let start = i;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            i += 1;
        }
        if i == start {
            return Err(format!(
                "invalid ControlPersist value '{val}' (expected yes|no|<seconds>[s|m|h|d])"
            ));
        }
        let n = s[start..i]
            .parse::<u64>()
            .map_err(|_| format!("invalid ControlPersist duration '{val}'"))?;
        let mult = if i < bytes.len() {
            let m = match bytes[i] {
                b's' => 1u64,
                b'm' => 60u64,
                b'h' => 3600u64,
                b'd' => 86_400u64,
                _ => {
                    return Err(format!(
                        "invalid ControlPersist unit in '{val}' (expected s|m|h|d)"
                    ));
                }
            };
            i += 1;
            m
        } else {
            1u64
        };
        total = total
            .checked_add(n.saturating_mul(mult))
            .ok_or_else(|| format!("ControlPersist duration overflow '{val}'"))?;
    }
    if total == 0 {
        Ok(ControlPersist::No)
    } else {
        Ok(ControlPersist::Seconds(total.min(365 * 86_400)))
    }
}

pub fn parse_control_command(val: &str) -> Result<ControlCommand, String> {
    match val.trim().to_ascii_lowercase().as_str() {
        "check" => Ok(ControlCommand::Check),
        "exit" => Ok(ControlCommand::Exit),
        _ => Err(format!(
            "unsupported -O control command '{val}' (expected check|exit)"
        )),
    }
}

pub fn is_control_path_none(path: &str) -> bool {
    path.trim().eq_ignore_ascii_case("none")
}

fn validate_control_path_token(tok: char, val: &str) -> Result<(), String> {
    if val.contains('/') || val.contains('\\') || val.contains('\0') || val.contains("..") {
        return Err(format!(
            "refusing unsafe ControlPath %{tok} substitution value (path traversal/separator forbidden)"
        ));
    }
    Ok(())
}

/// Expand OpenSSH-style `ControlPath` tokens (`%r`, `%h`, `%p`, `%n`, `%%`) and leading `~/`.
/// Returns `Ok(None)` when `template` is `"none"` (multiplexing disabled).
pub fn expand_control_path(
    template: &str,
    remote_user: &str,
    host: &str,
    port: u16,
    alias: &str,
) -> Result<Option<String>, String> {
    let trimmed = template.trim();
    if trimmed.is_empty() {
        return Err("ControlPath cannot be empty".into());
    }
    if is_control_path_none(trimmed) {
        return Ok(None);
    }
    let eff_user = if !remote_user.is_empty() {
        remote_user.to_owned()
    } else {
        std::env::var("USER")
            .or_else(|_| std::env::var("USERNAME"))
            .ok()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "user".to_owned())
    };
    let port_str = port.to_string();
    let mut expanded = String::with_capacity(trimmed.len() + 32);
    let mut chars = trimmed.chars();
    while let Some(c) = chars.next() {
        if c == '%' {
            let Some(tok) = chars.next() else {
                return Err("trailing '%' in ControlPath".into());
            };
            match tok {
                '%' => expanded.push('%'),
                'r' => {
                    validate_control_path_token('r', &eff_user)?;
                    expanded.push_str(&eff_user);
                }
                'h' => {
                    validate_control_path_token('h', host)?;
                    expanded.push_str(host);
                }
                'p' => expanded.push_str(&port_str),
                'n' => {
                    validate_control_path_token('n', alias)?;
                    expanded.push_str(alias);
                }
                other => {
                    return Err(format!(
                        "unsupported ControlPath token '%{other}' (supported: %r, %h, %p, %n, %%)"
                    ));
                }
            }
        } else {
            expanded.push(c);
        }
    }
    let final_path = if let Some(rest) = expanded.strip_prefix("~/") {
        if let Some(mut home) = std::env::var("HOME")
            .or_else(|_| std::env::var("USERPROFILE"))
            .ok()
            .filter(|s| !s.is_empty())
        {
            if !home.ends_with('/') && !home.ends_with('\\') {
                home.push('/');
            }
            home.push_str(rest);
            home
        } else {
            expanded
        }
    } else {
        expanded
    };
    if final_path.is_empty()
        || final_path
            .bytes()
            .any(|b| b == 0 || b < 0x20 || b == 0x7F)
    {
        return Err("invalid control characters in expanded ControlPath".into());
    }
    Ok(Some(final_path))
}

// ============================================================================
// Unix ControlMaster Engine + MTMX Client Operations
// ============================================================================

#[cfg(unix)]
mod unix_imp {
    use super::*;

    static MASTER_TERM_FLAG: AtomicBool = AtomicBool::new(false);

    extern "C" fn handle_master_term(_sig: libc::c_int) {
        MASTER_TERM_FLAG.store(true, Ordering::Release);
    }

    fn install_master_signal_handlers() {
        unsafe {
            let mut sa: libc::sigaction = core::mem::zeroed();
            sa.sa_sigaction = handle_master_term as *const () as usize;
            sa.sa_flags = 0;
            libc::sigemptyset(&mut sa.sa_mask);
            let _ = libc::sigaction(libc::SIGTERM, &sa, core::ptr::null_mut());
            let _ = libc::sigaction(libc::SIGINT, &sa, core::ptr::null_mut());
        }
    }

    fn push_mtmx_frame(dst: &mut Vec<u8>, tag: u8, payload: &[u8]) {
        dst.push(tag);
        dst.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        dst.extend_from_slice(payload);
    }

    fn write_mtmx_frame_blocking(stream: &mut UnixStream, tag: u8, payload: &[u8]) -> Result<(), String> {
        let mut hdr = [0u8; 5];
        hdr[0] = tag;
        hdr[1..5].copy_from_slice(&(payload.len() as u32).to_le_bytes());
        stream
            .write_all(&hdr)
            .and_then(|_| {
                if !payload.is_empty() {
                    stream.write_all(payload)
                } else {
                    Ok(())
                }
            })
            .map_err(|e| format!("mux write failed: {e}"))
    }

    fn read_mtmx_frame_blocking(stream: &mut UnixStream) -> Result<Option<(u8, Vec<u8>)>, String> {
        let mut hdr = [0u8; 5];
        let mut got = 0usize;
        while got < 5 {
            match stream.read(&mut hdr[got..]) {
                Ok(0) if got == 0 => return Ok(None),
                Ok(0) => return Err("mux unexpected EOF".into()),
                Ok(n) => got += n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(format!("mux read failed: {e}")),
            }
        }
        let tag = hdr[0];
        let len = u32::from_le_bytes(hdr[1..5].try_into().unwrap()) as usize;
        if len > MTMX_MAX_PAYLOAD {
            return Err("mux frame exceeds size limit".into());
        }
        let mut payload = vec![0u8; len];
        if len > 0 {
            stream
                .read_exact(&mut payload)
                .map_err(|e| format!("mux payload read failed: {e}"))?;
        }
        Ok(Some((tag, payload)))
    }

    fn validate_control_parent_dir(sock_path: &Path, create_if_missing: bool) -> Result<(), String> {
        let raw_len = sock_path.as_os_str().as_bytes().len();
        if raw_len == 0 || raw_len > 104 || sock_path.as_os_str().as_bytes().contains(&0) {
            return Err("ControlPath exceeds Unix socket path limit (<= 104 bytes)".into());
        }
        let parent = sock_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        if !parent.exists() {
            if !create_if_missing {
                return Err("ControlPath directory does not exist".into());
            }
            create_dir_all_mode(parent, 0o700)
                .map_err(|e| format!("create ControlPath dir: {e}"))?;
            let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
        }
        let pm = fs::symlink_metadata(parent)
            .map_err(|e| format!("stat ControlPath parent dir: {e}"))?;
        if pm.file_type().is_symlink() {
            return Err("refusing symlinked ControlPath parent directory".into());
        }
        if !pm.is_dir() {
            return Err("ControlPath parent is not a directory".into());
        }
        let my_uid = unsafe { libc::geteuid() };
        if pm.uid() != my_uid {
            return Err(format!(
                "refusing ControlPath directory owned by uid {} (expected {})",
                pm.uid(),
                my_uid
            ));
        }
        if (pm.mode() & 0o002) != 0 {
            return Err("refusing world-writable ControlPath directory".into());
        }
        Ok(())
    }

    pub(super) fn validate_existing_control_socket(sock_path: &Path) -> Result<(), String> {
        validate_control_parent_dir(sock_path, false)?;
        let sm = fs::symlink_metadata(sock_path)
            .map_err(|e| format!("control socket unavailable: {e}"))?;
        if sm.file_type().is_symlink() {
            return Err("refusing symlinked ControlPath socket".into());
        }
        if !sm.file_type().is_socket() {
            return Err("ControlPath exists and is not a Unix socket".into());
        }
        let my_uid = unsafe { libc::geteuid() };
        if sm.uid() != my_uid {
            return Err(format!(
                "refusing ControlPath socket owned by uid {} (expected {})",
                sm.uid(),
                my_uid
            ));
        }
        if (sm.mode() & 0o077) != 0 {
            return Err(
                "refusing group/world-accessible ControlPath socket (permissions must be 0600)"
                    .into(),
            );
        }
        Ok(())
    }

    struct ControlSocketGuard {
        path: PathBuf,
        dev: u64,
        ino: u64,
    }

    impl Drop for ControlSocketGuard {
        fn drop(&mut self) {
            if let Ok(m) = fs::symlink_metadata(&self.path) {
                if m.file_type().is_socket() && m.dev() == self.dev && m.ino() == self.ino {
                    let _ = fs::remove_file(&self.path);
                }
            }
        }
    }

    fn bind_control_socket_secure(
        sock_path: &Path,
    ) -> Result<(UnixListener, ControlSocketGuard), String> {
        validate_control_parent_dir(sock_path, true)?;
        let my_uid = unsafe { libc::geteuid() };

        if let Ok(m) = fs::symlink_metadata(sock_path) {
            if m.file_type().is_symlink() {
                return Err("refusing symlinked ControlPath socket".into());
            }
            if !m.file_type().is_socket() {
                return Err("refusing to overwrite non-socket ControlPath file".into());
            }
            if m.uid() != my_uid {
                return Err("refusing to replace ControlPath socket owned by another user".into());
            }
            match UnixStream::connect(sock_path) {
                Ok(_) => return Err("ControlPath socket already active".into()),
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::ConnectionRefused | io::ErrorKind::NotFound
                    ) =>
                {
                    fs::remove_file(sock_path)
                        .map_err(|e| format!("remove stale ControlPath socket: {e}"))?;
                }
                Err(e) => return Err(format!("probe existing ControlPath socket: {e}")),
            }
        }

        let parent = sock_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let mut bound_listener: Option<UnixListener> = None;

        // Race-free bind inside a private 0700 staging directory, chmod 0600, atomic rename.
        if let Ok(suffix) = crate::crypto::random_bytes::<6>() {
            let mut sname = String::with_capacity(22);
            sname.push_str(".mote-cm-");
            crate::varint::hex_encode_into(&suffix, &mut sname);
            let stage_dir = parent.join(&sname);
            let stage_sock = stage_dir.join("s");
            if stage_sock.as_os_str().as_bytes().len() <= 100 {
                if let Ok(c_dir) = std::ffi::CString::new(stage_dir.as_os_str().as_bytes()) {
                    if unsafe { libc::mkdir(c_dir.as_ptr(), 0o700) } == 0 {
                        let _ = fs::set_permissions(&stage_dir, fs::Permissions::from_mode(0o700));
                        if let Ok(lst) = UnixListener::bind(&stage_sock) {
                            if fs::set_permissions(&stage_sock, fs::Permissions::from_mode(0o600))
                                .is_ok()
                                && fs::rename(&stage_sock, sock_path).is_ok()
                            {
                                bound_listener = Some(lst);
                            } else {
                                let _ = fs::remove_file(&stage_sock);
                            }
                        }
                        let _ = fs::remove_dir(&stage_dir);
                    }
                }
            }
        }

        let listener = match bound_listener {
            Some(l) => l,
            None => {
                let l = UnixListener::bind(sock_path)
                    .map_err(|e| format!("bind ControlPath socket: {e}"))?;
                if let Err(e) =
                    fs::set_permissions(sock_path, fs::Permissions::from_mode(0o600))
                {
                    let _ = fs::remove_file(sock_path);
                    return Err(format!("chmod ControlPath socket 0600: {e}"));
                }
                l
            }
        };

        let sm = fs::symlink_metadata(sock_path)
            .map_err(|e| format!("verify bound ControlPath socket: {e}"))?;
        if !sm.file_type().is_socket() || sm.uid() != my_uid || (sm.mode() & 0o077) != 0 {
            let _ = fs::remove_file(sock_path);
            return Err("bound ControlPath socket failed security check".into());
        }
        listener
            .set_nonblocking(true)
            .map_err(|e| format!("ControlPath nonblocking: {e}"))?;
        let guard = ControlSocketGuard {
            path: sock_path.to_path_buf(),
            dev: sm.dev(),
            ino: sm.ino(),
        };
        Ok((listener, guard))
    }

    enum LocalClientState {
        AwaitingHeader,
        AwaitingReq {
            op: u8,
        },
        CheckPending {
            ping_chan_id: u64,
        },
        ExecPendingAgent {
            req_id: u64,
            agent_chan_id: u64,
            command: String,
            queued_stdin: Vec<Vec<u8>>,
            queued_bytes: usize,
            queued_eof: bool,
            queued_signal: Option<u8>,
        },
        ExecActive {
            req_id: u64,
            agent_chan_id: Option<u64>,
        },
        TcpFwdActive {
            chan_id: u64,
            local_eof: bool,
            remote_eof: bool,
        },
        Closing,
    }

    struct LocalMuxClient {
        stream: UnixStream,
        rx_buf: Vec<u8>,
        rx_off: usize,
        tx_buf: Vec<u8>,
        tx_off: usize,
        state: LocalClientState,
        aborted: bool,
    }

    impl LocalMuxClient {
        fn new(stream: UnixStream) -> Self {
            let _ = stream.set_nonblocking(true);
            Self {
                stream,
                rx_buf: Vec::with_capacity(4096),
                rx_off: 0,
                tx_buf: Vec::with_capacity(4096),
                tx_off: 0,
                state: LocalClientState::AwaitingHeader,
                aborted: false,
            }
        }

        fn flush_tx(&mut self) -> bool {
            let mut progressed = false;
            while self.tx_off < self.tx_buf.len() {
                match self.stream.write(&self.tx_buf[self.tx_off..]) {
                    Ok(0) => {
                        self.aborted = true;
                        break;
                    }
                    Ok(n) => {
                        self.tx_off += n;
                        progressed = true;
                    }
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) if is_would_block(&e) => break,
                    Err(_) => {
                        self.aborted = true;
                        break;
                    }
                }
            }
            if self.tx_off >= self.tx_buf.len() {
                self.tx_buf.clear();
                self.tx_off = 0;
            } else if self.tx_off >= 4096 {
                self.tx_buf.drain(..self.tx_off);
                self.tx_off = 0;
            }
            progressed
        }

        fn queue_frame(&mut self, tag: u8, payload: &[u8]) {
            if self.tx_buf.len().saturating_sub(self.tx_off).saturating_add(payload.len() + 5)
                > MTMX_MAX_LOCAL_TX_BUF * 2
            {
                self.aborted = true;
                return;
            }
            push_mtmx_frame(&mut self.tx_buf, tag, payload);
            let _ = self.flush_tx();
        }

        fn can_read_from_local(&self, pq_room: bool) -> bool {
            if self.aborted || matches!(self.state, LocalClientState::Closing) {
                return false;
            }
            match &self.state {
                LocalClientState::ExecPendingAgent { queued_bytes, .. } => {
                    *queued_bytes < MTMX_MAX_PENDING_STDIN_BUF
                }
                _ => pq_room,
            }
        }

        fn is_done(&self) -> bool {
            self.aborted
                || (matches!(self.state, LocalClientState::Closing)
                    && self.tx_off >= self.tx_buf.len())
        }
    }

    /// Run a ControlMaster process in the current thread until `-O exit`, `ControlPersist`
    /// idle expiry, `stop` signal, or remote session close/revocation.
    pub(super) fn run_control_master_inner(
        cfg: ControlMasterConfig,
        stop: Arc<AtomicBool>,
        install_signals: bool,
    ) -> Result<(), RtErr> {
        ignore_sigpipe();
        if install_signals {
            MASTER_TERM_FLAG.store(false, Ordering::Release);
            install_master_signal_handlers();
        }
        let (mut ch, _) = connect_pq_tcp_with_cert_timeout(
            &cfg.target_spec,
            4443,
            &cfg.key_or_agent,
            cfg.expected_server_pub,
            CAP_ALL_INTERACTIVE,
            "mux",
            &cfg.cert_bytes,
            cfg.connect_timeout,
        )?;

        ch.send_frame(&Mote2Frame::ChanOpen {
            chan_id: 0,
            kind: CHAN_KIND_MUX_PING,
            target_host: "mux".to_owned(),
            target_port: 1,
        })?;
        match ch.recv_frame()? {
            Some(Mote2Frame::ChanData {
                chan_id: 0,
                eof: true,
                data,
                ..
            }) if data == b"MUX1" => {}
            _ => return Err(RtErr::Msg("server refused multiplexed session mode")),
        }

        let (listener, _sock_guard) =
            bind_control_socket_secure(Path::new(&cfg.control_path)).map_err(RtErr::Owned)?;

        let _ = ch.conn.set_read_timeout(None);
        let _ = ch.conn.set_write_timeout(None);
        let _ = ch.conn.set_nodelay(true);
        enable_tcp_keepalive(&ch.conn);
        ch.conn
            .set_nonblocking(true)
            .map_err(|e| RtErr::Io("mux master tcp nonblocking", e))?;

        let my_uid = unsafe { libc::geteuid() };
        let my_pid = std::process::id();
        let mut pq_tx: Vec<u8> = Vec::with_capacity(65_536);
        let mut pq_tx_off = 0usize;
        let mut clients: Vec<LocalMuxClient> = Vec::new();
        let mut next_req_id: u64 = 1;
        let mut next_chan_id: u64 = 1;
        let mut last_active = Instant::now();
        let mut last_pq_rx = Instant::now();
        let mut keepalive_inflight: Option<(u64, Instant)> = None;
        let mut exit_requested = false;
        let mut remote_err_msg: Option<&'static str> = None;
        let mut rx_tmp = [0u8; 16_384];
        let mut u_tmp = [0u8; 16_384];

        while !stop.load(Ordering::Relaxed)
            && !(install_signals && MASTER_TERM_FLAG.load(Ordering::Acquire))
            && !exit_requested
            && remote_err_msg.is_none()
        {
            let mut did_work = false;

            // Check ControlPersist idle expiration when no clients are active.
            if clients.is_empty() {
                if let ControlPersist::Seconds(secs) = cfg.persist {
                    if last_active.elapsed() >= Duration::from_secs(secs) {
                        break;
                    }
                }
            } else {
                last_active = Instant::now();
            }

            // Periodic remote keepalive ping to detect silent network drop or revocation.
            if let Some((_, sent_at)) = keepalive_inflight {
                if sent_at.elapsed() >= MTMX_KEEPALIVE_TIMEOUT {
                    remote_err_msg = Some("master keepalive timeout");
                    break;
                }
            } else if last_pq_rx.elapsed() >= MTMX_KEEPALIVE_IDLE {
                let ka_cid = next_chan_id;
                next_chan_id = next_chan_id.wrapping_add(1).max(1);
                ch.seal_frame_into(
                    &Mote2Frame::ChanOpen {
                        chan_id: ka_cid,
                        kind: CHAN_KIND_MUX_PING,
                        target_host: "ping".to_owned(),
                        target_port: 0,
                    },
                    false,
                    &mut pq_tx,
                )?;
                keepalive_inflight = Some((ka_cid, Instant::now()));
                did_work = true;
            }

            // 1. Accept new local Unix mux clients (peer UID verified fail-closed!).
            for _ in 0..8 {
                match listener.accept() {
                    Ok((stream, _)) => {
                        if clients.len() >= MTMX_MAX_LOCAL_CLIENTS
                            || verify_unix_peer_uid(&stream, my_uid).is_err()
                        {
                            drop(stream);
                            continue;
                        }
                        clients.push(LocalMuxClient::new(stream));
                        last_active = Instant::now();
                        did_work = true;
                    }
                    Err(e) if is_would_block(&e) => break,
                    Err(_) => break,
                }
            }

            // 2. Flush outbound encrypted frames to daemon.
            if pq_tx_off < pq_tx.len() {
                match flush_tcp_tx(&mut ch.conn, &mut pq_tx, &mut pq_tx_off) {
                    Ok(p) => did_work |= p,
                    Err(_) => {
                        remote_err_msg = Some("master remote connection lost");
                        break;
                    }
                }
            }

            // 3. Read encrypted frames from daemon & dispatch to local clients.
            if ch.pending.len() < 8 {
                match poll_tcp_nb(&mut ch.conn, &mut ch.tb, &mut ch.pending, &mut rx_tmp) {
                    Ok(None) | Err(_) => {
                        remote_err_msg = Some("master remote connection closed");
                        break;
                    }
                    Ok(Some(0)) => {}
                    Ok(Some(_)) => {
                        did_work = true;
                        last_pq_rx = Instant::now();
                    }
                }
            }

            while let Some(pkt) = ch.pending.pop_front() {
                did_work = true;
                last_pq_rx = Instant::now();
                let frame = match ch.open_pkt(&pkt) {
                    Ok(f) => f,
                    Err(_) => {
                        remote_err_msg = Some("master remote protocol error");
                        break;
                    }
                };
                match frame {
                    Mote2Frame::ExecData {
                        req_id,
                        stream,
                        eof: _,
                        data,
                    } => {
                        if let Some(cli) = clients.iter_mut().find(|c| {
                            matches!(c.state, LocalClientState::ExecActive { req_id: r, .. } if r == req_id)
                        }) {
                            if !data.is_empty() {
                                let tag = match stream {
                                    STREAM_STDOUT => MTMX_TAG_STDOUT,
                                    STREAM_STDERR => MTMX_TAG_STDERR,
                                    STREAM_STDIN if data.len() == 4 => MTMX_TAG_STDIN_WINDOW,
                                    _ => continue,
                                };
                                cli.queue_frame(tag, &data);
                            }
                        }
                    }
                    Mote2Frame::ExecExit { req_id, exit_code } => {
                        if let Some(cli) = clients.iter_mut().find(|c| {
                            matches!(c.state, LocalClientState::ExecActive { req_id: r, .. } if r == req_id)
                        }) {
                            if let LocalClientState::ExecActive {
                                agent_chan_id: Some(ag_cid),
                                ..
                            } = cli.state
                            {
                                let _ = ch.seal_frame_into(
                                    &Mote2Frame::ChanClose {
                                        chan_id: ag_cid,
                                        code: 0,
                                    },
                                    false,
                                    &mut pq_tx,
                                );
                            }
                            cli.queue_frame(MTMX_TAG_EXIT, &exit_code.to_le_bytes());
                            cli.state = LocalClientState::Closing;
                        }
                    }
                    Mote2Frame::ChanData {
                        chan_id,
                        offset,
                        eof,
                        data,
                    } => {
                        if keepalive_inflight.is_some_and(|(cid, _)| cid == chan_id) {
                            keepalive_inflight = None;
                            continue;
                        }
                        if let Some(cli) = clients.iter_mut().find(|c| {
                            matches!(
                                c.state,
                                LocalClientState::CheckPending { ping_chan_id } if ping_chan_id == chan_id
                            )
                        }) {
                            let mut pl = Vec::with_capacity(4 + cfg.target_spec.len());
                            pl.extend_from_slice(&my_pid.to_le_bytes());
                            pl.extend_from_slice(cfg.target_spec.as_bytes());
                            cli.queue_frame(MTMX_TAG_OK, &pl);
                            cli.state = LocalClientState::Closing;
                        } else if let Some(cli) = clients.iter_mut().find(|c| {
                            matches!(
                                c.state,
                                LocalClientState::ExecPendingAgent { agent_chan_id, .. }
                                    if agent_chan_id == chan_id
                            )
                        }) {
                            let prev = std::mem::replace(&mut cli.state, LocalClientState::Closing);
                            if let LocalClientState::ExecPendingAgent {
                                req_id,
                                agent_chan_id,
                                command,
                                queued_stdin,
                                queued_bytes: _,
                                queued_eof,
                                queued_signal,
                            } = prev
                            {
                                let _ = ch.seal_frame_into(
                                    &Mote2Frame::ExecReq { req_id, command },
                                    false,
                                    &mut pq_tx,
                                );
                                for s_data in queued_stdin {
                                    let mut off = 0usize;
                                    while off < s_data.len() {
                                        let take = (s_data.len() - off).min(MAX_TCP_EXT_DATA);
                                        let _ = ch.seal_exec_data_into(
                                            req_id,
                                            STREAM_STDIN,
                                            false,
                                            &s_data[off..off + take],
                                            &mut pq_tx,
                                        );
                                        off += take;
                                    }
                                }
                                if queued_eof {
                                    let _ = ch.seal_exec_data_into(
                                        req_id,
                                        STREAM_STDIN,
                                        true,
                                        &[],
                                        &mut pq_tx,
                                    );
                                }
                                if let Some(sig) = queued_signal {
                                    let _ = ch.seal_frame_into(
                                        &Mote2Frame::ExecSignal {
                                            req_id,
                                            signal: sig,
                                        },
                                        false,
                                        &mut pq_tx,
                                    );
                                }
                                cli.state = LocalClientState::ExecActive {
                                    req_id,
                                    agent_chan_id: Some(agent_chan_id),
                                };
                            }
                        } else if let Some(cli) = clients.iter_mut().find(|c| {
                            matches!(
                                c.state,
                                LocalClientState::ExecActive { agent_chan_id: Some(ag), .. } if ag == chan_id
                            )
                        }) {
                            let mut pl = Vec::with_capacity(9 + data.len());
                            pl.extend_from_slice(&offset.to_le_bytes());
                            pl.push(u8::from(eof));
                            pl.extend_from_slice(&data);
                            cli.queue_frame(MTMX_TAG_AGENT_REQ, &pl);
                        } else if let Some(cli) = clients.iter_mut().find(|c| {
                            matches!(
                                c.state,
                                LocalClientState::TcpFwdActive { chan_id: fcid, .. } if fcid == chan_id
                            )
                        }) {
                            if !data.is_empty() {
                                cli.queue_frame(MTMX_TAG_FWD_DATA_S, &data);
                            }
                            if eof {
                                cli.queue_frame(MTMX_TAG_FWD_EOF_S, &[]);
                                if let LocalClientState::TcpFwdActive {
                                    local_eof,
                                    remote_eof,
                                    ..
                                } = &mut cli.state
                                {
                                    *remote_eof = true;
                                    if *local_eof {
                                        cli.state = LocalClientState::Closing;
                                    }
                                }
                            }
                        }
                    }
                    Mote2Frame::ChanClose { chan_id, code } => {
                        if chan_id == 0 {
                            remote_err_msg = Some(if code == 0x1000_006F {
                                "session revoked by server"
                            } else {
                                "master session closed by server"
                            });
                            break;
                        }
                        if let Some(cli) = clients.iter_mut().find(|c| {
                            matches!(
                                c.state,
                                LocalClientState::ExecPendingAgent { agent_chan_id, .. }
                                    if agent_chan_id == chan_id
                            )
                        }) {
                            cli.queue_frame(
                                MTMX_TAG_ERR,
                                b"server denied agent forwarding channel",
                            );
                            cli.state = LocalClientState::Closing;
                        } else if let Some(cli) = clients.iter_mut().find(|c| {
                            matches!(
                                c.state,
                                LocalClientState::TcpFwdActive { chan_id: fcid, .. } if fcid == chan_id
                            )
                        }) {
                            cli.queue_frame(MTMX_TAG_FWD_CLOSE, &code.to_le_bytes());
                            cli.state = LocalClientState::Closing;
                        }
                    }
                    _ => {}
                }
            }
            if remote_err_msg.is_some() {
                break;
            }

            // 4. Pump all local Unix mux clients (read requests, flush replies).
            let mut cidx = 0usize;
            while cidx < clients.len() {
                let cli = &mut clients[cidx];
                if cli.flush_tx() {
                    did_work = true;
                }
                let pq_room = pq_tx.len().saturating_sub(pq_tx_off) < MTMX_MAX_PQ_TX_BUF;
                if cli.can_read_from_local(pq_room) {
                    let mut peer_eof = false;
                    let max_reads = if matches!(cli.state, LocalClientState::ExecPendingAgent { .. })
                    {
                        1
                    } else {
                        4
                    };
                    for _ in 0..max_reads {
                        match cli.stream.read(&mut u_tmp) {
                            Ok(0) => {
                                peer_eof = true;
                                break;
                            }
                            Ok(n) => {
                                did_work = true;
                                cli.rx_buf.extend_from_slice(&u_tmp[..n]);
                            }
                            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                            Err(e) if is_would_block(&e) => break,
                            Err(_) => {
                                cli.aborted = true;
                                break;
                            }
                        }
                    }

                    // Parse header & MTMX frames from cli.rx_buf.
                    loop {
                        if cli.aborted || matches!(cli.state, LocalClientState::Closing) {
                            break;
                        }
                        if matches!(cli.state, LocalClientState::AwaitingHeader) {
                            let avail = cli.rx_buf.len().saturating_sub(cli.rx_off);
                            if avail < 6 {
                                break;
                            }
                            let h = &cli.rx_buf[cli.rx_off..cli.rx_off + 6];
                            if &h[0..4] != MTMX_MAGIC || h[4] != MTMX_VERSION {
                                cli.queue_frame(MTMX_TAG_ERR, b"invalid MTMX header");
                                cli.state = LocalClientState::Closing;
                                break;
                            }
                            let op = h[5];
                            cli.rx_off += 6;
                            match op {
                                MTMX_OP_CHECK => {
                                    let ping_cid = next_chan_id;
                                    next_chan_id = next_chan_id.wrapping_add(1).max(1);
                                    let _ = ch.seal_frame_into(
                                        &Mote2Frame::ChanOpen {
                                            chan_id: ping_cid,
                                            kind: CHAN_KIND_MUX_PING,
                                            target_host: "ping".to_owned(),
                                            target_port: 0,
                                        },
                                        false,
                                        &mut pq_tx,
                                    );
                                    cli.state = LocalClientState::CheckPending {
                                        ping_chan_id: ping_cid,
                                    };
                                }
                                MTMX_OP_EXIT => {
                                    cli.queue_frame(MTMX_TAG_OK, &my_pid.to_le_bytes());
                                    cli.state = LocalClientState::Closing;
                                    exit_requested = true;
                                    break;
                                }
                                MTMX_OP_EXEC | MTMX_OP_TCP_FWD => {
                                    cli.state = LocalClientState::AwaitingReq { op };
                                }
                                _ => {
                                    cli.queue_frame(MTMX_TAG_ERR, b"unsupported MTMX op");
                                    cli.state = LocalClientState::Closing;
                                    break;
                                }
                            }
                            continue;
                        }

                        let avail = cli.rx_buf.len().saturating_sub(cli.rx_off);
                        if avail < 5 {
                            break;
                        }
                        let tag = cli.rx_buf[cli.rx_off];
                        let plen = u32::from_le_bytes(
                            cli.rx_buf[cli.rx_off + 1..cli.rx_off + 5]
                                .try_into()
                                .unwrap(),
                        ) as usize;
                        if plen > MTMX_MAX_PAYLOAD {
                            cli.aborted = true;
                            break;
                        }
                        if avail < 5 + plen {
                            break;
                        }
                        let start = cli.rx_off + 5;
                        let end = start + plen;
                        let payload = cli.rx_buf[start..end].to_vec();
                        cli.rx_off = end;

                        match &mut cli.state {
                            LocalClientState::AwaitingReq { op: MTMX_OP_EXEC }
                                if tag == MTMX_TAG_EXEC_REQ && !payload.is_empty() =>
                            {
                                let fwd_agent = (payload[0] & 1) != 0;
                                let Ok(command) = String::from_utf8(payload[1..].to_vec()) else {
                                    cli.queue_frame(MTMX_TAG_ERR, b"invalid UTF-8 command");
                                    cli.state = LocalClientState::Closing;
                                    break;
                                };
                                let req_id = next_req_id;
                                next_req_id = next_req_id.wrapping_add(1).max(1);
                                if fwd_agent {
                                    let ag_cid = next_chan_id;
                                    next_chan_id = next_chan_id.wrapping_add(1).max(1);
                                    let mut req_tag = String::with_capacity(24);
                                    req_tag.push_str("req:");
                                    push_u64_str(&mut req_tag, req_id);
                                    let _ = ch.seal_frame_into(
                                        &Mote2Frame::ChanOpen {
                                            chan_id: ag_cid,
                                            kind: CHAN_KIND_AGENT_FWD,
                                            target_host: req_tag,
                                            target_port: 0,
                                        },
                                        false,
                                        &mut pq_tx,
                                    );
                                    cli.state = LocalClientState::ExecPendingAgent {
                                        req_id,
                                        agent_chan_id: ag_cid,
                                        command,
                                        queued_stdin: Vec::new(),
                                        queued_bytes: 0,
                                        queued_eof: false,
                                        queued_signal: None,
                                    };
                                } else {
                                    let _ = ch.seal_frame_into(
                                        &Mote2Frame::ExecReq { req_id, command },
                                        false,
                                        &mut pq_tx,
                                    );
                                    cli.state = LocalClientState::ExecActive {
                                        req_id,
                                        agent_chan_id: None,
                                    };
                                }
                            }
                            LocalClientState::AwaitingReq {
                                op: MTMX_OP_TCP_FWD,
                            } if tag == MTMX_TAG_TCP_FWD_REQ && payload.len() >= 3 => {
                                let dst_port = u16::from_le_bytes([payload[0], payload[1]]);
                                let Ok(dst_host) = String::from_utf8(payload[2..].to_vec()) else {
                                    cli.queue_frame(MTMX_TAG_ERR, b"invalid UTF-8 forward host");
                                    cli.state = LocalClientState::Closing;
                                    break;
                                };
                                let fcid = next_chan_id;
                                next_chan_id = next_chan_id.wrapping_add(1).max(1);
                                let _ = ch.seal_frame_into(
                                    &Mote2Frame::ChanOpen {
                                        chan_id: fcid,
                                        kind: CHAN_KIND_TCP_FWD,
                                        target_host: dst_host,
                                        target_port: dst_port,
                                    },
                                    false,
                                    &mut pq_tx,
                                );
                                cli.queue_frame(MTMX_TAG_OK, &[]);
                                cli.state = LocalClientState::TcpFwdActive {
                                    chan_id: fcid,
                                    local_eof: false,
                                    remote_eof: false,
                                };
                            }
                            LocalClientState::ExecPendingAgent {
                                queued_stdin,
                                queued_bytes,
                                queued_eof,
                                queued_signal,
                                ..
                            } => match tag {
                                MTMX_TAG_STDIN => {
                                    if !*queued_eof && !payload.is_empty() {
                                        *queued_bytes = queued_bytes.saturating_add(payload.len());
                                        queued_stdin.push(payload);
                                    }
                                }
                                MTMX_TAG_STDIN_EOF => {
                                    *queued_eof = true;
                                }
                                MTMX_TAG_SIGNAL
                                    if payload.len() == 1 && is_valid_exec_signal(payload[0]) =>
                                {
                                    *queued_signal = Some(payload[0]);
                                }
                                _ => {
                                    cli.aborted = true;
                                    break;
                                }
                            },
                            LocalClientState::ExecActive {
                                req_id,
                                agent_chan_id,
                            } => match tag {
                                MTMX_TAG_STDIN => {
                                    let rid = *req_id;
                                    let mut off = 0usize;
                                    while off < payload.len() {
                                        let take = (payload.len() - off).min(MAX_TCP_EXT_DATA);
                                        let _ = ch.seal_exec_data_into(
                                            rid,
                                            STREAM_STDIN,
                                            false,
                                            &payload[off..off + take],
                                            &mut pq_tx,
                                        );
                                        off += take;
                                    }
                                }
                                MTMX_TAG_STDIN_EOF => {
                                    let _ = ch.seal_exec_data_into(
                                        *req_id,
                                        STREAM_STDIN,
                                        true,
                                        &[],
                                        &mut pq_tx,
                                    );
                                }
                                MTMX_TAG_SIGNAL
                                    if payload.len() == 1 && is_valid_exec_signal(payload[0]) =>
                                {
                                    let _ = ch.seal_frame_into(
                                        &Mote2Frame::ExecSignal {
                                            req_id: *req_id,
                                            signal: payload[0],
                                        },
                                        false,
                                        &mut pq_tx,
                                    );
                                }
                                MTMX_TAG_AGENT_RESP if payload.len() >= 9 => {
                                    if let Some(ag_cid) = *agent_chan_id {
                                        let conn_id =
                                            u64::from_le_bytes(payload[0..8].try_into().unwrap());
                                        let ag_eof = payload[8] != 0;
                                        let ag_data = &payload[9..];
                                        if ag_data.is_empty() {
                                            let _ = ch.seal_frame_into(
                                                &Mote2Frame::ChanData {
                                                    chan_id: ag_cid,
                                                    offset: conn_id,
                                                    eof: ag_eof,
                                                    data: Vec::new(),
                                                },
                                                false,
                                                &mut pq_tx,
                                            );
                                        } else {
                                            let mut off = 0usize;
                                            while off < ag_data.len() {
                                                let take =
                                                    (ag_data.len() - off).min(MAX_TCP_EXT_DATA);
                                                let last = off + take >= ag_data.len();
                                                let _ = ch.seal_frame_into(
                                                    &Mote2Frame::ChanData {
                                                        chan_id: ag_cid,
                                                        offset: conn_id,
                                                        eof: ag_eof && last,
                                                        data: ag_data[off..off + take].to_vec(),
                                                    },
                                                    false,
                                                    &mut pq_tx,
                                                );
                                                off += take;
                                            }
                                        }
                                    }
                                }
                                _ => {
                                    cli.aborted = true;
                                    break;
                                }
                            },
                            LocalClientState::TcpFwdActive {
                                chan_id,
                                local_eof,
                                remote_eof,
                            } => match tag {
                                MTMX_TAG_FWD_DATA => {
                                    let fcid = *chan_id;
                                    let mut off = 0usize;
                                    while off < payload.len() {
                                        let take = (payload.len() - off).min(MAX_TCP_EXT_DATA);
                                        let _ = ch.seal_frame_into(
                                            &Mote2Frame::ChanData {
                                                chan_id: fcid,
                                                offset: 0,
                                                eof: false,
                                                data: payload[off..off + take].to_vec(),
                                            },
                                            false,
                                            &mut pq_tx,
                                        );
                                        off += take;
                                    }
                                }
                                MTMX_TAG_FWD_EOF => {
                                    *local_eof = true;
                                    let _ = ch.seal_frame_into(
                                        &Mote2Frame::ChanData {
                                            chan_id: *chan_id,
                                            offset: 0,
                                            eof: true,
                                            data: Vec::new(),
                                        },
                                        false,
                                        &mut pq_tx,
                                    );
                                    if *remote_eof {
                                        cli.state = LocalClientState::Closing;
                                    }
                                }
                                _ => {
                                    cli.aborted = true;
                                    break;
                                }
                            },
                            _ => {
                                cli.queue_frame(MTMX_TAG_ERR, b"unexpected MTMX frame");
                                cli.state = LocalClientState::Closing;
                                break;
                            }
                        }
                    }

                    if cli.rx_off >= cli.rx_buf.len() {
                        cli.rx_buf.clear();
                        cli.rx_off = 0;
                    } else if cli.rx_off >= 4096 {
                        cli.rx_buf.drain(..cli.rx_off);
                        cli.rx_off = 0;
                    }

                    if peer_eof {
                        cli.aborted = true;
                    }
                }

                if cli.is_done() {
                    if cli.aborted {
                        match cli.state {
                            LocalClientState::TcpFwdActive { chan_id, .. } => {
                                let _ = ch.seal_frame_into(
                                    &Mote2Frame::ChanClose { chan_id, code: 0 },
                                    false,
                                    &mut pq_tx,
                                );
                            }
                            LocalClientState::ExecActive {
                                req_id,
                                agent_chan_id,
                            } => {
                                let _ = ch.seal_frame_into(
                                    &Mote2Frame::ExecSignal {
                                        req_id,
                                        signal: EXEC_SIG_TERM,
                                    },
                                    false,
                                    &mut pq_tx,
                                );
                                if let Some(ag_cid) = agent_chan_id {
                                    let _ = ch.seal_frame_into(
                                        &Mote2Frame::ChanClose {
                                            chan_id: ag_cid,
                                            code: 0,
                                        },
                                        false,
                                        &mut pq_tx,
                                    );
                                }
                            }
                            LocalClientState::ExecPendingAgent {
                                agent_chan_id: ag_cid,
                                ..
                            } => {
                                let _ = ch.seal_frame_into(
                                    &Mote2Frame::ChanClose {
                                        chan_id: ag_cid,
                                        code: 0,
                                    },
                                    false,
                                    &mut pq_tx,
                                );
                            }
                            _ => {}
                        }
                    } else {
                        // Graceful half-close + non-blocking drain prevents ECONNRESET when
                        // a fast command exits while the client's MTMX_TAG_STDIN_EOF is in flight.
                        let _ = cli.stream.shutdown(std::net::Shutdown::Write);
                        let mut drain = [0u8; 256];
                        for _ in 0..4 {
                            match cli.stream.read(&mut drain) {
                                Ok(0) | Err(_) => break,
                                Ok(_) => continue,
                            }
                        }
                    }
                    clients.swap_remove(cidx);
                    last_active = Instant::now();
                    did_work = true;
                } else {
                    cidx += 1;
                }
            }

            // 5. Immediate TX flush to daemon after processing local client requests.
            if pq_tx_off < pq_tx.len() {
                match flush_tcp_tx(&mut ch.conn, &mut pq_tx, &mut pq_tx_off) {
                    Ok(p) => did_work |= p,
                    Err(_) => {
                        remote_err_msg = Some("master remote connection lost");
                        break;
                    }
                }
            }

            let pq_room = pq_tx.len().saturating_sub(pq_tx_off) < MTMX_MAX_PQ_TX_BUF;
            let has_local_rx = clients
                .iter()
                .any(|c| c.rx_off < c.rx_buf.len() && c.can_read_from_local(pq_room));

            if !did_work && !exit_requested && !has_local_rx {
                let mut pfds = Vec::with_capacity(2 + clients.len());
                pfds.push(libc::pollfd {
                    fd: ch.conn.as_raw_fd(),
                    events: libc::POLLIN
                        | if pq_tx_off < pq_tx.len() {
                            libc::POLLOUT
                        } else {
                            0
                        },
                    revents: 0,
                });
                pfds.push(libc::pollfd {
                    fd: listener.as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                });
                for cli in &clients {
                    let mut ev: libc::c_short = 0;
                    if cli.can_read_from_local(pq_room) {
                        ev |= libc::POLLIN;
                    }
                    if cli.tx_off < cli.tx_buf.len() {
                        ev |= libc::POLLOUT;
                    }
                    if ev != 0 {
                        pfds.push(libc::pollfd {
                            fd: cli.stream.as_raw_fd(),
                            events: ev,
                            revents: 0,
                        });
                    }
                }
                let _ = unsafe { libc::poll(pfds.as_mut_ptr(), pfds.len() as libc::nfds_t, 25) };
            }
        }

        // Flush any pending client responses (e.g. EXIT OK or revocation ERR) before teardown.
        if let Some(msg) = remote_err_msg {
            for cli in &mut clients {
                if !matches!(cli.state, LocalClientState::Closing) {
                    cli.queue_frame(MTMX_TAG_ERR, msg.as_bytes());
                }
            }
        }
        for cli in &mut clients {
            let _ = cli.stream.set_nonblocking(false);
            let _ = cli.stream.set_write_timeout(Some(Duration::from_millis(200)));
            if cli.tx_off < cli.tx_buf.len() {
                let _ = cli.stream.write_all(&cli.tx_buf[cli.tx_off..]);
                let _ = cli.stream.flush();
            }
        }
        clients.clear();

        let _ = ch.conn.set_nonblocking(false);
        let _ = ch.conn.set_write_timeout(Some(Duration::from_millis(500)));
        if pq_tx_off < pq_tx.len() {
            let _ = ch.conn.write_all(&pq_tx[pq_tx_off..]);
        }
        let _ = ch.send_frame(&Mote2Frame::ChanClose {
            chan_id: 0,
            code: 0,
        });
        let _ = ch.conn.flush();
        let _ = ch.conn.shutdown(Shutdown::Both);
        Ok(())
    }

    fn connect_mtmx(control_path: &str, op: u8) -> Result<UnixStream, String> {
        let p = Path::new(control_path);
        validate_existing_control_socket(p)?;
        let mut stream = UnixStream::connect(p)
            .map_err(|e| format!("failed to connect to ControlPath '{control_path}': {e}"))?;
        let my_uid = unsafe { libc::geteuid() };
        verify_unix_peer_uid(&stream, my_uid)?;
        let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
        let hdr = [
            MTMX_MAGIC[0],
            MTMX_MAGIC[1],
            MTMX_MAGIC[2],
            MTMX_MAGIC[3],
            MTMX_VERSION,
            op,
        ];
        stream
            .write_all(&hdr)
            .map_err(|e| format!("mux header write failed: {e}"))?;
        Ok(stream)
    }

    pub(super) fn mux_check_unix(control_path: &str) -> Result<(u32, String), String> {
        let mut stream = connect_mtmx(control_path, MTMX_OP_CHECK)?;
        match read_mtmx_frame_blocking(&mut stream)? {
            Some((MTMX_TAG_OK, pl)) if pl.len() >= 4 => {
                let pid = u32::from_le_bytes(pl[0..4].try_into().unwrap());
                let target = String::from_utf8_lossy(&pl[4..]).into_owned();
                Ok((pid, target))
            }
            Some((MTMX_TAG_ERR, pl)) => Err(String::from_utf8_lossy(&pl).into_owned()),
            _ => Err("ControlMaster closed during check".into()),
        }
    }

    pub(super) fn mux_exit_unix(control_path: &str) -> Result<u32, String> {
        let mut stream = connect_mtmx(control_path, MTMX_OP_EXIT)?;
        let pid = match read_mtmx_frame_blocking(&mut stream)? {
            Some((MTMX_TAG_OK, pl)) if pl.len() >= 4 => {
                u32::from_le_bytes(pl[0..4].try_into().unwrap())
            }
            Some((MTMX_TAG_ERR, pl)) => return Err(String::from_utf8_lossy(&pl).into_owned()),
            _ => return Err("ControlMaster closed during exit".into()),
        };
        drop(stream);
        // Wait briefly for the master to finish unlinking its control socket cleanly.
        let dl = Instant::now() + Duration::from_secs(2);
        while Instant::now() < dl {
            if !Path::new(control_path).exists() {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        Ok(pid)
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn mux_exec_unix<R, W1, W2>(
        control_path: &str,
        command: &str,
        forward_agent_sock: Option<&str>,
        max_signs: Option<u32>,
        stdin_reader: Option<R>,
        mut out_io: W1,
        mut err_io: W2,
    ) -> Result<u8, String>
    where
        R: Read + Send + 'static,
        W1: Write,
        W2: Write,
    {
        ignore_sigpipe();
        let mut stream = connect_mtmx(control_path, MTMX_OP_EXEC)?;
        let mut req = Vec::with_capacity(1 + command.len());
        req.push(u8::from(forward_agent_sock.is_some()));
        req.extend_from_slice(command.as_bytes());
        write_mtmx_frame_blocking(&mut stream, MTMX_TAG_EXEC_REQ, &req)?;

        enum StdinMsg {
            Data(Vec<u8>),
            Eof,
        }
        let stdin_rx = stdin_reader.map(|mut reader| {
            let (tx, rx) = mpsc::sync_channel::<StdinMsg>(4);
            std::thread::spawn(move || {
                let mut buf = vec![0u8; MAX_TCP_EXT_DATA];
                loop {
                    match reader.read(&mut buf) {
                        Ok(0) => {
                            let _ = tx.send(StdinMsg::Eof);
                            break;
                        }
                        Ok(n) => {
                            if tx.send(StdinMsg::Data(buf[..n].to_vec())).is_err() {
                                break;
                            }
                        }
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                        Err(_) => {
                            let _ = tx.send(StdinMsg::Eof);
                            break;
                        }
                    }
                }
            });
            rx
        });

        let _ = stream.set_read_timeout(None);
        let _ = stream.set_write_timeout(None);
        stream
            .set_nonblocking(true)
            .map_err(|e| format!("mux nonblocking: {e}"))?;

        let mut sig_guard = ExecSignalGuard::install();
        let mut tx_buf: Vec<u8> = Vec::with_capacity(16_384);
        let mut tx_off = 0usize;
        let mut rx_buf: Vec<u8> = Vec::with_capacity(16_384);
        let mut rx_off = 0usize;
        let mut stdin_eof = stdin_rx.is_none();
        let mut stdin_window: usize = 65_536;
        let mut pending_stdin: Option<(Vec<u8>, usize)> = None;
        if stdin_eof {
            push_mtmx_frame(&mut tx_buf, MTMX_TAG_STDIN_EOF, &[]);
        }
        let mut agent_proxy = forward_agent_sock
            .map(|s| ClientAgentProxy::new(s.to_owned(), max_signs));
        let mut tmp = [0u8; 16_384];

        loop {
            let mut did_work = false;

            if let Some(action) = sig_guard.poll() {
                match action {
                    ExecClientSignalAction::Send(sig_code) => {
                        push_mtmx_frame(&mut tx_buf, MTMX_TAG_SIGNAL, &[sig_code]);
                        did_work = true;
                    }
                    ExecClientSignalAction::ForceExit(code) => {
                        let _ = out_io.flush();
                        let _ = err_io.flush();
                        return Ok(code);
                    }
                }
            }

            if !stdin_eof
                && stdin_window > 0
                && tx_buf.len().saturating_sub(tx_off) < MTMX_MAX_LOCAL_TX_BUF
            {
                for _ in 0..8 {
                    if stdin_window == 0
                        || tx_buf.len().saturating_sub(tx_off) >= MTMX_MAX_LOCAL_TX_BUF
                    {
                        break;
                    }
                    if pending_stdin.is_none() {
                        if let Some(ref rx) = stdin_rx {
                            match rx.try_recv() {
                                Ok(StdinMsg::Data(chunk)) if !chunk.is_empty() => {
                                    pending_stdin = Some((chunk, 0));
                                }
                                Ok(StdinMsg::Data(_)) => continue,
                                Ok(StdinMsg::Eof) | Err(mpsc::TryRecvError::Disconnected) => {
                                    push_mtmx_frame(&mut tx_buf, MTMX_TAG_STDIN_EOF, &[]);
                                    stdin_eof = true;
                                    did_work = true;
                                    break;
                                }
                                Err(mpsc::TryRecvError::Empty) => break,
                            }
                        } else {
                            break;
                        }
                    }
                    if let Some((buf, off)) = pending_stdin.as_mut() {
                        let avail = buf.len().saturating_sub(*off);
                        let take = avail.min(stdin_window).min(MAX_TCP_EXT_DATA);
                        if take > 0 {
                            push_mtmx_frame(&mut tx_buf, MTMX_TAG_STDIN, &buf[*off..*off + take]);
                            *off += take;
                            stdin_window -= take;
                            did_work = true;
                        }
                        if *off >= buf.len() {
                            pending_stdin = None;
                        }
                    }
                }
            }

            while tx_off < tx_buf.len() {
                match stream.write(&tx_buf[tx_off..]) {
                    Ok(0) => break,
                    Ok(n) => {
                        tx_off += n;
                        did_work = true;
                    }
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) if is_would_block(&e) => break,
                    Err(_) => break,
                }
            }
            if tx_off >= tx_buf.len() {
                tx_buf.clear();
                tx_off = 0;
            } else if tx_off >= 4096 {
                tx_buf.drain(..tx_off);
                tx_off = 0;
            }

            let mut eof = false;
            let mut read_err: Option<io::Error> = None;
            for _ in 0..8 {
                match stream.read(&mut tmp) {
                    Ok(0) => {
                        eof = true;
                        break;
                    }
                    Ok(n) => {
                        did_work = true;
                        rx_buf.extend_from_slice(&tmp[..n]);
                    }
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) if is_would_block(&e) => break,
                    Err(e) => {
                        read_err = Some(e);
                        break;
                    }
                }
            }

            let mut out_dirty = false;
            let mut err_dirty = false;
            loop {
                let avail = rx_buf.len().saturating_sub(rx_off);
                if avail < 5 {
                    break;
                }
                let tag = rx_buf[rx_off];
                let plen =
                    u32::from_le_bytes(rx_buf[rx_off + 1..rx_off + 5].try_into().unwrap()) as usize;
                if plen > MTMX_MAX_PAYLOAD {
                    return Err("mux protocol error: oversized frame".into());
                }
                if avail < 5 + plen {
                    break;
                }
                let start = rx_off + 5;
                let end = start + plen;
                match tag {
                    MTMX_TAG_STDOUT => {
                        out_io
                            .write_all(&rx_buf[start..end])
                            .map_err(|e| format!("stdout write failed: {e}"))?;
                        out_dirty = true;
                    }
                    MTMX_TAG_STDERR => {
                        err_io
                            .write_all(&rx_buf[start..end])
                            .map_err(|e| format!("stderr write failed: {e}"))?;
                        err_dirty = true;
                    }
                    MTMX_TAG_STDIN_WINDOW if plen == 4 => {
                        let credit =
                            u32::from_le_bytes(rx_buf[start..end].try_into().unwrap()) as usize;
                        stdin_window = stdin_window.saturating_add(credit);
                        did_work = true;
                    }
                    MTMX_TAG_EXIT if plen == 4 => {
                        let code =
                            u32::from_le_bytes(rx_buf[start..end].try_into().unwrap());
                        let _ = out_io.flush();
                        let _ = err_io.flush();
                        return Ok(code.min(255) as u8);
                    }
                    MTMX_TAG_ERR => {
                        let _ = out_io.flush();
                        let _ = err_io.flush();
                        let msg = String::from_utf8_lossy(&rx_buf[start..end]).into_owned();
                        return Err(msg);
                    }
                    MTMX_TAG_AGENT_REQ if plen >= 9 => {
                        if let Some(ref mut proxy) = agent_proxy {
                            let conn_id = u64::from_le_bytes(
                                rx_buf[start..start + 8].try_into().unwrap(),
                            );
                            let ag_eof = rx_buf[start + 8] != 0;
                            let ag_data = &rx_buf[start + 9..end];
                            for (rcid, reof, rdata) in
                                proxy.on_remote_chunk(conn_id, ag_eof, ag_data)
                            {
                                let mut pl = Vec::with_capacity(9 + rdata.len());
                                pl.extend_from_slice(&rcid.to_le_bytes());
                                pl.push(u8::from(reof));
                                pl.extend_from_slice(&rdata);
                                push_mtmx_frame(&mut tx_buf, MTMX_TAG_AGENT_RESP, &pl);
                            }
                        }
                    }
                    _ => return Err("unexpected MTMX exec response frame".into()),
                }
                rx_off = end;
            }
            if rx_off >= rx_buf.len() {
                rx_buf.clear();
                rx_off = 0;
            } else if rx_off >= 4096 {
                rx_buf.drain(..rx_off);
                rx_off = 0;
            }
            if out_dirty {
                out_io
                    .flush()
                    .map_err(|e| format!("stdout flush failed: {e}"))?;
            }
            if err_dirty {
                err_io
                    .flush()
                    .map_err(|e| format!("stderr flush failed: {e}"))?;
            }
            if let Some(e) = read_err {
                return Err(format!("mux read error: {e}"));
            }
            if eof {
                return Err("ControlMaster closed connection before command exit".into());
            }

            if !did_work {
                let mut pfd = libc::pollfd {
                    fd: stream.as_raw_fd(),
                    events: libc::POLLIN
                        | if tx_off < tx_buf.len() {
                            libc::POLLOUT
                        } else {
                            0
                        },
                    revents: 0,
                };
                let _ = unsafe { libc::poll(&mut pfd, 1, 10) };
            }
        }
    }

    fn relay_tcp_over_mtmx(
        control_path: &str,
        dst_host: &str,
        dst_port: u16,
        mut tcp_conn: TcpStream,
        stop: Arc<AtomicBool>,
    ) -> Result<(), String> {
        let mut unix_conn = connect_mtmx(control_path, MTMX_OP_TCP_FWD)?;
        let mut req = Vec::with_capacity(2 + dst_host.len());
        req.extend_from_slice(&dst_port.to_le_bytes());
        req.extend_from_slice(dst_host.as_bytes());
        write_mtmx_frame_blocking(&mut unix_conn, MTMX_TAG_TCP_FWD_REQ, &req)?;
        match read_mtmx_frame_blocking(&mut unix_conn)? {
            Some((MTMX_TAG_OK, _)) => {}
            Some((MTMX_TAG_ERR, pl)) => return Err(String::from_utf8_lossy(&pl).into_owned()),
            _ => return Err("ControlMaster closed tcp forward setup".into()),
        }

        let _ = unix_conn.set_read_timeout(None);
        let _ = unix_conn.set_write_timeout(None);
        let _ = unix_conn.set_nonblocking(true);
        let _ = tcp_conn.set_nodelay(true);
        let _ = tcp_conn.set_nonblocking(true);

        let mut u_tx: Vec<u8> = Vec::new();
        let mut u_tx_off = 0usize;
        let mut u_rx: Vec<u8> = Vec::new();
        let mut u_rx_off = 0usize;
        let mut t_tx: Vec<u8> = Vec::new();
        let mut t_tx_off = 0usize;
        let mut tcp_eof = false;
        let mut mux_eof = false;
        let mut tmp = [0u8; MAX_TCP_EXT_DATA];

        while !stop.load(Ordering::Relaxed) && !(tcp_eof && mux_eof && t_tx_off >= t_tx.len()) {
            let mut did_work = false;

            while u_tx_off < u_tx.len() {
                match unix_conn.write(&u_tx[u_tx_off..]) {
                    Ok(0) => {
                        mux_eof = true;
                        break;
                    }
                    Ok(n) => {
                        u_tx_off += n;
                        did_work = true;
                    }
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) if is_would_block(&e) => break,
                    Err(_) => {
                        mux_eof = true;
                        break;
                    }
                }
            }
            if u_tx_off >= u_tx.len() {
                u_tx.clear();
                u_tx_off = 0;
            } else if u_tx_off >= 4096 {
                u_tx.drain(..u_tx_off);
                u_tx_off = 0;
            }

            while t_tx_off < t_tx.len() {
                match tcp_conn.write(&t_tx[t_tx_off..]) {
                    Ok(0) => {
                        tcp_eof = true;
                        mux_eof = true;
                        break;
                    }
                    Ok(n) => {
                        t_tx_off += n;
                        did_work = true;
                    }
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) if is_would_block(&e) => break,
                    Err(_) => {
                        tcp_eof = true;
                        mux_eof = true;
                        break;
                    }
                }
            }
            if t_tx_off >= t_tx.len() {
                t_tx.clear();
                t_tx_off = 0;
                if mux_eof {
                    let _ = tcp_conn.shutdown(Shutdown::Write);
                }
            } else if t_tx_off >= 4096 {
                t_tx.drain(..t_tx_off);
                t_tx_off = 0;
            }

            if !tcp_eof && u_tx.len().saturating_sub(u_tx_off) < MTMX_MAX_LOCAL_TX_BUF {
                match tcp_conn.read(&mut tmp) {
                    Ok(0) => {
                        tcp_eof = true;
                        push_mtmx_frame(&mut u_tx, MTMX_TAG_FWD_EOF, &[]);
                        did_work = true;
                    }
                    Ok(n) => {
                        push_mtmx_frame(&mut u_tx, MTMX_TAG_FWD_DATA, &tmp[..n]);
                        did_work = true;
                    }
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                    Err(e) if is_would_block(&e) => {}
                    Err(_) => {
                        tcp_eof = true;
                        mux_eof = true;
                    }
                }
            }

            if !mux_eof && t_tx.len().saturating_sub(t_tx_off) < MTMX_MAX_LOCAL_TX_BUF {
                match unix_conn.read(&mut tmp) {
                    Ok(0) => {
                        mux_eof = true;
                        if t_tx_off >= t_tx.len() {
                            let _ = tcp_conn.shutdown(Shutdown::Write);
                        }
                        did_work = true;
                    }
                    Ok(n) => {
                        u_rx.extend_from_slice(&tmp[..n]);
                        did_work = true;
                    }
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                    Err(e) if is_would_block(&e) => {}
                    Err(_) => {
                        mux_eof = true;
                        tcp_eof = true;
                    }
                }
            }

            loop {
                let avail = u_rx.len().saturating_sub(u_rx_off);
                if avail < 5 {
                    break;
                }
                let tag = u_rx[u_rx_off];
                let plen = u32::from_le_bytes(
                    u_rx[u_rx_off + 1..u_rx_off + 5].try_into().unwrap(),
                ) as usize;
                if plen > MTMX_MAX_PAYLOAD {
                    return Err("mux forward frame overflow".into());
                }
                if avail < 5 + plen {
                    break;
                }
                let start = u_rx_off + 5;
                let end = start + plen;
                match tag {
                    MTMX_TAG_FWD_DATA_S => {
                        t_tx.extend_from_slice(&u_rx[start..end]);
                    }
                    MTMX_TAG_FWD_EOF_S => {
                        mux_eof = true;
                        if t_tx_off >= t_tx.len() {
                            let _ = tcp_conn.shutdown(Shutdown::Write);
                        }
                    }
                    MTMX_TAG_FWD_CLOSE => {
                        mux_eof = true;
                        tcp_eof = true;
                    }
                    _ => {
                        mux_eof = true;
                        tcp_eof = true;
                    }
                }
                u_rx_off = end;
            }
            if u_rx_off >= u_rx.len() {
                u_rx.clear();
                u_rx_off = 0;
            } else if u_rx_off >= 4096 {
                u_rx.drain(..u_rx_off);
                u_rx_off = 0;
            }

            if !did_work {
                let mut pfds = [
                    libc::pollfd {
                        fd: unix_conn.as_raw_fd(),
                        events: if !mux_eof { libc::POLLIN } else { 0 }
                            | if u_tx_off < u_tx.len() {
                                libc::POLLOUT
                            } else {
                                0
                            },
                        revents: 0,
                    },
                    libc::pollfd {
                        fd: tcp_conn.as_raw_fd(),
                        events: if !tcp_eof { libc::POLLIN } else { 0 }
                            | if t_tx_off < t_tx.len() {
                                libc::POLLOUT
                            } else {
                                0
                            },
                        revents: 0,
                    },
                ];
                let _ = unsafe { libc::poll(pfds.as_mut_ptr(), 2, 20) };
            }
        }
        Ok(())
    }

    pub(super) fn mux_run_local_port_forward_unix(
        control_path: &str,
        local_bind: SocketAddr,
        dst_host: &str,
        dst_port: u16,
        stop: Arc<AtomicBool>,
    ) -> Result<(), String> {
        // Verify master is live up front.
        let _ = mux_check_unix(control_path)?;
        let listener =
            TcpListener::bind(local_bind).map_err(|e| format!("local forward bind: {e}"))?;
        let _ = listener.set_nonblocking(true);
        let actual = listener
            .local_addr()
            .map_err(|e| format!("local_addr: {e}"))?;
        if !client_quiet_mode() {
            eprintln!(
                "mote-forward (mux): -L {} -> {dst_host}:{dst_port}",
                fmt_sock_addr(actual)
            );
        }
        while !stop.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((conn, _)) => {
                    let cp = control_path.to_owned();
                    let dh = dst_host.to_owned();
                    let st = stop.clone();
                    std::thread::spawn(move || {
                        let _ = relay_tcp_over_mtmx(&cp, &dh, dst_port, conn, st);
                    });
                }
                Err(e) if is_would_block(&e) => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(e) => return Err(format!("local accept: {e}")),
            }
        }
        Ok(())
    }

    fn encode_bootstrap(cfg: &ControlMasterConfig) -> Result<Vec<u8>, String> {
        let tb = cfg.target_spec.as_bytes();
        let kb = cfg.key_or_agent.as_bytes();
        let cb = cfg.control_path.as_bytes();
        if tb.len() > u16::MAX as usize
            || kb.len() > u16::MAX as usize
            || cb.len() > u16::MAX as usize
            || cfg.cert_bytes.len() > 65_536
        {
            return Err("mux master bootstrap parameters too large".into());
        }
        let mut out = Vec::with_capacity(64 + tb.len() + kb.len() + cb.len() + cfg.cert_bytes.len());
        out.extend_from_slice(BOOTSTRAP_MAGIC);
        out.push(1u8);
        out.extend_from_slice(&(tb.len() as u16).to_le_bytes());
        out.extend_from_slice(tb);
        out.extend_from_slice(&(kb.len() as u16).to_le_bytes());
        out.extend_from_slice(kb);
        out.extend_from_slice(&cfg.expected_server_pub);
        out.extend_from_slice(&(cfg.cert_bytes.len() as u32).to_le_bytes());
        out.extend_from_slice(&cfg.cert_bytes);
        out.extend_from_slice(&(cb.len() as u16).to_le_bytes());
        out.extend_from_slice(cb);
        let (pkind, psecs) = match cfg.persist {
            ControlPersist::No => (0u8, 0u64),
            ControlPersist::Yes => (1u8, 0u64),
            ControlPersist::Seconds(s) => (2u8, s),
        };
        out.push(pkind);
        out.extend_from_slice(&psecs.to_le_bytes());
        let timeout_s = cfg.connect_timeout.map(|d| d.as_secs()).unwrap_or(0);
        out.extend_from_slice(&timeout_s.to_le_bytes());
        out.push(u8::from(client_batch_mode()));
        out.push(u8::from(client_quiet_mode()));
        Ok(out)
    }

    fn read_exact_stdin(r: &mut dyn Read, buf: &mut [u8]) -> Result<(), String> {
        r.read_exact(buf)
            .map_err(|e| format!("mux bootstrap read failed: {e}"))
    }

    fn read_str_u16(r: &mut dyn Read) -> Result<String, String> {
        let mut lb = [0u8; 2];
        read_exact_stdin(r, &mut lb)?;
        let len = u16::from_le_bytes(lb) as usize;
        let mut b = vec![0u8; len];
        read_exact_stdin(r, &mut b)?;
        String::from_utf8(b).map_err(|_| "invalid UTF-8 in mux bootstrap".into())
    }

    pub(super) fn run_detached_master_from_stdin_unix() -> Result<(), String> {
        let mut stdin = io::stdin().lock();
        let mut magic = [0u8; 5];
        read_exact_stdin(&mut stdin, &mut magic)?;
        if &magic[0..4] != BOOTSTRAP_MAGIC || magic[4] != 1 {
            return Err("invalid mux master bootstrap header".into());
        }
        let target_spec = read_str_u16(&mut stdin)?;
        let key_or_agent = read_str_u16(&mut stdin)?;
        let mut server_pub = [0u8; 32];
        read_exact_stdin(&mut stdin, &mut server_pub)?;
        let mut clen_b = [0u8; 4];
        read_exact_stdin(&mut stdin, &mut clen_b)?;
        let clen = u32::from_le_bytes(clen_b) as usize;
        if clen > 65_536 {
            return Err("mux bootstrap cert too large".into());
        }
        let mut cert_bytes = vec![0u8; clen];
        if clen > 0 {
            read_exact_stdin(&mut stdin, &mut cert_bytes)?;
        }
        let control_path = read_str_u16(&mut stdin)?;
        let mut pkind = [0u8; 1];
        read_exact_stdin(&mut stdin, &mut pkind)?;
        let mut psecs_b = [0u8; 8];
        read_exact_stdin(&mut stdin, &mut psecs_b)?;
        let psecs = u64::from_le_bytes(psecs_b);
        let persist = match pkind[0] {
            0 => ControlPersist::No,
            1 => ControlPersist::Yes,
            2 => ControlPersist::Seconds(psecs),
            _ => return Err("invalid mux persist mode".into()),
        };
        let mut tsecs_b = [0u8; 8];
        read_exact_stdin(&mut stdin, &mut tsecs_b)?;
        let tsecs = u64::from_le_bytes(tsecs_b);
        let connect_timeout = (tsecs > 0).then(|| Duration::from_secs(tsecs));
        let mut flags = [0u8; 2];
        read_exact_stdin(&mut stdin, &mut flags)?;
        drop(stdin);

        // Detach completely into a new session and redirect stdio to /dev/null.
        unsafe {
            let _ = libc::setsid();
            let dn = libc::open(c"/dev/null".as_ptr(), libc::O_RDWR);
            if dn >= 0 {
                let _ = libc::dup2(dn, 0);
                let _ = libc::dup2(dn, 1);
                let _ = libc::dup2(dn, 2);
                if dn > 2 {
                    libc::close(dn);
                }
            }
        }
        set_client_batch_mode(flags[0] != 0);
        set_client_quiet_mode(flags[1] != 0);
        set_client_connect_timeout(connect_timeout);

        run_control_master_inner(
            ControlMasterConfig {
                target_spec,
                key_or_agent,
                expected_server_pub: server_pub,
                cert_bytes,
                control_path,
                persist,
                connect_timeout,
            },
            Arc::new(AtomicBool::new(false)),
            true,
        )
        .map_err(fmt_rt_err)
    }

    pub(super) fn spawn_detached_master_and_wait_unix(
        cfg: &ControlMasterConfig,
        wait_timeout: Duration,
    ) -> Result<(), String> {
        validate_control_parent_dir(Path::new(&cfg.control_path), true)?;
        let payload = encode_bootstrap(cfg)?;
        let exe = std::env::current_exe()
            .map_err(|e| format!("locate mote binary for ControlMaster: {e}"))?;
        let mut child = std::process::Command::new(exe)
            .arg("_mux-master")
            .env_remove("MOTE_GRANT")
            .env_remove("MOTE_KEY_PASSPHRASE")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .map_err(|e| format!("spawn detached ControlMaster: {e}"))?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin
                .write_all(&payload)
                .map_err(|e| format!("write ControlMaster bootstrap: {e}"))?;
            let _ = stdin.flush();
        }
        let dl = Instant::now() + wait_timeout;
        while Instant::now() < dl {
            if mux_check_unix(&cfg.control_path).is_ok() {
                return Ok(());
            }
            match child.try_wait() {
                Ok(Some(st)) => {
                    // Another concurrent caller may have won the bind race; check socket once more.
                    if mux_check_unix(&cfg.control_path).is_ok() {
                        return Ok(());
                    }
                    return Err(format!(
                        "background ControlMaster exited before socket became ready (status={st})"
                    ));
                }
                Ok(None) => std::thread::sleep(Duration::from_millis(10)),
                Err(e) => return Err(format!("wait ControlMaster startup: {e}")),
            }
        }
        Err(format!(
            "timed out waiting for ControlMaster socket '{}' readiness",
            cfg.control_path
        ))
    }
}

/// Run a foreground ControlMaster loop serving `cfg.control_path` until `-O exit`,
/// `ControlPersist` idle timeout, `stop` flag, or remote disconnect/revocation.
pub fn run_control_master(cfg: ControlMasterConfig, stop: Arc<AtomicBool>) -> Result<(), String> {
    #[cfg(unix)]
    {
        unix_imp::run_control_master_inner(cfg, stop, false).map_err(fmt_rt_err)
    }
    #[cfg(not(unix))]
    {
        let _ = (cfg, stop);
        Err("ControlMaster Unix sockets require Unix (use -o ControlPath=none on Windows)".into())
    }
}

/// Foreground CLI entrypoint for `mote -M -S <sock> <host>` (also installs SIGTERM/SIGINT handlers).
pub fn run_control_master_foreground(cfg: ControlMasterConfig) -> Result<(), String> {
    #[cfg(unix)]
    {
        unix_imp::run_control_master_inner(cfg, Arc::new(AtomicBool::new(false)), true)
            .map_err(fmt_rt_err)
    }
    #[cfg(not(unix))]
    {
        let _ = cfg;
        Err("ControlMaster Unix sockets require Unix (use -o ControlPath=none on Windows)".into())
    }
}

/// Internal entrypoint invoked by detached `_mux-master` child processes.
pub fn run_detached_master_from_stdin() -> Result<(), String> {
    #[cfg(unix)]
    {
        unix_imp::run_detached_master_from_stdin_unix()
    }
    #[cfg(not(unix))]
    {
        Err("ControlMaster Unix sockets require Unix".into())
    }
}

/// Ensure a live ControlMaster is listening on `cfg.control_path`, spawning a detached background
/// master and waiting up to `wait_timeout` (typically 2s) if none is currently running.
pub fn ensure_control_master_running(
    cfg: &ControlMasterConfig,
    wait_timeout: Duration,
) -> Result<(), String> {
    #[cfg(unix)]
    {
        if unix_imp::mux_check_unix(&cfg.control_path).is_ok() {
            return Ok(());
        }
        unix_imp::spawn_detached_master_and_wait_unix(cfg, wait_timeout)
    }
    #[cfg(not(unix))]
    {
        let _ = (cfg, wait_timeout);
        Err("ControlMaster Unix sockets require Unix (use -o ControlPath=none on Windows)".into())
    }
}

/// Check whether a live ControlMaster is listening on `control_path` (`-O check`).
/// Returns `(master_pid, target_spec)` after verifying live end-to-end connectivity.
pub fn mux_check(control_path: &str) -> Result<(u32, String), String> {
    #[cfg(unix)]
    {
        unix_imp::mux_check_unix(control_path)
    }
    #[cfg(not(unix))]
    {
        let _ = control_path;
        Err("ControlMaster Unix sockets require Unix".into())
    }
}

/// Ask a running ControlMaster on `control_path` to shut down cleanly (`-O exit`).
pub fn mux_exit(control_path: &str) -> Result<u32, String> {
    #[cfg(unix)]
    {
        unix_imp::mux_exit_unix(control_path)
    }
    #[cfg(not(unix))]
    {
        let _ = control_path;
        Err("ControlMaster Unix sockets require Unix".into())
    }
}

/// Execute a remote command over an active ControlMaster Unix socket with streaming
/// stdin/stdout/stderr and optional constrained SSH agent forwarding (`-A`).
#[allow(clippy::too_many_arguments)]
pub fn mux_exec_streaming<R, W1, W2>(
    control_path: &str,
    command: &str,
    forward_agent_sock: Option<&str>,
    max_signs: Option<u32>,
    stdin_reader: Option<R>,
    stdout_writer: W1,
    stderr_writer: W2,
) -> Result<u8, String>
where
    R: Read + Send + 'static,
    W1: Write,
    W2: Write,
{
    #[cfg(unix)]
    {
        unix_imp::mux_exec_unix(
            control_path,
            command,
            forward_agent_sock,
            max_signs,
            stdin_reader,
            stdout_writer,
            stderr_writer,
        )
    }
    #[cfg(not(unix))]
    {
        let _ = (
            control_path,
            command,
            forward_agent_sock,
            max_signs,
            stdin_reader,
            stdout_writer,
            stderr_writer,
        );
        Err("ControlMaster Unix sockets require Unix".into())
    }
}

/// Forward local TCP connections (`-L`) over an active ControlMaster Unix socket (`MTMX_OP_TCP_FWD`).
pub fn mux_run_local_port_forward(
    control_path: &str,
    local_bind: SocketAddr,
    dst_host: &str,
    dst_port: u16,
    stop: Arc<AtomicBool>,
) -> Result<(), String> {
    #[cfg(unix)]
    {
        unix_imp::mux_run_local_port_forward_unix(control_path, local_bind, dst_host, dst_port, stop)
    }
    #[cfg(not(unix))]
    {
        let _ = (control_path, local_bind, dst_host, dst_port, stop);
        Err("ControlMaster Unix sockets require Unix".into())
    }
}

/// Validate an existing ControlPath socket fails closed on symlink/wrong-owner/non-0600 permissions.
#[cfg(unix)]
pub fn validate_control_socket_path(control_path: &str) -> Result<(), String> {
    unix_imp::validate_existing_control_socket(Path::new(control_path))
}
