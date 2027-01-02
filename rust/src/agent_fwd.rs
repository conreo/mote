//! Constrained SSH Agent Forwarding (`-A` / `--forward-agent`) over MOTE/2 `CHAN_KIND_AGENT_FWD` (7).
//!
//! Security model (fail-closed):
//! - Client-side strict allowlist filter parses OpenSSH length-prefixed agent frames
//!   (`[4-byte BE len][1-byte msg_type][payload]`, max 256 KiB).
//! - ONLY read/sign opcodes are permitted to reach the user's local `SSH_AUTH_SOCK`:
//!     - `SSH2_AGENTC_REQUEST_IDENTITIES (11)`
//!     - `SSH2_AGENTC_SIGN_REQUEST (13)` (with optional `max_signs` budget)
//! - ALL mutating, locking, smartcard, extension, legacy SSHv1, and unknown opcodes
//!   (`ADD_IDENTITY=17`, `REMOVE_IDENTITY=18`, `REMOVE_ALL=19`, `ADD_SMARTCARD=20`,
//!   `LOCK=22`, `UNLOCK=23`, `ADD_ID_CONSTRAINED=25`, `EXTENSION=27`, etc.) receive an
//!   immediate synthetic `SSH_AGENT_FAILURE` (`[0, 0, 0, 1, 5]`) WITHOUT ever opening or
//!   touching the client's local `SSH_AUTH_SOCK`.
//! - Daemon-side Unix socket is created inside a unique mode-`0700` temp directory with
//!   mode-`0600` socket permissions, peer-UID verified on every `accept()`, and cleaned up
//!   deterministically via RAII `Drop` when the session closes or is revoked.

#[cfg(unix)]
use std::io;
use std::io::{Read, Write};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    mpsc, Arc,
};
use std::time::Duration;

#[cfg(unix)]
use crate::mote2_crypto::{CAP_EXEC, CAP_PTY};
#[cfg(unix)]
use crate::mote2_features::{
    CHAN_KIND_AGENT_FWD, CHAN_KIND_MUX_PING, STREAM_STDERR, STREAM_STDIN, STREAM_STDOUT,
};
use crate::mote2_features::{Mote2Frame, MAX_TCP_EXT_DATA};
#[cfg(unix)]
use crate::mote2_runtime::{
    connect_pq_tcp_with_cert, fmt_rt_err, ignore_sigpipe, is_would_block, ExecClientSignalAction,
    ExecSignalGuard,
};
use crate::mote2_runtime::{flush_tcp_tx, poll_tcp_nb, RtErr, TcpV2Channel};
use crate::v03_ops::SessionRevocationGuard;

pub const MAX_AGENT_MSG_LEN: usize = 262_144; // 256 KiB
pub const SSH_AGENT_FAILURE: u8 = 5;
pub const SSH_AGENT_SUCCESS: u8 = 6;
pub const SSH2_AGENTC_REQUEST_IDENTITIES: u8 = 11;
pub const SSH2_AGENT_IDENTITIES_ANSWER: u8 = 12;
pub const SSH2_AGENTC_SIGN_REQUEST: u8 = 13;
pub const SSH2_AGENT_SIGN_RESPONSE: u8 = 14;
pub const SSH2_AGENTC_ADD_IDENTITY: u8 = 17;
pub const SSH2_AGENTC_REMOVE_IDENTITY: u8 = 18;
pub const SSH2_AGENTC_REMOVE_ALL_IDENTITIES: u8 = 19;
pub const SSH_AGENTC_ADD_SMARTCARD_KEY: u8 = 20;
pub const SSH_AGENTC_REMOVE_SMARTCARD_KEY: u8 = 21;
pub const SSH_AGENTC_LOCK: u8 = 22;
pub const SSH_AGENTC_UNLOCK: u8 = 23;
pub const SSH2_AGENTC_ADD_ID_CONSTRAINED: u8 = 25;
pub const SSH_AGENTC_ADD_SMARTCARD_KEY_CONSTRAINED: u8 = 26;
pub const SSH_AGENTC_EXTENSION: u8 = 27;

/// Wire-encoded OpenSSH `SSH_AGENT_FAILURE` (`len = 1`, `type = 5`).
pub const AGENT_FAILURE_FRAME: [u8; 5] = [0, 0, 0, 1, SSH_AGENT_FAILURE];

const MAX_CONCURRENT_AGENT_CONNS: usize = 32;
const MAX_AGENT_CHANNEL_TX_BUF: usize = 262_144;
#[cfg(unix)]
const MAX_REMOTE_AGENT_TX_BUF: usize = 512 * 1024;
#[cfg(unix)]
const MAX_CLIENT_EXEC_TX_BUF: usize = 131_072;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AgentFilterDecision {
    AllowListIdentities,
    AllowSign { flags: u32 },
    Deny { opcode: u8, reason: &'static str },
}

fn denied_opcode_reason(opcode: u8) -> &'static str {
    match opcode {
        SSH2_AGENTC_ADD_IDENTITY => "blocked ADD_IDENTITY",
        SSH2_AGENTC_REMOVE_IDENTITY => "blocked REMOVE_IDENTITY",
        SSH2_AGENTC_REMOVE_ALL_IDENTITIES => "blocked REMOVE_ALL_IDENTITIES",
        SSH_AGENTC_ADD_SMARTCARD_KEY => "blocked ADD_SMARTCARD_KEY",
        SSH_AGENTC_REMOVE_SMARTCARD_KEY => "blocked REMOVE_SMARTCARD_KEY",
        SSH_AGENTC_LOCK => "blocked LOCK",
        SSH_AGENTC_UNLOCK => "blocked UNLOCK",
        SSH2_AGENTC_ADD_ID_CONSTRAINED => "blocked ADD_ID_CONSTRAINED",
        SSH_AGENTC_ADD_SMARTCARD_KEY_CONSTRAINED => "blocked ADD_SMARTCARD_KEY_CONSTRAINED",
        SSH_AGENTC_EXTENSION => "blocked EXTENSION",
        1..=9 => "blocked legacy SSHv1 agent opcode",
        _ => "blocked unknown agent opcode",
    }
}

fn skip_ssh_string(buf: &[u8], pos: &mut usize) -> Option<usize> {
    if *pos + 4 > buf.len() {
        return None;
    }
    let n = u32::from_be_bytes(buf[*pos..*pos + 4].try_into().ok()?) as usize;
    *pos += 4;
    if n > MAX_AGENT_MSG_LEN || *pos + n > buf.len() {
        return None;
    }
    *pos += n;
    Some(n)
}

/// Stateless strict allowlist check on a single OpenSSH agent message body (`[opcode][payload...]`).
pub fn filter_agent_frame(msg_body: &[u8]) -> AgentFilterDecision {
    let mut st = AgentFilterState::new(None);
    st.check_request(msg_body)
}

/// Stateful strict allowlist filter tracking sign budget and denied request counts.
#[derive(Debug, Clone)]
pub struct AgentFilterState {
    pub max_signs: Option<u32>,
    pub signs_used: u32,
    pub list_requests: u64,
    pub denied_count: u64,
}

impl AgentFilterState {
    pub const fn new(max_signs: Option<u32>) -> Self {
        Self {
            max_signs,
            signs_used: 0,
            list_requests: 0,
            denied_count: 0,
        }
    }

    pub fn check_request(&mut self, msg_body: &[u8]) -> AgentFilterDecision {
        if msg_body.is_empty() || msg_body.len() > MAX_AGENT_MSG_LEN {
            self.denied_count += 1;
            return AgentFilterDecision::Deny {
                opcode: 0,
                reason: "invalid agent message length",
            };
        }
        let opcode = msg_body[0];
        match opcode {
            SSH2_AGENTC_REQUEST_IDENTITIES => {
                if msg_body.len() != 1 {
                    self.denied_count += 1;
                    return AgentFilterDecision::Deny {
                        opcode,
                        reason: "malformed REQUEST_IDENTITIES trailing bytes",
                    };
                }
                self.list_requests += 1;
                AgentFilterDecision::AllowListIdentities
            }
            SSH2_AGENTC_SIGN_REQUEST => {
                let mut pos = 1usize;
                if skip_ssh_string(msg_body, &mut pos).is_none()
                    || skip_ssh_string(msg_body, &mut pos).is_none()
                    || pos + 4 != msg_body.len()
                {
                    self.denied_count += 1;
                    return AgentFilterDecision::Deny {
                        opcode,
                        reason: "malformed SIGN_REQUEST frame",
                    };
                }
                let flags = u32::from_be_bytes(msg_body[pos..pos + 4].try_into().unwrap());
                if let Some(limit) = self.max_signs {
                    if self.signs_used >= limit {
                        self.denied_count += 1;
                        return AgentFilterDecision::Deny {
                            opcode,
                            reason: "sign request budget exhausted",
                        };
                    }
                }
                self.signs_used = self.signs_used.saturating_add(1);
                AgentFilterDecision::AllowSign { flags }
            }
            _ => {
                self.denied_count += 1;
                AgentFilterDecision::Deny {
                    opcode,
                    reason: denied_opcode_reason(opcode),
                }
            }
        }
    }
}

/// Incremental reassembler for OpenSSH length-prefixed agent frames (`[4-byte BE len][body]`).
#[derive(Default)]
pub struct AgentStreamDecoder {
    buf: Vec<u8>,
}

impl AgentStreamDecoder {
    pub fn new() -> Self {
        Self { buf: Vec::new() }
    }

    /// Append raw stream bytes and drain all complete agent message bodies.
    /// Fails closed if any declared frame length is `0` or exceeds `MAX_AGENT_MSG_LEN` (256 KiB).
    pub fn push_and_drain(&mut self, data: &[u8]) -> Result<Vec<Vec<u8>>, &'static str> {
        if self.buf.len().saturating_add(data.len()) > MAX_AGENT_MSG_LEN + 4 + MAX_TCP_EXT_DATA {
            self.buf.clear();
            return Err("agent stream buffer overflow");
        }
        self.buf.extend_from_slice(data);
        let mut out = Vec::new();
        let mut pos = 0usize;
        while pos + 4 <= self.buf.len() {
            let mlen = u32::from_be_bytes(self.buf[pos..pos + 4].try_into().unwrap()) as usize;
            if mlen == 0 || mlen > MAX_AGENT_MSG_LEN {
                self.buf.clear();
                return Err("agent message length out of bounds");
            }
            if pos + 4 + mlen > self.buf.len() {
                break;
            }
            out.push(self.buf[pos + 4..pos + 4 + mlen].to_vec());
            pos += 4 + mlen;
        }
        if pos > 0 {
            self.buf.drain(..pos);
        }
        Ok(out)
    }
}

/// Verify that the peer on a Unix domain socket matches `expected_uid` via `SO_PEERCRED`
/// (Linux/Android) or `getpeereid` (macOS/BSD). Fails closed on error.
#[cfg(unix)]
pub(crate) fn verify_unix_peer_uid(
    stream: &std::os::unix::net::UnixStream,
    expected_uid: libc::uid_t,
) -> Result<(), String> {
    use std::os::fd::AsRawFd;
    let fd = stream.as_raw_fd();

    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        let mut cred: libc::ucred = unsafe { core::mem::zeroed() };
        let mut len = core::mem::size_of::<libc::ucred>() as libc::socklen_t;
        let rc = unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                (&mut cred as *mut libc::ucred).cast(),
                &mut len,
            )
        };
        if rc != 0 || len as usize != core::mem::size_of::<libc::ucred>() {
            return Err("failed to query Unix peer credentials (SO_PEERCRED)".into());
        }
        if cred.uid != expected_uid {
            return Err(format!(
                "Unix socket peer UID {} does not match expected UID {}",
                cred.uid, expected_uid
            ));
        }
        Ok(())
    }

    #[cfg(any(
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        target_os = "ios",
    ))]
    {
        let mut euid: libc::uid_t = 0;
        let mut egid: libc::gid_t = 0;
        let rc = unsafe { libc::getpeereid(fd, &mut euid, &mut egid) };
        if rc != 0 {
            return Err("failed to query Unix peer credentials (getpeereid)".into());
        }
        if euid != expected_uid {
            return Err(format!(
                "Unix socket peer UID {} does not match expected UID {}",
                euid, expected_uid
            ));
        }
        Ok(())
    }

    #[cfg(not(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        target_os = "ios",
    )))]
    {
        let _ = (fd, expected_uid);
        Err("peer UID verification not supported on this OS".into())
    }
}

#[cfg(unix)]
fn forward_allowed_to_local_agent(sock_path: &str, msg_body: &[u8]) -> Vec<u8> {
    use std::os::unix::net::UnixStream;
    let Ok(mut stream) = UnixStream::connect(sock_path) else {
        return AGENT_FAILURE_FRAME.to_vec();
    };
    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));

    let mut req = Vec::with_capacity(4 + msg_body.len());
    req.extend_from_slice(&(msg_body.len() as u32).to_be_bytes());
    req.extend_from_slice(msg_body);
    if stream.write_all(&req).is_err() {
        return AGENT_FAILURE_FRAME.to_vec();
    }
    let mut hdr = [0u8; 4];
    if stream.read_exact(&mut hdr).is_err() {
        return AGENT_FAILURE_FRAME.to_vec();
    }
    let rlen = u32::from_be_bytes(hdr) as usize;
    if rlen == 0 || rlen > MAX_AGENT_MSG_LEN {
        return AGENT_FAILURE_FRAME.to_vec();
    }
    let mut resp = vec![0u8; 4 + rlen];
    resp[..4].copy_from_slice(&hdr);
    if stream.read_exact(&mut resp[4..]).is_err() {
        return AGENT_FAILURE_FRAME.to_vec();
    }
    let rop = resp[4];
    if !matches!(
        rop,
        SSH2_AGENT_IDENTITIES_ANSWER | SSH2_AGENT_SIGN_RESPONSE | SSH_AGENT_FAILURE
    ) {
        return AGENT_FAILURE_FRAME.to_vec();
    }
    resp
}

#[cfg(not(unix))]
fn forward_allowed_to_local_agent(_sock_path: &str, _msg_body: &[u8]) -> Vec<u8> {
    AGENT_FAILURE_FRAME.to_vec()
}

/// Client-side constrained agent proxy handling multiplexed `conn_id` streams from the daemon.
pub struct ClientAgentProxy {
    local_sock_path: String,
    pub filter: AgentFilterState,
    conns: Vec<(u64, AgentStreamDecoder)>,
}

impl ClientAgentProxy {
    pub fn new(local_sock_path: String, max_signs: Option<u32>) -> Self {
        Self {
            local_sock_path,
            filter: AgentFilterState::new(max_signs),
            conns: Vec::new(),
        }
    }

    fn emit_chunked(
        out: &mut Vec<(u64, bool, Vec<u8>)>,
        conn_id: u64,
        bytes: &[u8],
    ) {
        let mut off = 0usize;
        while off < bytes.len() {
            let take = (bytes.len() - off).min(MAX_TCP_EXT_DATA);
            out.push((conn_id, false, bytes[off..off + take].to_vec()));
            off += take;
        }
    }

    /// Process an incoming chunk for `conn_id` from the remote daemon and return
    /// `(conn_id, eof, data)` response chunks to send back over `CHAN_KIND_AGENT_FWD`.
    pub fn on_remote_chunk(
        &mut self,
        conn_id: u64,
        eof: bool,
        data: &[u8],
    ) -> Vec<(u64, bool, Vec<u8>)> {
        let mut out = Vec::new();
        if conn_id == 0 {
            return out;
        }
        let idx = match self.conns.iter().position(|(id, _)| *id == conn_id) {
            Some(i) => i,
            None => {
                if self.conns.len() >= MAX_CONCURRENT_AGENT_CONNS {
                    out.push((conn_id, false, AGENT_FAILURE_FRAME.to_vec()));
                    out.push((conn_id, true, Vec::new()));
                    return out;
                }
                self.conns.push((conn_id, AgentStreamDecoder::new()));
                self.conns.len() - 1
            }
        };

        let mut fatal = false;
        if !data.is_empty() {
            match self.conns[idx].1.push_and_drain(data) {
                Ok(msgs) => {
                    for msg in msgs {
                        let reply = match self.filter.check_request(&msg) {
                            AgentFilterDecision::AllowListIdentities
                            | AgentFilterDecision::AllowSign { .. } => {
                                forward_allowed_to_local_agent(&self.local_sock_path, &msg)
                            }
                            AgentFilterDecision::Deny { .. } => AGENT_FAILURE_FRAME.to_vec(),
                        };
                        Self::emit_chunked(&mut out, conn_id, &reply);
                    }
                }
                Err(_) => {
                    out.push((conn_id, false, AGENT_FAILURE_FRAME.to_vec()));
                    out.push((conn_id, true, Vec::new()));
                    fatal = true;
                }
            }
        }
        if fatal || eof {
            if let Some(pos) = self.conns.iter().position(|(id, _)| *id == conn_id) {
                self.conns.swap_remove(pos);
            }
            if !fatal && eof {
                out.push((conn_id, true, Vec::new()));
            }
        }
        out
    }
}

// ============================================================================
// Daemon-side RAII Remote Agent Socket (`0700` temp dir + `0600` `agent.sock`)
// ============================================================================

#[cfg(unix)]
mod remote_sock_imp {
    use super::*;
    use std::ffi::CString;
    use std::fs;
    use std::os::fd::{AsRawFd, RawFd};
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::path::{Path, PathBuf};

    struct RemoteAgentConn {
        conn_id: u64,
        stream: UnixStream,
        tx_buf: Vec<u8>,
        tx_off: usize,
        remote_eof: bool,
        client_eof: bool,
        aborted: bool,
    }

    impl RemoteAgentConn {
        fn new(conn_id: u64, stream: UnixStream) -> Self {
            let _ = stream.set_nonblocking(true);
            Self {
                conn_id,
                stream,
                tx_buf: Vec::new(),
                tx_off: 0,
                remote_eof: false,
                client_eof: false,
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
            if self.client_eof && self.tx_off >= self.tx_buf.len() && !self.aborted {
                let _ = self.stream.shutdown(std::net::Shutdown::Write);
            }
            progressed
        }

        fn is_done(&self) -> bool {
            self.aborted || (self.remote_eof && self.client_eof && self.tx_off >= self.tx_buf.len())
        }
    }

    /// Daemon-side Unix domain socket (`<dir>/agent.sock`) inside a private `0700` temp directory.
    /// Automatically removes `agent.sock` and the parent directory on `Drop`.
    pub(crate) struct RemoteAgentSocket {
        dir_path: PathBuf,
        dir_fd: RawFd,
        dir_dev: u64,
        dir_ino: u64,
        sock_path_str: String,
        listener: UnixListener,
        allowed_uid: libc::uid_t,
        next_conn_id: u64,
        conns: Vec<RemoteAgentConn>,
    }

    impl RemoteAgentSocket {
        #[cold]
        #[inline(never)]
        pub(crate) fn create(
            target_user: Option<&str>,
            allow_root_users: bool,
        ) -> Result<Self, RtErr> {
            let euid = unsafe { libc::geteuid() };
            crate::pty_sys::validate_root_exec_target(euid, target_user, allow_root_users)
                .map_err(RtErr::Msg)?;
            let mut switch_ids: Option<(libc::uid_t, libc::gid_t)> = None;
            let allowed_uid = if let Some(u) = target_user {
                let creds = crate::pty_sys::resolve_target_user_creds(u, allow_root_users)
                    .map_err(|e| RtErr::Owned(e.to_string()))?;
                if creds.needs_switch {
                    switch_ids = Some((creds.uid, creds.gid));
                }
                creds.uid
            } else {
                euid
            };

            let base_dir: PathBuf = if euid == 0 && switch_ids.is_some() {
                PathBuf::from("/tmp")
            } else {
                let base_tmp = std::env::temp_dir();
                if base_tmp.as_os_str().as_bytes().len() + 34 <= 100 {
                    base_tmp
                } else {
                    PathBuf::from("/tmp")
                }
            };

            let mut dir_path = PathBuf::new();
            let mut created = false;
            for _ in 0..8 {
                let rnd = crate::crypto::random_bytes::<8>()?;
                let mut name = String::with_capacity(20);
                name.push_str("ma-");
                crate::varint::hex_encode_into(&rnd, &mut name);
                let cand = base_dir.join(&name);
                let c_cand = CString::new(cand.as_os_str().as_bytes())
                    .map_err(|_| RtErr::Msg("invalid agent temp dir path"))?;
                if unsafe { libc::mkdir(c_cand.as_ptr(), 0o700) } == 0 {
                    dir_path = cand;
                    created = true;
                    break;
                }
            }
            if !created {
                return Err(RtErr::Msg("failed to create private remote agent directory"));
            }

            let sock_path = dir_path.join("agent.sock");
            let sock_path_str = match sock_path.to_str() {
                Some(s) if s.len() <= 100 => s.to_owned(),
                _ => {
                    let _ = fs::remove_dir(&dir_path);
                    return Err(RtErr::Msg("remote agent socket path exceeds sun_path limit"));
                }
            };

            let setup_res: Result<(UnixListener, RawFd, u64, u64), RtErr> = (|| {
                struct DirFdGuard(Option<RawFd>);
                impl Drop for DirFdGuard {
                    fn drop(&mut self) {
                        if let Some(fd) = self.0.take() {
                            unsafe {
                                libc::close(fd);
                            }
                        }
                    }
                }

                let c_dir = CString::new(dir_path.as_os_str().as_bytes())
                    .map_err(|_| RtErr::Msg("invalid agent dir path"))?;
                // Open the private 0700 directory without following symlinks while still owned
                // by the daemon, so fchownat/fchown/unlinkat operate exclusively on this inode.
                let dir_fd = unsafe {
                    libc::open(
                        c_dir.as_ptr(),
                        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                    )
                };
                if dir_fd < 0 {
                    return Err(RtErr::Io(
                        "open private remote agent dir",
                        io::Error::last_os_error(),
                    ));
                }
                let mut dir_fd_guard = DirFdGuard(Some(dir_fd));
                let mut dst: libc::stat = unsafe { core::mem::zeroed() };
                if unsafe { libc::fstat(dir_fd, &mut dst) } != 0 {
                    return Err(RtErr::Io(
                        "fstat private remote agent dir",
                        io::Error::last_os_error(),
                    ));
                }
                let dir_dev = dst.st_dev as u64;
                let dir_ino = dst.st_ino as u64;

                if unsafe { libc::fchmod(dir_fd, 0o700 as libc::mode_t) } != 0 {
                    return Err(RtErr::Io(
                        "fchmod agent dir 0700",
                        io::Error::last_os_error(),
                    ));
                }
                let listener = UnixListener::bind(&sock_path)
                    .map_err(|e| RtErr::Io("bind remote agent.sock", e))?;
                fs::set_permissions(&sock_path, fs::Permissions::from_mode(0o600))
                    .map_err(|e| RtErr::Io("chmod remote agent.sock 0600", e))?;
                if let Some((uid, gid)) = switch_ids {
                    // 1. Chown agent.sock WITHOUT following symlinks while dir_fd is still
                    //    0700 owned by the daemon (target_user cannot race/replace agent.sock).
                    if unsafe {
                        libc::fchownat(
                            dir_fd,
                            c"agent.sock".as_ptr(),
                            uid,
                            gid,
                            libc::AT_SYMLINK_NOFOLLOW,
                        )
                    } != 0
                    {
                        return Err(RtErr::Io(
                            "fchownat remote agent.sock",
                            io::Error::last_os_error(),
                        ));
                    }
                    // 2. Keep dir_fd owned by root:gid mode 0710 so target_user can traverse
                    //    and connect to agent.sock, but CANNOT rename dir_path or replace files.
                    if unsafe { libc::fchown(dir_fd, 0, gid) } != 0
                        || unsafe { libc::fchmod(dir_fd, 0o710 as libc::mode_t) } != 0
                    {
                        return Err(RtErr::Io(
                            "fchown/fchmod remote agent dir",
                            io::Error::last_os_error(),
                        ));
                    }
                } else {
                    let sm = fs::symlink_metadata(&sock_path)
                        .map_err(|e| RtErr::Io("stat agent.sock", e))?;
                    if sm.uid() != allowed_uid || (sm.mode() & 0o077) != 0 {
                        return Err(RtErr::Msg("remote agent.sock permissions check failed"));
                    }
                }
                listener
                    .set_nonblocking(true)
                    .map_err(|e| RtErr::Io("agent.sock nonblocking", e))?;
                let kept_fd = dir_fd_guard.0.take().unwrap();
                Ok((listener, kept_fd, dir_dev, dir_ino))
            })();

            match setup_res {
                Ok((listener, dir_fd, dir_dev, dir_ino)) => Ok(Self {
                    dir_path,
                    dir_fd,
                    dir_dev,
                    dir_ino,
                    sock_path_str,
                    listener,
                    allowed_uid,
                    next_conn_id: 1,
                    conns: Vec::new(),
                }),
                Err(e) => {
                    let _ = fs::remove_file(&sock_path);
                    let _ = fs::remove_dir(&dir_path);
                    Err(e)
                }
            }
        }

        pub(crate) fn path_str(&self) -> &str {
            &self.sock_path_str
        }

        pub(crate) fn pump_accept_and_read(
            &mut self,
            out: &mut Vec<(u64, bool, Vec<u8>)>,
        ) -> bool {
            let mut did_work = false;
            for _ in 0..8 {
                match self.listener.accept() {
                    Ok((stream, _)) => {
                        if self.conns.len() >= MAX_CONCURRENT_AGENT_CONNS {
                            drop(stream);
                            continue;
                        }
                        if verify_unix_peer_uid(&stream, self.allowed_uid).is_err() {
                            drop(stream);
                            continue;
                        }
                        let cid = self.next_conn_id;
                        self.next_conn_id = self.next_conn_id.wrapping_add(1).max(1);
                        self.conns.push(RemoteAgentConn::new(cid, stream));
                        did_work = true;
                    }
                    Err(e) if is_would_block(&e) => break,
                    Err(_) => break,
                }
            }

            let mut buf = [0u8; MAX_TCP_EXT_DATA];
            for c in &mut self.conns {
                if c.flush_tx() {
                    did_work = true;
                }
                if c.aborted || c.remote_eof {
                    continue;
                }
                for _ in 0..4 {
                    match c.stream.read(&mut buf) {
                        Ok(0) => {
                            c.remote_eof = true;
                            out.push((c.conn_id, true, Vec::new()));
                            did_work = true;
                            break;
                        }
                        Ok(n) => {
                            out.push((c.conn_id, false, buf[..n].to_vec()));
                            did_work = true;
                        }
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                        Err(e) if is_would_block(&e) => break,
                        Err(_) => {
                            c.aborted = true;
                            out.push((c.conn_id, true, Vec::new()));
                            did_work = true;
                            break;
                        }
                    }
                }
            }
            self.conns.retain(|c| !c.is_done());
            did_work
        }

        pub(crate) fn write_from_client(&mut self, conn_id: u64, eof: bool, data: &[u8]) {
            let Some(c) = self.conns.iter_mut().find(|c| c.conn_id == conn_id) else {
                return;
            };
            if !data.is_empty() && !c.aborted {
                let queued = c.tx_buf.len().saturating_sub(c.tx_off);
                if queued.saturating_add(data.len()) > MAX_REMOTE_AGENT_TX_BUF {
                    c.aborted = true;
                } else {
                    c.tx_buf.extend_from_slice(data);
                    let _ = c.flush_tx();
                }
            }
            if eof {
                c.client_eof = true;
                let _ = c.flush_tx();
            }
            self.conns.retain(|c| !c.is_done());
        }

        pub(crate) fn flush_tx_only(&mut self) -> bool {
            let mut did_work = false;
            for c in &mut self.conns {
                if c.flush_tx() {
                    did_work = true;
                }
            }
            self.conns.retain(|c| !c.is_done());
            did_work
        }

        pub(crate) fn push_poll_fds(&self, pfds: &mut Vec<libc::pollfd>, want_read: bool) {
            if want_read {
                pfds.push(libc::pollfd {
                    fd: self.listener.as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                });
            }
            for c in &self.conns {
                if c.aborted {
                    continue;
                }
                let mut ev: libc::c_short = 0;
                if want_read && !c.remote_eof {
                    ev |= libc::POLLIN;
                }
                if c.tx_off < c.tx_buf.len() {
                    ev |= libc::POLLOUT;
                }
                if ev != 0 {
                    pfds.push(libc::pollfd {
                        fd: c.stream.as_raw_fd(),
                        events: ev,
                        revents: 0,
                    });
                }
            }
        }

        #[allow(dead_code)]
        pub(crate) fn raw_listener_fd(&self) -> RawFd {
            self.listener.as_raw_fd()
        }

        #[allow(dead_code)]
        pub(crate) fn dir_path(&self) -> &Path {
            &self.dir_path
        }
    }

    impl Drop for RemoteAgentSocket {
        fn drop(&mut self) {
            self.conns.clear();
            unsafe {
                // Unlink agent.sock strictly relative to the pinned dir_fd (never follows
                // symlink redirection of dir_path).
                let _ = libc::unlinkat(self.dir_fd, c"agent.sock".as_ptr(), 0);
                if let Ok(c_dir) = CString::new(self.dir_path.as_os_str().as_bytes()) {
                    let mut st: libc::stat = core::mem::zeroed();
                    if libc::lstat(c_dir.as_ptr(), &mut st) == 0
                        && (st.st_mode & libc::S_IFMT) == libc::S_IFDIR
                        && (st.st_dev as u64) == self.dir_dev
                        && (st.st_ino as u64) == self.dir_ino
                    {
                        let _ = libc::rmdir(c_dir.as_ptr());
                    }
                }
                libc::close(self.dir_fd);
            }
        }
    }
}

#[cfg(not(unix))]
mod remote_sock_imp {
    use super::*;

    pub(crate) struct RemoteAgentSocket;

    impl RemoteAgentSocket {
        pub(crate) fn create(
            _target_user: Option<&str>,
            _allow_root_users: bool,
        ) -> Result<Self, RtErr> {
            Err(RtErr::Msg("SSH agent forwarding (-A) requires Unix"))
        }

        pub(crate) fn path_str(&self) -> &str {
            ""
        }

        pub(crate) fn pump_accept_and_read(
            &mut self,
            _out: &mut Vec<(u64, bool, Vec<u8>)>,
        ) -> bool {
            false
        }

        pub(crate) fn flush_tx_only(&mut self) -> bool {
            false
        }

        pub(crate) fn write_from_client(&mut self, _conn_id: u64, _eof: bool, _data: &[u8]) {}
    }
}

pub(crate) use remote_sock_imp::RemoteAgentSocket;

/// Daemon-side handler for a standalone `CHAN_KIND_AGENT_FWD` TCP connection.
#[cold]
#[inline(never)]
pub(crate) fn serve_standalone_agent_fwd_channel(
    mut ch: TcpV2Channel,
    chan_id: u64,
    target_user: Option<&str>,
    allow_root_users: bool,
    rev: &mut SessionRevocationGuard<'_>,
    stop: Arc<AtomicBool>,
) -> Result<(), RtErr> {
    if rev.is_revoked() {
        let _ = ch.send_frame(&Mote2Frame::ChanClose {
            chan_id,
            code: 0x1000_006F,
        });
        let _ = ch.conn.flush();
        let _ = ch.conn.shutdown(std::net::Shutdown::Both);
        return Ok(());
    }
    let mut sock = RemoteAgentSocket::create(target_user, allow_root_users)?;
    ch.send_frame(&Mote2Frame::ChanData {
        chan_id,
        offset: 0,
        eof: false,
        data: sock.path_str().as_bytes().to_vec(),
    })?;
    let _ = ch.conn.flush();

    let _ = ch.conn.set_read_timeout(None);
    let _ = ch.conn.set_write_timeout(None);
    let _ = ch.conn.set_nodelay(true);
    let _ = ch.conn.set_nonblocking(true);

    let mut tx_buf: Vec<u8> = Vec::with_capacity(16_384);
    let mut tx_off = 0usize;
    let mut rx_tmp = [0u8; 16_384];
    let mut chunks: Vec<(u64, bool, Vec<u8>)> = Vec::new();

    while !stop.load(Ordering::Relaxed) {
        if rev.is_revoked() {
            let _ = ch.conn.set_nonblocking(false);
            let _ = ch.send_frame(&Mote2Frame::ChanClose {
                chan_id,
                code: 0x1000_006F,
            });
            let _ = ch.conn.flush();
            let _ = ch.conn.shutdown(std::net::Shutdown::Both);
            return Ok(());
        }
        let mut did_work = false;
        match flush_tcp_tx(&mut ch.conn, &mut tx_buf, &mut tx_off) {
            Ok(p) => did_work |= p,
            Err(_) => break,
        }
        chunks.clear();
        if tx_buf.len().saturating_sub(tx_off) < MAX_AGENT_CHANNEL_TX_BUF {
            if sock.pump_accept_and_read(&mut chunks) {
                did_work = true;
                for (conn_id, eof, data) in chunks.drain(..) {
                    ch.seal_frame_into(
                        &Mote2Frame::ChanData {
                            chan_id,
                            offset: conn_id,
                            eof,
                            data,
                        },
                        false,
                        &mut tx_buf,
                    )?;
                }
            }
        } else if sock.flush_tx_only() {
            did_work = true;
        }
        if tx_off < tx_buf.len() {
            match flush_tcp_tx(&mut ch.conn, &mut tx_buf, &mut tx_off) {
                Ok(p) => did_work |= p,
                Err(_) => break,
            }
        }
        if ch.pending.is_empty() && tx_buf.len().saturating_sub(tx_off) < MAX_AGENT_CHANNEL_TX_BUF {
            match poll_tcp_nb(&mut ch.conn, &mut ch.tb, &mut ch.pending, &mut rx_tmp) {
                Ok(None) | Err(_) => break,
                Ok(Some(0)) => {}
                Ok(Some(_)) => did_work = true,
            }
        }
        let mut closed = false;
        while tx_buf.len().saturating_sub(tx_off) < MAX_AGENT_CHANNEL_TX_BUF {
            let Some(pkt) = ch.pending.pop_front() else {
                break;
            };
            did_work = true;
            match ch.open_pkt(&pkt)? {
                Mote2Frame::ChanData {
                    chan_id: cid,
                    offset: conn_id,
                    eof,
                    data,
                } if cid == chan_id => {
                    sock.write_from_client(conn_id, eof, &data);
                }
                Mote2Frame::ChanClose { chan_id: cid, .. } if cid == chan_id => {
                    closed = true;
                    break;
                }
                _ => return Err(RtErr::Msg("unexpected frame on agent forward channel")),
            }
        }
        if closed {
            break;
        }
        let tx_room = tx_buf.len().saturating_sub(tx_off) < MAX_AGENT_CHANNEL_TX_BUF;
        let has_pending_in = !ch.pending.is_empty() && tx_room;
        if !did_work && !has_pending_in {
            #[cfg(unix)]
            {
                use std::os::fd::AsRawFd;
                let mut pfds = Vec::with_capacity(8);
                let mut conn_ev = 0i16;
                if tx_room {
                    conn_ev |= libc::POLLIN;
                }
                if tx_off < tx_buf.len() {
                    conn_ev |= libc::POLLOUT;
                }
                if conn_ev != 0 {
                    pfds.push(libc::pollfd {
                        fd: ch.conn.as_raw_fd(),
                        events: conn_ev,
                        revents: 0,
                    });
                }
                sock.push_poll_fds(&mut pfds, tx_room);
                let _ = unsafe { libc::poll(pfds.as_mut_ptr(), pfds.len() as libc::nfds_t, 20) };
            }
            #[cfg(not(unix))]
            std::thread::sleep(Duration::from_millis(2));
        }
    }
    Ok(())
}

/// Client-side dedicated constrained SSH agent forwarding tunnel (`CHAN_KIND_AGENT_FWD`).
/// Returns the remote `agent.sock` path once closed (or notifies `on_ready` immediately on open).
#[allow(clippy::too_many_arguments)]
pub fn run_agent_forward_channel(
    target_spec: &str,
    key_or_agent: &str,
    expected_server_pub: [u8; 32],
    cert_bytes: &[u8],
    local_agent_sock: &str,
    max_signs: Option<u32>,
    stop: Arc<AtomicBool>,
) -> Result<String, String> {
    run_agent_forward_channel_with_ready(
        target_spec,
        key_or_agent,
        expected_server_pub,
        cert_bytes,
        local_agent_sock,
        max_signs,
        None,
        stop,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn run_agent_forward_channel_with_ready(
    target_spec: &str,
    key_or_agent: &str,
    expected_server_pub: [u8; 32],
    cert_bytes: &[u8],
    local_agent_sock: &str,
    max_signs: Option<u32>,
    on_ready: Option<mpsc::Sender<String>>,
    stop: Arc<AtomicBool>,
) -> Result<String, String> {
    #[cfg(not(unix))]
    {
        let _ = (
            target_spec,
            key_or_agent,
            expected_server_pub,
            cert_bytes,
            local_agent_sock,
            max_signs,
            on_ready,
            stop,
        );
        Err("SSH agent forwarding (-A) requires Unix".to_owned())
    }
    #[cfg(unix)]
    {
        run_agent_forward_channel_inner(
            target_spec,
            key_or_agent,
            expected_server_pub,
            cert_bytes,
            local_agent_sock,
            max_signs,
            on_ready,
            stop,
        )
        .map_err(fmt_rt_err)
    }
}

#[cfg(unix)]
#[cold]
#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn run_agent_forward_channel_inner(
    target_spec: &str,
    key_or_agent: &str,
    expected_server_pub: [u8; 32],
    cert_bytes: &[u8],
    local_agent_sock: &str,
    max_signs: Option<u32>,
    on_ready: Option<mpsc::Sender<String>>,
    stop: Arc<AtomicBool>,
) -> Result<String, RtErr> {
    ignore_sigpipe();
    if local_agent_sock.is_empty() {
        return Err(RtErr::Msg("agent forwarding (-A) requires SSH_AUTH_SOCK"));
    }
    let (mut ch, _) = connect_pq_tcp_with_cert(
        target_spec,
        4443,
        key_or_agent,
        expected_server_pub,
        CAP_EXEC | CAP_PTY,
        "agent",
        cert_bytes,
    )?;
    ch.send_frame(&Mote2Frame::ChanOpen {
        chan_id: 1,
        kind: CHAN_KIND_AGENT_FWD,
        target_host: String::new(),
        target_port: 0,
    })?;
    let remote_sock = match ch.recv_frame()? {
        Some(Mote2Frame::ChanData {
            chan_id: 1,
            offset: 0,
            eof: false,
            data,
        }) => String::from_utf8(data).map_err(|_| RtErr::Msg("invalid remote agent socket path"))?,
        Some(Mote2Frame::ChanClose { code: 0x1000_006F, .. }) => {
            return Err(RtErr::Msg("agent forwarding rejected: session revoked"));
        }
        Some(Mote2Frame::ChanClose { .. }) | None => {
            return Err(RtErr::Msg("server denied agent forwarding channel"));
        }
        _ => return Err(RtErr::Msg("unexpected response opening agent forward channel")),
    };
    if let Some(tx) = on_ready {
        let _ = tx.send(remote_sock.clone());
    }

    let _ = ch.conn.set_read_timeout(None);
    let _ = ch.conn.set_write_timeout(None);
    let _ = ch.conn.set_nodelay(true);
    let _ = ch.conn.set_nonblocking(true);

    let mut proxy = ClientAgentProxy::new(local_agent_sock.to_owned(), max_signs);
    let mut tx_buf: Vec<u8> = Vec::with_capacity(16_384);
    let mut tx_off = 0usize;
    let mut rx_tmp = [0u8; 16_384];

    while !stop.load(Ordering::Relaxed) {
        let mut did_work = false;
        match flush_tcp_tx(&mut ch.conn, &mut tx_buf, &mut tx_off) {
            Ok(p) => did_work |= p,
            Err(_) => break,
        }
        if ch.pending.is_empty() {
            match poll_tcp_nb(&mut ch.conn, &mut ch.tb, &mut ch.pending, &mut rx_tmp) {
                Ok(None) | Err(_) => break,
                Ok(Some(0)) => {}
                Ok(Some(_)) => did_work = true,
            }
        }
        let mut closed = false;
        while let Some(pkt) = ch.pending.pop_front() {
            did_work = true;
            match ch.open_pkt(&pkt)? {
                Mote2Frame::ChanData {
                    chan_id: 1,
                    offset: conn_id,
                    eof,
                    data,
                } => {
                    for (rcid, reof, rdata) in proxy.on_remote_chunk(conn_id, eof, &data) {
                        ch.seal_frame_into(
                            &Mote2Frame::ChanData {
                                chan_id: 1,
                                offset: rcid,
                                eof: reof,
                                data: rdata,
                            },
                            false,
                            &mut tx_buf,
                        )?;
                    }
                    let _ = flush_tcp_tx(&mut ch.conn, &mut tx_buf, &mut tx_off);
                }
                Mote2Frame::ChanClose { chan_id: 1, .. } => {
                    closed = true;
                    break;
                }
                _ => return Err(RtErr::Msg("unexpected frame on agent forward channel")),
            }
        }
        if closed {
            break;
        }
        if !did_work {
            use std::os::fd::AsRawFd;
            let mut pfd = libc::pollfd {
                fd: ch.conn.as_raw_fd(),
                events: libc::POLLIN
                    | if tx_off < tx_buf.len() {
                        libc::POLLOUT
                    } else {
                        0
                    },
                revents: 0,
            };
            let _ = unsafe { libc::poll(&mut pfd, 1, 25) };
        }
    }
    let _ = ch.conn.set_nonblocking(false);
    let _ = ch.send_frame(&Mote2Frame::ChanClose {
        chan_id: 1,
        code: 0,
    });
    let _ = ch.conn.flush();
    Ok(remote_sock)
}

/// Run a streaming remote `exec` command with constrained SSH agent forwarding (`-A`)
/// over a single multiplexed PQ TCP session (single handshake, full-duplex stdin/stdout/stderr,
/// strict client-side agent opcode filter, and deterministic remote socket cleanup on exit).
#[allow(clippy::too_many_arguments)]
pub fn run_exec_with_agent_forward<R, W1, W2>(
    target_spec: &str,
    key_or_agent: &str,
    expected_server_pub: [u8; 32],
    command: &str,
    cert_bytes: &[u8],
    local_agent_sock: &str,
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
    #[cfg(not(unix))]
    {
        let _ = (
            target_spec,
            key_or_agent,
            expected_server_pub,
            command,
            cert_bytes,
            local_agent_sock,
            max_signs,
            stdin_reader,
            stdout_writer,
            stderr_writer,
        );
        Err("SSH agent forwarding (-A) requires Unix".to_owned())
    }
    #[cfg(unix)]
    {
        run_exec_with_agent_forward_inner(
            target_spec,
            key_or_agent,
            expected_server_pub,
            command,
            cert_bytes,
            local_agent_sock,
            max_signs,
            stdin_reader,
            stdout_writer,
            stderr_writer,
        )
        .map_err(fmt_rt_err)
    }
}

#[cfg(unix)]
#[cold]
#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn run_exec_with_agent_forward_inner<R, W1, W2>(
    target_spec: &str,
    key_or_agent: &str,
    expected_server_pub: [u8; 32],
    command: &str,
    cert_bytes: &[u8],
    local_agent_sock: &str,
    max_signs: Option<u32>,
    stdin_reader: Option<R>,
    mut out_io: W1,
    mut err_io: W2,
) -> Result<u8, RtErr>
where
    R: Read + Send + 'static,
    W1: Write,
    W2: Write,
{
    use std::os::fd::AsRawFd;
    ignore_sigpipe();
    if local_agent_sock.is_empty() {
        return Err(RtErr::Msg("agent forwarding (-A) requires SSH_AUTH_SOCK"));
    }

    let (mut ch, _) = connect_pq_tcp_with_cert(
        target_spec,
        4443,
        key_or_agent,
        expected_server_pub,
        CAP_EXEC | CAP_PTY,
        "exec-agent",
        cert_bytes,
    )?;

    // 1. Negotiate daemon multiplexed session mode.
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
        _ => return Err(RtErr::Msg("daemon refused multiplexed agent-forward session")),
    }

    // 2. Open constrained agent forward channel bound to req_id = 1.
    const AGENT_CHAN_ID: u64 = 1;
    ch.send_frame(&Mote2Frame::ChanOpen {
        chan_id: AGENT_CHAN_ID,
        kind: CHAN_KIND_AGENT_FWD,
        target_host: "req:1".to_owned(),
        target_port: 0,
    })?;
    match ch.recv_frame()? {
        Some(Mote2Frame::ChanData {
            chan_id: AGENT_CHAN_ID,
            offset: 0,
            eof: false,
            data,
        }) if !data.is_empty() => {}
        Some(Mote2Frame::ChanClose {
            chan_id: AGENT_CHAN_ID,
            ..
        }) => return Err(RtErr::Msg("server denied agent forwarding channel")),
        _ => return Err(RtErr::Msg("unexpected response opening agent forward channel")),
    }

    // 3. Optional background stdin pump thread.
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

    let _ = ch.conn.set_read_timeout(None);
    let _ = ch.conn.set_write_timeout(None);
    let _ = ch.conn.set_nodelay(true);
    ch.conn
        .set_nonblocking(true)
        .map_err(|e| RtErr::Io("tcp nonblocking", e))?;

    let mut sig_guard = ExecSignalGuard::install();
    let mut tx_buf: Vec<u8> = Vec::with_capacity(32_768);
    let mut tx_off = 0usize;
    let mut stdin_eof = stdin_rx.is_none();

    ch.seal_frame_into(
        &Mote2Frame::ExecReq {
            req_id: 1,
            command: command.to_owned(),
        },
        false,
        &mut tx_buf,
    )?;
    if stdin_eof {
        ch.seal_exec_data_into(1, STREAM_STDIN, true, &[], &mut tx_buf)?;
    }
    let _ = flush_tcp_tx(&mut ch.conn, &mut tx_buf, &mut tx_off);

    let mut proxy = ClientAgentProxy::new(local_agent_sock.to_owned(), max_signs);
    let mut rx_tmp = [0u8; 16_384];
    let mut exit_code_res: Option<u8> = None;
    let mut stdin_window: usize = 65_536;
    let mut pending_stdin: Option<(Vec<u8>, usize)> = None;

    loop {
        let mut did_work = false;

        if let Some(action) = sig_guard.poll() {
            match action {
                ExecClientSignalAction::Send(sig_code) => {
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
                ExecClientSignalAction::ForceExit(code) => {
                    let _ = out_io.flush();
                    let _ = err_io.flush();
                    return Ok(code);
                }
            }
        }

        if !stdin_eof && stdin_window > 0 && tx_buf.len().saturating_sub(tx_off) < MAX_CLIENT_EXEC_TX_BUF {
            for _ in 0..8 {
                if stdin_window == 0 || tx_buf.len().saturating_sub(tx_off) >= MAX_CLIENT_EXEC_TX_BUF {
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
                                ch.seal_exec_data_into(1, STREAM_STDIN, true, &[], &mut tx_buf)?;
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
                        ch.seal_exec_data_into(
                            1,
                            STREAM_STDIN,
                            false,
                            &buf[*off..*off + take],
                            &mut tx_buf,
                        )?;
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

        if tx_off < tx_buf.len() {
            match flush_tcp_tx(&mut ch.conn, &mut tx_buf, &mut tx_off) {
                Ok(p) => did_work |= p,
                Err(_) => break,
            }
        }

        let mut rx_eof = false;
        if ch.pending.len() < 4 {
            match poll_tcp_nb(&mut ch.conn, &mut ch.tb, &mut ch.pending, &mut rx_tmp) {
                Ok(None) => rx_eof = true,
                Ok(Some(0)) => {}
                Ok(Some(_)) => did_work = true,
                Err(e) => return Err(e),
            }
        }

        let mut out_dirty = false;
        let mut err_dirty = false;
        while let Some(pkt) = ch.pending.pop_front() {
            did_work = true;
            match ch.open_pkt(&pkt)? {
                Mote2Frame::ExecData {
                    req_id: 1,
                    stream: STREAM_STDIN,
                    eof: false,
                    data,
                } if data.len() == 4 => {
                    let credit = u32::from_le_bytes(data[0..4].try_into().unwrap()) as usize;
                    stdin_window = stdin_window.saturating_add(credit);
                }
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
                Mote2Frame::ExecExit {
                    req_id: 1,
                    exit_code,
                } => {
                    let _ = out_io.flush();
                    let _ = err_io.flush();
                    exit_code_res = Some(exit_code.min(255) as u8);
                    break;
                }
                Mote2Frame::ChanData {
                    chan_id: AGENT_CHAN_ID,
                    offset: conn_id,
                    eof,
                    data,
                } => {
                    for (rcid, reof, rdata) in proxy.on_remote_chunk(conn_id, eof, &data) {
                        ch.seal_frame_into(
                            &Mote2Frame::ChanData {
                                chan_id: AGENT_CHAN_ID,
                                offset: rcid,
                                eof: reof,
                                data: rdata,
                            },
                            false,
                            &mut tx_buf,
                        )?;
                    }
                    let _ = flush_tcp_tx(&mut ch.conn, &mut tx_buf, &mut tx_off);
                }
                Mote2Frame::ChanClose {
                    chan_id: 0,
                    code: 0x1000_006F,
                } => {
                    return Err(RtErr::Msg("session closed: authorization revoked"));
                }
                Mote2Frame::ChanClose {
                    chan_id: AGENT_CHAN_ID,
                    ..
                } => {}
                _ => return Err(RtErr::Msg("unexpected frame during agent-forwarded exec")),
            }
        }
        if out_dirty {
            out_io.flush().map_err(|e| RtErr::Io("stdout", e))?;
        }
        if err_dirty {
            err_io.flush().map_err(|e| RtErr::Io("stderr", e))?;
        }

        if let Some(code) = exit_code_res {
            let _ = ch.conn.set_nonblocking(false);
            let _ = ch.send_frame(&Mote2Frame::ChanClose {
                chan_id: AGENT_CHAN_ID,
                code: 0,
            });
            let _ = ch.send_frame(&Mote2Frame::ChanClose {
                chan_id: 0,
                code: 0,
            });
            let _ = ch.conn.flush();
            return Ok(code);
        }
        if rx_eof {
            return Err(RtErr::Msg("unexpected EOF before ExecExit"));
        }
        if !did_work {
            let mut pfd = libc::pollfd {
                fd: ch.conn.as_raw_fd(),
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
    Err(RtErr::Msg("agent-forwarded exec connection closed early"))
}


