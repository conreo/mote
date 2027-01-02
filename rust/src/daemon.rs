//! Mote v0.2 Multi-Session Unified Daemon & Client Transport Engine:
//! - Single long-running daemon serving UDP (roaming interactive PTYs routed by `cid`)
//!   AND TCP/443 (interactive PTY fallback, binary `exec` with stdin piping, `-L`/`-R`
//!   port forwarding, and SHA-256 verified chunked `mote cp` file transfers).
//! - Persistent owner-isolated named PTY sessions (`-s <name>`) survive disconnect and
//!   re-attach seamlessly across UDP and TCP transports.
//! - Per-IP handshake rate limiting, bounded concurrent sessions/clients, zero external deps.

use std::collections::VecDeque;
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom, Write};
use std::net::{IpAddr, Shutdown, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::path::{Path, PathBuf};
use std::sync::{
    atomic::{AtomicBool, AtomicUsize, Ordering},
    Arc, Mutex,
};
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::collab::{
    deactivate_collab_session, drain_collab_input, new_shared_collab_hub, publish_session_snapshot,
    record_output_blob, serve_collab_channel, SharedCollabHub, BLOB_AUTO_THRESHOLD,
};
use crate::crypto::{random_bytes, IdentityKey};
use crate::mote2_crypto::{
    authorize_capability, ct_eq_32, decode_client_confirm2, Mote2CryptoError, SessionKeysV2,
    CAP_ALL_INTERACTIVE, CAP_BULK_CP, CAP_EXEC, CAP_PORT_FWD, CAP_PTY, CAP_READ_ONLY,
    HS2_MSG_CLIENT_CONFIRM, HS2_MSG_CLIENT_HELLO, PKT_V2_DATA, PKT_V2_HANDSHAKE_FRAG,
};
use crate::mote2_features::{
    decode_mote2_frame, Mote2Frame, CHAN_KIND_AGENT_FWD, CHAN_KIND_BULK_CP,
    CHAN_KIND_COLLAB_ATTACH, CHAN_KIND_MUX_PING, CHAN_KIND_RAW_PTY, CHAN_KIND_REV_FWD,
    CHAN_KIND_TCP_FWD, CHAN_KIND_UNIX_FWD, MAX_BLOB_SIZE, MAX_DAEMON_SESSIONS, MAX_TCP_EXT_DATA,
    STREAM_STDERR, STREAM_STDIN, STREAM_STDOUT,
};
use crate::mote2_runtime::{
    accept_pq_tcp_handshake, addr_tag, client_connect_timeout, client_quiet_mode,
    connect_pq_tcp_with_cert, connect_pq_tcp_with_cert_timeout, flush_tcp_tx, fmt_rt_err,
    ignore_sigpipe, is_would_block, new_daemon_hub_with_signer, poll_tcp_nb,
    serve_tcp_exec_req_with_broker, wall_unix_seconds, write_tcp_frame, ConfirmedClientMeta,
    ExecBackend, RtErr, TcpV2Channel, EXEC_IO_TIMEOUT,
};
use crate::openssh_compat::{
    resolve_host_addr, KeyPolicyBinding, KeyUserBinding, SkAuthorizedKey,
};
use crate::privsep::{
    apply_daemon_seccomp, apply_strict_worker_sandbox, BrokerCpStream, ExecBrokerClient,
    HostSigner, ManagedPty, CP_IPC_DATA, CP_IPC_EOF, CP_IPC_OK, CP_IPC_RESUME_INFO,
    MAX_CP_IPC_PAYLOAD,
};
use crate::pty_sys::{
    create_exclusive_file_0600, is_user_denied_err, validate_in_process_target_user, LocalTty,
    PtyExit,
};
use crate::runtime::{handle_udp_client_hello2_with_store, pump_server_pty_step, ClientTtyDriver};
use crate::session::{ClientSession, Lifecycle, ServerEvent, ServerSession};
use crate::sync::StateSyncServer;
use crate::v03_ops::{
    apply_process_hardening, auth_slices_allow_identity, check_unpack_dst_dir,
    current_reload_epoch, drop_privileges_to_user, fmt_sock_addr, install_sighup_handler,
    is_session_still_authorized_with_policy, pack_dir_stream_inner, poll_sighup_reload,
    push_u64_str, serve_raw_pty_channel, snapshot_auth_with_policies_and_epoch,
    unpack_dir_stream_inner, validate_unix_sock_path, AuthCmdConfig, AuthStore, PersistentAuditLog,
    SessionAuthIdentity, SessionRevocationGuard, SharedAuthCmdCache, SharedAuthStore,
};
use crate::varint::hex_encode;
use crate::vt::VirtualTerminal;

pub const CP_MODE_UPLOAD: u16 = 1;
pub const CP_MODE_DOWNLOAD: u16 = 2;
pub const CP_MODE_UPLOAD_DIR: u16 = 3;
pub const CP_MODE_DOWNLOAD_DIR: u16 = 4;
pub const CP_MODE_UPLOAD_RESUME: u16 = 5;
pub const CP_MODE_DOWNLOAD_RESUME: u16 = 6;
/// Default single-file & streaming `mote cp` limit (unlimited unless `--max-cp-bytes` is set).
pub const MAX_CP_FILE_BYTES: u64 = u64::MAX;
/// Legacy in-memory `MOTEDIR1` slice archive limit (256 MiB); wire `mote cp -r` streams with no cap.
pub const MAX_CP_ARCHIVE_BYTES: u64 = 256 * 1024 * 1024;
const MAX_TCP_CLIENTS: usize = 64;
pub(crate) const MAX_FWD_CONNS: usize = 64;
const MAX_UDP_SESSIONS: usize = MAX_DAEMON_SESSIONS;
const MAX_HS_PER_IP_PER_SEC: u32 = 16;
const MAX_RATE_TRACKED_IPS: usize = 256;
const DETACHED_PTY_TTL: Duration = Duration::from_secs(3600);
pub(crate) const FWD_IDLE_TIMEOUT: Duration = Duration::from_secs(120);
const TUNNEL_KEEPALIVE_OFFSET: u64 = u64::MAX;
const TUNNEL_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(15);
const TUNNEL_DEAD_PEER_TIMEOUT: Duration = Duration::from_secs(45);
const MAX_REV_STREAM_TX_BUF: usize = 1024 * 1024;

/// Enable OS-level TCP `SO_KEEPALIVE` (with tuned probe intervals on Linux/macOS) so half-open
/// dead tunnel sockets do not linger indefinitely.
pub(crate) fn enable_tcp_keepalive(stream: &TcpStream) {
    #[cfg(unix)]
    unsafe {
        use std::os::fd::AsRawFd;
        let fd = stream.as_raw_fd();
        let one: libc::c_int = 1;
        let _ = libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_KEEPALIVE,
            (&one as *const libc::c_int).cast(),
            core::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
        #[cfg(target_os = "linux")]
        {
            let idle: libc::c_int = 15;
            let intvl: libc::c_int = 5;
            let cnt: libc::c_int = 3;
            let _ = libc::setsockopt(
                fd,
                libc::IPPROTO_TCP,
                libc::TCP_KEEPIDLE,
                (&idle as *const libc::c_int).cast(),
                core::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
            let _ = libc::setsockopt(
                fd,
                libc::IPPROTO_TCP,
                libc::TCP_KEEPINTVL,
                (&intvl as *const libc::c_int).cast(),
                core::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
            let _ = libc::setsockopt(
                fd,
                libc::IPPROTO_TCP,
                libc::TCP_KEEPCNT,
                (&cnt as *const libc::c_int).cast(),
                core::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
        }
        #[cfg(target_os = "macos")]
        {
            let idle: libc::c_int = 15;
            let _ = libc::setsockopt(
                fd,
                libc::IPPROTO_TCP,
                libc::TCP_KEEPALIVE,
                (&idle as *const libc::c_int).cast(),
                core::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
        }
    }
    #[cfg(not(unix))]
    {
        let _ = stream;
    }
}

/// Atomic slot reservation that always releases on drop (including early error/panic).
pub(crate) struct ActiveSlotGuard(Arc<AtomicUsize>);

impl ActiveSlotGuard {
    pub(crate) fn try_acquire(counter: &Arc<AtomicUsize>, max: usize) -> Option<Self> {
        let mut cur = counter.load(Ordering::Acquire);
        loop {
            if cur >= max {
                return None;
            }
            match counter.compare_exchange_weak(
                cur,
                cur + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Some(Self(counter.clone())),
                Err(actual) => cur = actual,
            }
        }
    }
}

impl Drop for ActiveSlotGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Release);
    }
}

/// Removes a temporary upload/download file automatically on any error path until disarmed.
pub(crate) struct TempFileGuard(Option<PathBuf>);

impl TempFileGuard {
    pub(crate) fn new(path: PathBuf) -> Self {
        Self(Some(path))
    }

    pub(crate) fn path(&self) -> &Path {
        self.0.as_deref().unwrap_or_else(|| Path::new(""))
    }

    pub(crate) fn disarm(&mut self) {
        self.0 = None;
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if let Some(p) = self.0.take() {
            let _ = fs::remove_file(p);
        }
    }
}

/// Bounded O(1)-memory per-IP handshake rate limiter (small Vec avoids `HashMap` bloat).
struct IpRateLimiter {
    window_sec: u64,
    counts: Vec<(IpAddr, u32)>,
}

impl IpRateLimiter {
    fn new() -> Self {
        Self {
            window_sec: 0,
            counts: Vec::new(),
        }
    }

    fn allow(&mut self, ip: IpAddr, now_sec: u64) -> bool {
        if now_sec != self.window_sec {
            self.window_sec = now_sec;
            self.counts.clear();
        }
        if let Some((_, c)) = self.counts.iter_mut().find(|(k, _)| *k == ip) {
            if *c >= MAX_HS_PER_IP_PER_SEC {
                return false;
            }
            *c += 1;
            return true;
        }
        if self.counts.len() >= MAX_RATE_TRACKED_IPS {
            return false;
        }
        self.counts.push((ip, 1));
        true
    }
}

pub const DEFAULT_DRAIN_TIMEOUT_SECS: u64 = 10;
pub const MAX_DRAIN_TIMEOUT_SECS: u64 = 300;
const POLICY_DENIED_CHAN_CODE: u32 = 13;

static DAEMON_SIG_ARMED: AtomicBool = AtomicBool::new(false);
static DAEMON_SIG_STOP_COUNT: AtomicUsize = AtomicUsize::new(0);

#[cfg(unix)]
extern "C" fn handle_daemon_shutdown_sig(_sig: libc::c_int) {
    DAEMON_SIG_STOP_COUNT.fetch_add(1, Ordering::Release);
}

/// RAII guard installing async-signal-safe `SIGTERM` / `SIGINT` handlers for `mote daemon`
/// graceful drain (first signal stops listeners & drains active sessions up to `--drain-timeout`;
/// second signal forces immediate exit). Restores previous handlers on drop.
pub struct DaemonShutdownSignalGuard {
    #[cfg(unix)]
    old_term: libc::sigaction,
    #[cfg(unix)]
    old_int: libc::sigaction,
}

impl DaemonShutdownSignalGuard {
    #[cold]
    #[inline(never)]
    pub fn install() -> Self {
        DAEMON_SIG_STOP_COUNT.store(0, Ordering::Release);
        DAEMON_SIG_ARMED.store(true, Ordering::Release);
        #[cfg(unix)]
        unsafe {
            let mut sa: libc::sigaction = core::mem::zeroed();
            sa.sa_sigaction = handle_daemon_shutdown_sig as *const () as usize;
            sa.sa_flags = libc::SA_RESTART;
            let _ = libc::sigemptyset(&mut sa.sa_mask);
            let mut old_term: libc::sigaction = core::mem::zeroed();
            let mut old_int: libc::sigaction = core::mem::zeroed();
            let _ = libc::sigaction(libc::SIGTERM, &sa, &mut old_term);
            let _ = libc::sigaction(libc::SIGINT, &sa, &mut old_int);
            Self { old_term, old_int }
        }
        #[cfg(not(unix))]
        {
            Self {}
        }
    }
}

impl Drop for DaemonShutdownSignalGuard {
    fn drop(&mut self) {
        DAEMON_SIG_ARMED.store(false, Ordering::Release);
        DAEMON_SIG_STOP_COUNT.store(0, Ordering::Release);
        #[cfg(unix)]
        unsafe {
            let _ = libc::sigaction(libc::SIGTERM, &self.old_term, core::ptr::null_mut());
            let _ = libc::sigaction(libc::SIGINT, &self.old_int, core::ptr::null_mut());
        }
    }
}

#[inline]
fn check_daemon_stop(stop: &AtomicBool) -> bool {
    if DAEMON_SIG_ARMED.load(Ordering::Relaxed) && DAEMON_SIG_STOP_COUNT.load(Ordering::Acquire) > 0
    {
        stop.store(true, Ordering::Release);
        return true;
    }
    stop.load(Ordering::Relaxed)
}

#[inline]
fn is_force_stop_signal() -> bool {
    DAEMON_SIG_ARMED.load(Ordering::Relaxed) && DAEMON_SIG_STOP_COUNT.load(Ordering::Acquire) >= 2
}

pub struct DaemonConfig {
    pub udp_bind: Option<SocketAddr>,
    pub tcp_bind: Option<SocketAddr>,
    pub server_id_seed: Zeroizing<[u8; 32]>,
    pub authorized_clients: Vec<[u8; 32]>,
    pub trusted_cas: Vec<[u8; 32]>,
    pub shell: String,
    pub stop: Arc<AtomicBool>,
}

#[derive(Default, Clone)]
pub struct DaemonOptions {
    pub authorized_sk_clients: Vec<SkAuthorizedKey>,
    pub key_users: Vec<KeyUserBinding>,
    pub key_policies: Vec<KeyPolicyBinding>,
    pub allow_root_users: bool,
    pub auth_path: Option<PathBuf>,
    pub ca_path: Option<PathBuf>,
    pub authorized_keys_command: Option<AuthCmdConfig>,
    pub audit_log_path: Option<PathBuf>,
    pub run_as_user: Option<String>,
    pub sandbox: bool,
    pub strict_worker_sandbox: bool,
    pub exec_broker: Option<ExecBrokerClient>,
    /// Optional daemon-enforced per-transfer byte quota for `mote cp` / `mote cp -r` (`None` = unlimited).
    pub max_cp_bytes: Option<u64>,
    /// Graceful shutdown drain timeout in seconds (default 10, range 0..=300).
    pub drain_timeout_secs: Option<u64>,
}

#[cold]
#[inline(never)]
fn vt_clean_text(term: &VirtualTerminal) -> String {
    let rows = term.rows();
    let mut out = String::with_capacity((rows as usize).min(64) * 48);
    let mut last_non_empty = 0usize;
    for r in 0..rows {
        if r > 0 {
            out.push('\n');
        }
        let line = term.row_text(r);
        let trimmed = line.trim_end();
        out.push_str(trimmed);
        if !trimmed.is_empty() {
            last_non_empty = out.len();
        }
    }
    out.truncate(last_non_empty);
    out
}

#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn sync_collab_if_dirty(
    collab: &SharedCollabHub,
    session_name: &str,
    owner_pub: [u8; 32],
    term: &VirtualTerminal,
    exit_code: Option<u32>,
    active: bool,
    last_gen: &mut u64,
    last_exit: &mut Option<u32>,
    last_active: &mut bool,
) {
    let cur_gen = term.mod_gen();
    if cur_gen != *last_gen || exit_code != *last_exit || active != *last_active {
        let _ = publish_session_snapshot(
            collab,
            session_name,
            owner_pub,
            vt_clean_text(term),
            exit_code,
            active,
        );
        *last_gen = cur_gen;
        *last_exit = exit_code;
        *last_active = active;
    }
}

fn audit_rec(
    audit_log: &Option<Arc<PersistentAuditLog>>,
    audit_signer: Option<&HostSigner>,
    cid: u64,
    actor: &str,
    kind: &str,
    detail: &str,
) {
    if let (Some(ref alog), Some(signer)) = (audit_log, audit_signer) {
        alog.record_with_signer(signer, wall_unix_seconds(), cid, actor, kind, detail);
    }
}

#[cold]
#[inline(never)]
fn deny_privsep_pty(aud: &ClientAudit<'_>, detail: &str) -> RtErr {
    aud.rec("privsep_pty_denied", detail);
    eprintln!("mote-daemon: interactive PTY denied under --privsep (use --sandbox for interactive shells)");
    RtErr::Msg("interactive PTY disabled in --privsep worker")
}

struct DetachedPty {
    name: String,
    cid: u64,
    owner_pub: [u8; 32],
    auth_identity: SessionAuthIdentity,
    last_checked_epoch: u64,
    target_user: Option<String>,
    proc: ManagedPty,
    sync: StateSyncServer,
    detached_at: Instant,
}

type SharedDetached = Arc<Mutex<Vec<DetachedPty>>>;

fn is_valid_session_name(name: &str) -> bool {
    !name.is_empty()
        && name != "main"
        && name.len() <= 32
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn reap_detached_locked(list: &mut Vec<DetachedPty>, pty_buf: &mut [u8]) {
    list.retain_mut(|d| {
        if !pty_buf.is_empty() {
            for _ in 0..4 {
                match d.proc.read_nonblocking(pty_buf) {
                    Ok(n) if n > 0 => d.sync.feed(&pty_buf[..n]),
                    _ => break,
                }
            }
        }
        d.proc.try_wait().is_none()
            && !d.proc.is_eof()
            && d.detached_at.elapsed() < DETACHED_PTY_TTL
    });
}

fn reap_detached(detached: &SharedDetached, pty_buf: &mut [u8]) {
    if let Ok(mut list) = detached.lock() {
        reap_detached_locked(&mut list, pty_buf);
    }
}

/// Immediately purge any `DetachedPty` whose static key, FIDO2 SK key, or CA issuer was
/// revoked by `SIGHUP`, recording `"session_revoked"` in `audit.jsonl` and dropping `proc`.
#[inline]
fn purge_revoked_detached(
    detached: &SharedDetached,
    auth_store: &SharedAuthStore,
    audit_log: &Option<Arc<PersistentAuditLog>>,
    audit_signer: &HostSigner,
    collab: &SharedCollabHub,
    last_epoch: &mut u64,
) {
    if current_reload_epoch() == *last_epoch {
        return;
    }
    purge_revoked_detached_slow(
        detached,
        auth_store,
        audit_log,
        audit_signer,
        collab,
        last_epoch,
    );
}

#[cold]
#[inline(never)]
fn purge_revoked_detached_slow(
    detached: &SharedDetached,
    auth_store: &SharedAuthStore,
    audit_log: &Option<Arc<PersistentAuditLog>>,
    audit_signer: &HostSigner,
    collab: &SharedCollabHub,
    last_epoch: &mut u64,
) {
    let store_epoch = match auth_store.read() {
        Ok(g) => g.reloaded_epoch,
        Err(_) => return,
    };
    if let Ok(mut list) = detached.lock() {
        let mut i = 0;
        while i < list.len() {
            let revoked = {
                let d = &mut list[i];
                !is_session_still_authorized_with_policy(
                    auth_store,
                    &d.auth_identity,
                    CAP_PTY,
                    None,
                    &mut d.last_checked_epoch,
                )
            };
            if revoked {
                let d = list.swap_remove(i);
                let actor = hex_encode(&d.owner_pub[..8]);
                let mut detail = String::with_capacity(13 + d.name.len());
                detail.push_str("detached_pty:");
                detail.push_str(&d.name);
                audit_rec(
                    audit_log,
                    Some(audit_signer),
                    d.cid,
                    &actor,
                    "session_revoked",
                    &detail,
                );
                deactivate_collab_session(collab, &d.name, &d.owner_pub);
                drop(d);
            } else {
                i += 1;
            }
        }
    }
    *last_epoch = store_epoch;
}

fn take_detached(
    detached: &SharedDetached,
    auth_store: &SharedAuthStore,
    name: &str,
    owner_pub: &[u8; 32],
    target_user: Option<&str>,
    granted_caps: u32,
) -> Option<DetachedPty> {
    if (granted_caps & CAP_PTY) == 0 || !is_valid_session_name(name) {
        return None;
    }
    let mut list = detached.lock().ok()?;
    reap_detached_locked(&mut list, &mut []);
    let pos = list.iter().position(|d| {
        d.name == name
            && ct_eq_32(&d.owner_pub, owner_pub)
            && d.target_user.as_deref() == target_user
    })?;
    let mut d = list.swap_remove(pos);
    if !is_session_still_authorized_with_policy(
        auth_store,
        &d.auth_identity,
        CAP_PTY,
        None,
        &mut d.last_checked_epoch,
    ) {
        drop(d);
        return None;
    }
    Some(d)
}

#[allow(clippy::too_many_arguments)]
fn store_detached(
    detached: &SharedDetached,
    auth_store: &SharedAuthStore,
    name: String,
    cid: u64,
    owner_pub: [u8; 32],
    auth_identity: SessionAuthIdentity,
    mut last_checked_epoch: u64,
    target_user: Option<String>,
    proc: ManagedPty,
    sync: StateSyncServer,
    stop: &AtomicBool,
) {
    if stop.load(Ordering::Relaxed) || !is_valid_session_name(&name) {
        return;
    }
    if !is_session_still_authorized_with_policy(
        auth_store,
        &auth_identity,
        CAP_PTY,
        None,
        &mut last_checked_epoch,
    ) {
        drop(proc);
        return;
    }
    if let Ok(mut list) = detached.lock() {
        reap_detached_locked(&mut list, &mut []);
        if let Some(pos) = list.iter().position(|d| {
            d.name == name
                && ct_eq_32(&d.owner_pub, &owner_pub)
                && d.target_user == target_user
        }) {
            list.swap_remove(pos);
        }
        if list.len() < MAX_DAEMON_SESSIONS {
            list.push(DetachedPty {
                name,
                cid,
                owner_pub,
                auth_identity,
                last_checked_epoch,
                target_user,
                proc,
                sync,
                detached_at: Instant::now(),
            });
        }
    }
}

pub(crate) fn validate_cp_path(path: &str) -> Result<&Path, RtErr> {
    if path.is_empty()
        || path.len() > 1024
        || path.bytes().any(|b| b == 0)
        || path.ends_with('/')
        || path.ends_with('\\')
        || path == "."
        || path == ".."
        || path.ends_with("/.")
        || path.ends_with("\\.")
        || path.ends_with("/..")
        || path.ends_with("\\..")
    {
        return Err(RtErr::Msg("invalid file path"));
    }
    let p = Path::new(path);
    if p.file_name().is_none() {
        return Err(RtErr::Msg("invalid file path"));
    }
    Ok(p)
}

pub(crate) fn validate_fwd_host(host: &str) -> Result<(), RtErr> {
    if host.is_empty() || host.len() > 256 || host.bytes().any(|b| b <= 0x20 || b == 0x7F) {
        return Err(RtErr::Msg("invalid forward host"));
    }
    Ok(())
}

#[cold]
#[inline(never)]
pub(crate) fn open_exclusive_temp_sibling(dst_path: &Path) -> Result<(TempFileGuard, File), RtErr> {
    if fs::symlink_metadata(dst_path)
        .map(|m| m.is_dir())
        .unwrap_or(false)
    {
        return Err(RtErr::Msg("cp destination is a directory"));
    }
    let fname = dst_path.file_name().ok_or("invalid file path")?;
    let suffix = random_bytes::<8>()?;
    let mut tmp_name = std::ffi::OsString::from(".");
    tmp_name.push(fname);
    tmp_name.push(".mote.");
    tmp_name.push(hex_encode(&suffix));
    tmp_name.push(".tmp");

    let tmp_path = match dst_path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.join(tmp_name),
        _ => PathBuf::from(tmp_name),
    };
    let file = create_exclusive_file_0600(&tmp_path).map_err(|e| RtErr::Io("create tmp file", e))?;
    Ok((TempFileGuard::new(tmp_path), file))
}

/// Deterministic partial staging file path (`<dst>.mote-part`) for `mote cp --resume`.
pub fn cp_part_path(dst_path: &Path) -> PathBuf {
    let mut os = dst_path.as_os_str().to_os_string();
    os.push(".mote-part");
    PathBuf::from(os)
}

#[cold]
#[inline(never)]
pub(crate) fn open_or_create_part_file_0600(part_path: &Path) -> Result<File, RtErr> {
    if let Ok(m) = fs::symlink_metadata(part_path) {
        if m.file_type().is_symlink() || !m.is_file() {
            return Err(RtErr::Msg("cp partial path is not a regular file"));
        }
    }
    let mut opts = fs::OpenOptions::new();
    opts.read(true).write(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let file = opts
        .open(part_path)
        .map_err(|e| RtErr::Io("open part file", e))?;
    let meta = file
        .metadata()
        .map_err(|e| RtErr::Io("stat part file", e))?;
    if !meta.is_file() {
        return Err(RtErr::Msg("cp partial path is not a regular file"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let euid = unsafe { libc::geteuid() };
        if meta.uid() != euid {
            return Err(RtErr::Msg("cp partial file must be owned by current user"));
        }
        if meta.nlink() != 1 {
            return Err(RtErr::Msg(
                "cp partial file must not be hardlinked (nlink != 1)",
            ));
        }
        if (meta.mode() & 0o077) != 0 {
            return Err(RtErr::Msg(
                "cp partial file has overly permissive permissions (must be 0600)",
            ));
        }
    }
    Ok(file)
}

#[cold]
#[inline(never)]
fn open_existing_regular_nofollow(path: &Path) -> Result<File, RtErr> {
    let m = fs::symlink_metadata(path).map_err(|e| RtErr::Io("cp stat", e))?;
    if m.file_type().is_symlink() || !m.is_file() {
        return Err(RtErr::Msg("cp path is not a regular file"));
    }
    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let file = opts.open(path).map_err(|e| RtErr::Io("cp open", e))?;
    if !file
        .metadata()
        .map_err(|e| RtErr::Io("cp fstat", e))?
        .is_file()
    {
        return Err(RtErr::Msg("cp path is not a regular file"));
    }
    Ok(file)
}

/// Stream-hash `[0..exact_len]` from `reader` into a `Sha256` hasher, advancing the reader
/// cursor to `exact_len` in a single sequential pass.
#[inline(never)]
pub(crate) fn hash_prefix_exact(
    reader: &mut dyn Read,
    exact_len: u64,
) -> Result<(Sha256, [u8; 32]), RtErr> {
    let mut hasher = Sha256::new();
    let mut rem = exact_len;
    let mut buf = [0u8; 16_384];
    while rem > 0 {
        let take = (buf.len() as u64).min(rem) as usize;
        let n = reader
            .read(&mut buf[..take])
            .map_err(|e| RtErr::Io("cp prefix read", e))?;
        if n == 0 {
            return Err(RtErr::Msg("resume prefix mismatch: file shrank"));
        }
        hasher.update(&buf[..n]);
        rem -= n as u64;
    }
    let prefix_sha: [u8; 32] = hasher.clone().finalize().into();
    Ok((hasher, prefix_sha))
}

#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn send_cp_reader_from(
    ch: &mut TcpV2Channel,
    reader: &mut dyn Read,
    chan_id: u64,
    start_offset: u64,
    mut hasher: Sha256,
    max_bytes: u64,
    send_sha_in_eof: bool,
    mut rev: Option<&mut SessionRevocationGuard<'_>>,
) -> Result<(u64, [u8; 32]), RtErr> {
    let mut chunk = vec![0u8; MAX_TCP_EXT_DATA];
    let mut total: u64 = start_offset;
    loop {
        if rev.as_deref_mut().is_some_and(SessionRevocationGuard::is_revoked) {
            return Err(RtErr::Msg("session revoked"));
        }
        let n = reader.read(&mut chunk).map_err(|e| RtErr::Io("cp read", e))?;
        if n == 0 {
            break;
        }
        let next_total = total
            .checked_add(n as u64)
            .ok_or("file exceeds cp size limit")?;
        if next_total > max_bytes {
            return Err(RtErr::Msg("cp exceeds size limit"));
        }
        hasher.update(&chunk[..n]);
        ch.send_frame(&Mote2Frame::ChanData {
            chan_id,
            offset: total,
            eof: false,
            data: chunk[..n].to_vec(),
        })?;
        total = next_total;
    }
    let digest: [u8; 32] = hasher.finalize().into();
    ch.send_frame(&Mote2Frame::ChanData {
        chan_id,
        offset: total,
        eof: true,
        data: if send_sha_in_eof {
            digest.to_vec()
        } else {
            Vec::new()
        },
    })?;
    let _ = ch.conn.flush();
    Ok((total, digest))
}

#[inline(never)]
fn send_cp_reader(
    ch: &mut TcpV2Channel,
    reader: &mut dyn Read,
    chan_id: u64,
    max_bytes: u64,
    send_sha_in_eof: bool,
    rev: Option<&mut SessionRevocationGuard<'_>>,
) -> Result<(u64, [u8; 32]), RtErr> {
    send_cp_reader_from(
        ch,
        reader,
        chan_id,
        0,
        Sha256::new(),
        max_bytes,
        send_sha_in_eof,
        rev,
    )
}

#[cold]
#[inline(never)]
fn send_cp_from_file(
    ch: &mut TcpV2Channel,
    src_path: &Path,
    chan_id: u64,
    max_bytes: u64,
    send_sha_in_eof: bool,
    rev: Option<&mut SessionRevocationGuard<'_>>,
) -> Result<(u64, [u8; 32]), RtErr> {
    let meta = fs::metadata(src_path).map_err(|e| RtErr::Io("cp stat", e))?;
    if !meta.is_file() {
        return Err(RtErr::Msg("cp source is not a regular file"));
    }
    if meta.len() > max_bytes {
        return Err(RtErr::Msg("cp exceeds size limit"));
    }
    let mut file = File::open(src_path).map_err(|e| RtErr::Io("cp open", e))?;
    send_cp_reader(ch, &mut file, chan_id, max_bytes, send_sha_in_eof, rev)
}

pub(crate) const CP_ERR_IO: u32 = 5;
pub(crate) const CP_ERR_NOT_FOUND: u32 = 2;
pub(crate) const CP_ERR_PERMISSION: u32 = 13;
pub(crate) const CP_ERR_IS_DIR: u32 = 21;
pub(crate) const CP_ERR_INVALID_PATH: u32 = 22;
pub(crate) const CP_ERR_TOO_LARGE: u32 = 27;
pub(crate) const CP_ERR_RESUME_MISMATCH: u32 = 74;

#[cold]
#[inline(never)]
pub(crate) fn cp_err_to_code(e: &RtErr) -> Option<u32> {
    match e {
        RtErr::Io(_, ioe) => Some(match ioe.kind() {
            std::io::ErrorKind::NotFound => CP_ERR_NOT_FOUND,
            std::io::ErrorKind::PermissionDenied => CP_ERR_PERMISSION,
            _ => CP_ERR_IO,
        }),
        RtErr::Msg(m) => {
            if m.contains("resume") {
                Some(CP_ERR_RESUME_MISMATCH)
            } else if m.contains("is a directory") {
                Some(CP_ERR_IS_DIR)
            } else if m.contains("size limit") || m.contains("cp limit") || m.contains("exceeds") && m.contains("limit") {
                Some(CP_ERR_TOO_LARGE)
            } else if m.contains("invalid file path") || m.contains("regular file") {
                Some(CP_ERR_INVALID_PATH)
            } else {
                None
            }
        }
        RtErr::Owned(s) => {
            if s.contains("resume") {
                Some(CP_ERR_RESUME_MISMATCH)
            } else if s.contains("No such file") || s.contains("not found") {
                Some(CP_ERR_NOT_FOUND)
            } else if s.contains("Permission denied") {
                Some(CP_ERR_PERMISSION)
            } else if s.contains("directory") {
                Some(CP_ERR_IS_DIR)
            } else if s.contains("size limit") || s.contains("cp limit") {
                Some(CP_ERR_TOO_LARGE)
            } else {
                None
            }
        }
        _ => None,
    }
}

#[cold]
#[inline(never)]
fn cp_code_to_err(code: u32) -> RtErr {
    match code {
        CP_ERR_NOT_FOUND => {
            RtErr::Msg("remote path or parent directory not found (note: systemd moted uses PrivateTmp=yes)")
        }
        CP_ERR_PERMISSION => RtErr::Msg("remote permission denied"),
        CP_ERR_IS_DIR => RtErr::Msg("remote path is a directory (use `mote cp -r`)"),
        CP_ERR_TOO_LARGE => RtErr::Msg("transfer exceeds daemon cp size limit (--max-cp-bytes)"),
        CP_ERR_INVALID_PATH => RtErr::Msg("invalid remote path or not a regular file"),
        CP_ERR_RESUME_MISMATCH => {
            RtErr::Msg("resume prefix SHA-256 mismatch or source file shrank (fail-closed)")
        }
        _ => RtErr::Msg("remote cp I/O error"),
    }
}

#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn recv_cp_writer_from(
    ch: &mut TcpV2Channel,
    writer: &mut dyn Write,
    chan_id: u64,
    start_offset: u64,
    mut hasher: Sha256,
    max_bytes: u64,
    expect_sha_trailer: bool,
    first_frame: Option<Mote2Frame>,
    mut rev: Option<&mut SessionRevocationGuard<'_>>,
) -> Result<(u64, [u8; 32]), RtErr> {
    let mut total: u64 = start_offset;
    let mut queued = first_frame;
    loop {
        if rev.as_deref_mut().is_some_and(SessionRevocationGuard::is_revoked) {
            return Err(RtErr::Msg("session revoked"));
        }
        let frame = match queued.take() {
            Some(f) => f,
            None => match ch.recv_frame()? {
                Some(f) => f,
                None => return Err(RtErr::Msg("unexpected EOF during cp transfer")),
            },
        };
        match frame {
            Mote2Frame::ChanClose { chan_id: cid, code } if cid == chan_id && code != 0 => {
                return Err(cp_code_to_err(code));
            }
            Mote2Frame::ChanData {
                chan_id: cid,
                offset,
                eof,
                data,
            } if cid == chan_id => {
                if offset != total {
                    return Err(RtErr::Msg("cp offset mismatch"));
                }
                if eof && expect_sha_trailer {
                    if data.len() != 32 {
                        return Err(RtErr::Msg("invalid SHA-256 trailer"));
                    }
                    let mut remote_sha = [0u8; 32];
                    remote_sha.copy_from_slice(&data);
                    let local_sha: [u8; 32] = hasher.finalize().into();
                    if !ct_eq_32(&local_sha, &remote_sha) {
                        return Err(RtErr::Msg("SHA-256 mismatch on cp transfer"));
                    }
                    writer.flush().map_err(|e| RtErr::Io("cp flush", e))?;
                    return Ok((total, local_sha));
                }
                let next_total = total
                    .checked_add(data.len() as u64)
                    .ok_or("cp exceeds size limit")?;
                if next_total > max_bytes {
                    return Err(RtErr::Msg("cp exceeds size limit"));
                }
                if !data.is_empty() {
                    hasher.update(&data);
                    writer
                        .write_all(&data)
                        .map_err(|e| RtErr::Io("cp write", e))?;
                    total = next_total;
                }
                if eof {
                    writer.flush().map_err(|e| RtErr::Io("cp flush", e))?;
                    let digest: [u8; 32] = hasher.finalize().into();
                    return Ok((total, digest));
                }
            }
            _ => return Err(RtErr::Msg("unexpected frame during cp transfer")),
        }
    }
}

#[inline(never)]
fn recv_cp_writer(
    ch: &mut TcpV2Channel,
    writer: &mut dyn Write,
    chan_id: u64,
    max_bytes: u64,
    expect_sha_trailer: bool,
    rev: Option<&mut SessionRevocationGuard<'_>>,
) -> Result<(u64, [u8; 32]), RtErr> {
    recv_cp_writer_from(
        ch,
        writer,
        chan_id,
        0,
        Sha256::new(),
        max_bytes,
        expect_sha_trailer,
        None,
        rev,
    )
}

#[cold]
#[inline(never)]
fn recv_cp_to_file(
    ch: &mut TcpV2Channel,
    dst_path: &Path,
    chan_id: u64,
    max_bytes: u64,
    expect_sha_trailer: bool,
    rev: Option<&mut SessionRevocationGuard<'_>>,
) -> Result<(u64, [u8; 32]), RtErr> {
    let (mut guard, mut file) = open_exclusive_temp_sibling(dst_path)?;
    let res = recv_cp_writer(ch, &mut file, chan_id, max_bytes, expect_sha_trailer, rev)?;
    drop(file);
    fs::rename(guard.path(), dst_path).map_err(|e| RtErr::Io("cp rename", e))?;
    guard.disarm();
    Ok(res)
}

/// Streaming `std::io::Write` adapter over `Mote2Frame::ChanData` with 16 KiB frame coalescing,
/// rolling SHA-256, optional byte quota, and live `SIGHUP` revocation checks.
struct CpChannelWriter<'a, 'b> {
    ch: &'a mut TcpV2Channel,
    chan_id: u64,
    buf: Vec<u8>,
    hasher: Sha256,
    total: u64,
    max_bytes: u64,
    rev: Option<&'a mut SessionRevocationGuard<'b>>,
    err: Option<RtErr>,
}

impl<'a, 'b> CpChannelWriter<'a, 'b> {
    fn new(
        ch: &'a mut TcpV2Channel,
        chan_id: u64,
        max_bytes: u64,
        rev: Option<&'a mut SessionRevocationGuard<'b>>,
    ) -> Self {
        Self {
            ch,
            chan_id,
            buf: Vec::with_capacity(MAX_TCP_EXT_DATA),
            hasher: Sha256::new(),
            total: 0,
            max_bytes,
            rev,
            err: None,
        }
    }

    fn take_err(&mut self) -> Option<RtErr> {
        self.err.take()
    }

    fn flush_chunk(&mut self) -> Result<(), RtErr> {
        if self.buf.is_empty() {
            return Ok(());
        }
        if self
            .rev
            .as_deref_mut()
            .is_some_and(SessionRevocationGuard::is_revoked)
        {
            return Err(RtErr::Msg("session revoked"));
        }
        let n = self.buf.len() as u64;
        let next_total = self
            .total
            .checked_add(n)
            .ok_or(RtErr::Msg("cp exceeds size limit"))?;
        if next_total > self.max_bytes {
            return Err(RtErr::Msg("cp exceeds size limit"));
        }
        self.hasher.update(&self.buf);
        let data = std::mem::replace(&mut self.buf, Vec::with_capacity(MAX_TCP_EXT_DATA));
        self.ch.send_frame(&Mote2Frame::ChanData {
            chan_id: self.chan_id,
            offset: self.total,
            eof: false,
            data,
        })?;
        self.total = next_total;
        Ok(())
    }

    fn finish(mut self, send_sha_in_eof: bool) -> Result<(u64, [u8; 32]), RtErr> {
        if let Some(e) = self.err.take() {
            return Err(e);
        }
        self.flush_chunk()?;
        let digest: [u8; 32] = self.hasher.finalize().into();
        self.ch.send_frame(&Mote2Frame::ChanData {
            chan_id: self.chan_id,
            offset: self.total,
            eof: true,
            data: if send_sha_in_eof {
                digest.to_vec()
            } else {
                Vec::new()
            },
        })?;
        let _ = self.ch.conn.flush();
        Ok((self.total, digest))
    }
}

impl Write for CpChannelWriter<'_, '_> {
    fn write(&mut self, mut src: &[u8]) -> std::io::Result<usize> {
        if self.err.is_some() {
            return Err(std::io::Error::other("cp channel write failed"));
        }
        let orig_len = src.len();
        while !src.is_empty() {
            let room = MAX_TCP_EXT_DATA - self.buf.len();
            let take = src.len().min(room);
            self.buf.extend_from_slice(&src[..take]);
            src = &src[take..];
            if self.buf.len() == MAX_TCP_EXT_DATA {
                if let Err(e) = self.flush_chunk() {
                    self.err = Some(e);
                    return Err(std::io::Error::other("cp channel write failed"));
                }
            }
        }
        Ok(orig_len)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        if self.err.is_some() {
            return Err(std::io::Error::other("cp channel flush failed"));
        }
        if let Err(e) = self.flush_chunk() {
            self.err = Some(e);
            return Err(std::io::Error::other("cp channel flush failed"));
        }
        Ok(())
    }
}

/// Streaming `std::io::Read` adapter over `Mote2Frame::ChanData` with O(1) buffering,
/// end-to-end SHA-256 verification, optional byte quota, and live `SIGHUP` revocation checks.
struct CpChannelReader<'a, 'b> {
    ch: &'a mut TcpV2Channel,
    chan_id: u64,
    pending: Vec<u8>,
    pos: usize,
    hasher: Option<Sha256>,
    total: u64,
    max_bytes: u64,
    expect_sha_trailer: bool,
    eof: bool,
    verified_sha: Option<[u8; 32]>,
    rev: Option<&'a mut SessionRevocationGuard<'b>>,
    err: Option<RtErr>,
}

impl<'a, 'b> CpChannelReader<'a, 'b> {
    fn new(
        ch: &'a mut TcpV2Channel,
        chan_id: u64,
        max_bytes: u64,
        expect_sha_trailer: bool,
        rev: Option<&'a mut SessionRevocationGuard<'b>>,
    ) -> Self {
        Self {
            ch,
            chan_id,
            pending: Vec::new(),
            pos: 0,
            hasher: Some(Sha256::new()),
            total: 0,
            max_bytes,
            expect_sha_trailer,
            eof: false,
            verified_sha: None,
            rev,
            err: None,
        }
    }

    fn take_err(&mut self) -> Option<RtErr> {
        self.err.take()
    }

    fn pull_next_frame(&mut self) -> Result<(), RtErr> {
        loop {
            if self.eof {
                return Ok(());
            }
            if self
                .rev
                .as_deref_mut()
                .is_some_and(SessionRevocationGuard::is_revoked)
            {
                return Err(RtErr::Msg("session revoked"));
            }
            let Some(frame) = self.ch.recv_frame()? else {
                return Err(RtErr::Msg("unexpected EOF during cp transfer"));
            };
            match frame {
                Mote2Frame::ChanClose { chan_id: cid, code }
                    if cid == self.chan_id && code != 0 =>
                {
                    return Err(cp_code_to_err(code));
                }
                Mote2Frame::ChanData {
                    chan_id: cid,
                    offset,
                    eof,
                    data,
                } if cid == self.chan_id => {
                    if offset != self.total {
                        return Err(RtErr::Msg("cp offset mismatch"));
                    }
                    if eof && self.expect_sha_trailer {
                        if data.len() != 32 {
                            return Err(RtErr::Msg("invalid SHA-256 trailer"));
                        }
                        let mut remote_sha = [0u8; 32];
                        remote_sha.copy_from_slice(&data);
                        let local_sha: [u8; 32] = self
                            .hasher
                            .take()
                            .ok_or(RtErr::Msg("duplicate cp EOF"))?
                            .finalize()
                            .into();
                        if !ct_eq_32(&local_sha, &remote_sha) {
                            return Err(RtErr::Msg("SHA-256 mismatch on cp transfer"));
                        }
                        self.verified_sha = Some(local_sha);
                        self.eof = true;
                        return Ok(());
                    }
                    let next_total = self
                        .total
                        .checked_add(data.len() as u64)
                        .ok_or(RtErr::Msg("cp exceeds size limit"))?;
                    if next_total > self.max_bytes {
                        return Err(RtErr::Msg("cp exceeds size limit"));
                    }
                    if !data.is_empty() {
                        if let Some(h) = self.hasher.as_mut() {
                            h.update(&data);
                        }
                        self.total = next_total;
                        self.pending = data;
                        self.pos = 0;
                    }
                    if eof {
                        let local_sha: [u8; 32] = self
                            .hasher
                            .take()
                            .ok_or(RtErr::Msg("duplicate cp EOF"))?
                            .finalize()
                            .into();
                        self.verified_sha = Some(local_sha);
                        self.eof = true;
                        return Ok(());
                    }
                    if self.pos < self.pending.len() {
                        return Ok(());
                    }
                }
                _ => return Err(RtErr::Msg("unexpected frame during cp transfer")),
            }
        }
    }

    fn finish(mut self) -> Result<(u64, [u8; 32]), RtErr> {
        if let Some(e) = self.err.take() {
            return Err(e);
        }
        while !self.eof {
            self.pull_next_frame()?;
            if self.pos < self.pending.len() {
                return Err(RtErr::Msg("trailing bytes after MOTEDIR1 terminator"));
            }
        }
        let sha = self
            .verified_sha
            .ok_or(RtErr::Msg("missing cp EOF digest"))?;
        Ok((self.total, sha))
    }
}

impl Read for CpChannelReader<'_, '_> {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        if self.err.is_some() {
            return Err(std::io::Error::other("cp channel read failed"));
        }
        if out.is_empty() {
            return Ok(0);
        }
        if self.pos >= self.pending.len() {
            if self.eof {
                return Ok(0);
            }
            if let Err(e) = self.pull_next_frame() {
                self.err = Some(e);
                return Err(std::io::Error::other("cp channel read failed"));
            }
            if self.pos >= self.pending.len() {
                return Ok(0);
            }
        }
        let avail = self.pending.len() - self.pos;
        let take = avail.min(out.len());
        out[..take].copy_from_slice(&self.pending[self.pos..self.pos + take]);
        self.pos += take;
        if self.pos == self.pending.len() {
            self.pending.clear();
            self.pos = 0;
        }
        Ok(take)
    }
}

#[cold]
#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn open_or_attach_pty(
    detached: &SharedDetached,
    auth_store: &SharedAuthStore,
    session_name: &str,
    client_pub: [u8; 32],
    granted_caps: u32,
    shell: &str,
    strict_worker_sandbox: bool,
    exec_broker: Option<&ExecBrokerClient>,
    target_user: Option<&str>,
    allow_root_users: bool,
    keys: SessionKeysV2,
    peer_tag: u64,
    confirm_mac: [u8; 32],
    now: u64,
) -> Result<(ManagedPty, ServerSession), RtErr> {
    if let Some(d) = take_detached(
        detached,
        auth_store,
        session_name,
        &client_pub,
        target_user,
        granted_caps,
    ) {
        return Ok((
            d.proc,
            ServerSession::from_v2_with_sync(keys, d.sync, peer_tag, client_pub, confirm_mac, now),
        ));
    }
    let p = ManagedPty::spawn_as_user(
        shell,
        24,
        80,
        strict_worker_sandbox,
        exec_broker,
        target_user,
        allow_root_users,
    )
    .map_err(|e| RtErr::Io("spawn pty", e))?;
    Ok((
        p,
        ServerSession::from_v2(keys, peer_tag, client_pub, confirm_mac, 24, 80, now),
    ))
}

struct ActiveUdpPty {
    cid: u64,
    sess: ServerSession,
    proc: ManagedPty,
    client_addr: SocketAddr,
    session_name: String,
    auth_identity: SessionAuthIdentity,
    last_checked_epoch: u64,
    target_user: Option<String>,
    unsent_udp: VecDeque<Vec<u8>>,
    vt_replies: VecDeque<Vec<u8>>,
    child_exit: Option<PtyExit>,
    eof_seen_at_us: Option<u64>,
    last_pub_gen: u64,
    last_pub_exit: Option<u32>,
    last_pub_active: bool,
}

#[cold]
#[inline(never)]
fn poll_and_log_sighup(auth_store: &SharedAuthStore) -> bool {
    let Some(res) = poll_sighup_reload(auth_store) else {
        return false;
    };
    match res {
        Ok((ak, ca)) => eprintln!("mote-daemon: SIGHUP reloaded auth ({ak} keys, {ca} CAs)"),
        Err(e) => eprintln!("mote-daemon: SIGHUP reload kept previous auth: {e}"),
    }
    true
}

#[cold]
#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn run_udp_daemon_loop(
    sock: UdpSocket,
    host_signer: HostSigner,
    auth_store: SharedAuthStore,
    audit_log: Option<Arc<PersistentAuditLog>>,
    collab: SharedCollabHub,
    strict_worker_sandbox: bool,
    allow_root_users: bool,
    exec_broker: Option<ExecBrokerClient>,
    shell: String,
    detached: SharedDetached,
    drain_timeout: Duration,
    stop: Arc<AtomicBool>,
) -> Result<(), RtErr> {
    let (init_auth, init_sk, init_users, init_policies, init_cas, mut hub_auth_epoch) =
        snapshot_auth_with_policies_and_epoch(&auth_store);
    let mut last_detached_purge_epoch = hub_auth_epoch;
    let cookie_secret = Zeroizing::new(random_bytes::<32>()?);
    let mut hub =
        new_daemon_hub_with_signer(host_signer, *cookie_secret, true, init_auth, init_cas);
    hub.authorized_sk_clients = init_sk;
    hub.key_users = init_users;
    hub.key_policies = init_policies;
    let epoch = Instant::now();
    let mut active: Vec<ActiveUdpPty> = Vec::new();
    let mut rate = IpRateLimiter::new();
    let mut rx_buf = [0u8; 2048];
    let mut pty_buf = [0u8; 8192];
    let mut last_auth_sync = Instant::now();
    let mut draining_since: Option<Instant> = None;

    loop {
        let stop_req = check_daemon_stop(&stop);
        if stop_req {
            let started = *draining_since.get_or_insert_with(Instant::now);
            if active.is_empty()
                || drain_timeout.is_zero()
                || is_force_stop_signal()
                || started.elapsed() >= drain_timeout
            {
                break;
            }
        }
        let now = epoch.elapsed().as_micros() as u64;
        let now_s = wall_unix_seconds();
        hub.expire_provisional(now, now_s);
        if poll_and_log_sighup(&auth_store)
            || current_reload_epoch() != hub_auth_epoch
            || last_auth_sync.elapsed() >= Duration::from_millis(500)
        {
            let (na, nsk, nusers, npolicies, nc, ep) =
                snapshot_auth_with_policies_and_epoch(&auth_store);
            let epoch_changed = ep != hub_auth_epoch;
            hub.authorized_clients = na;
            hub.authorized_sk_clients = nsk;
            hub.key_users = nusers;
            hub.key_policies = npolicies;
            hub.trusted_cas = nc;
            if epoch_changed {
                hub.provisional.retain(|p| {
                    auth_slices_allow_identity(
                        &hub.authorized_clients,
                        &hub.authorized_sk_clients,
                        &hub.trusted_cas,
                        &p.auth_identity,
                    )
                });
            }
            hub_auth_epoch = ep;
            last_auth_sync = Instant::now();
        }
        purge_revoked_detached(
            &detached,
            &auth_store,
            &audit_log,
            &hub.server_id,
            &collab,
            &mut last_detached_purge_epoch,
        );

        for _ in 0..64 {
            match sock.recv_from(&mut rx_buf) {
                Err(e) if is_would_block(&e) => break,
                Err(_) => break,
                Ok((n, src)) => {
                    if n == 0 {
                        continue;
                    }
                    let pkt = &rx_buf[..n];
                    let tag = addr_tag(src);
                    // Unauthenticated UDP TOFU probes are intentionally dropped (TCP-only TOFU).
                    if pkt[0] == PKT_V2_HANDSHAKE_FRAG {
                        // Do not admit new sessions once graceful drain begins.
                        if draining_since.is_some() {
                            continue;
                        }
                        if !rate.allow(src.ip(), now / 1_000_000) {
                            continue;
                        }
                        if let Ok(Some((mtype, hs_id, body))) =
                            hub.reassembler.push(tag, pkt, now)
                        {
                            if mtype == HS2_MSG_CLIENT_HELLO {
                                if active.len() < MAX_UDP_SESSIONS {
                                    handle_udp_client_hello2_with_store(
                                        &sock,
                                        &mut hub,
                                        &body,
                                        hs_id,
                                        tag,
                                        src,
                                        now,
                                        now_s,
                                        Some(&auth_store),
                                    );
                                }
                            } else if mtype == HS2_MSG_CLIENT_CONFIRM {
                                if let Ok((cc_cid, cc_mac)) = decode_client_confirm2(&body) {
                                    if let Some(st) = active.iter_mut().find(|s| s.cid == cc_cid) {
                                        let _ = st.sess.on_confirm_retransmit(cc_cid, &cc_mac, now);
                                        continue;
                                    }
                                    if let Some(denied_p) = hub.provisional.iter().find(|p| {
                                        p.cid == cc_cid
                                            && p.peer_tag == tag
                                            && (p.granted_caps & CAP_PTY) == 0
                                            && ct_eq_32(&p.confirm_mac, &cc_mac)
                                    }) {
                                        if denied_p.key_policy.no_pty
                                            || denied_p.key_policy.command.is_some()
                                        {
                                            let reason = if denied_p.key_policy.no_pty {
                                                "no-pty"
                                            } else {
                                                "command-restricted"
                                            };
                                            if let Some(ref alog) = audit_log {
                                                alog.record_with_signer(
                                                    &hub.server_id,
                                                    now_s,
                                                    denied_p.cid,
                                                    &hex_encode(&denied_p.client_pub[..8]),
                                                    "policy_denied",
                                                    reason,
                                                );
                                            }
                                        }
                                        continue;
                                    }
                                }
                                if active.len() >= MAX_UDP_SESSIONS {
                                    continue;
                                }
                                if let Ok(prov) =
                                    hub.take_confirmed_provisional(&body, tag, now, now_s, true)
                                {
                                    let keys = prov.keys;
                                    let cli_pub = prov.client_pub;
                                    let confirm_mac = *prov.confirm_mac;
                                    let sess_name = prov.session_name;
                                    let auth_identity = prov.auth_identity;
                                    let target_user = prov.target_user;
                                    let cid = keys.cid;
                                    let mut checked_ep = hub_auth_epoch;
                                    if !is_session_still_authorized_with_policy(
                                        &auth_store,
                                        &auth_identity,
                                        CAP_PTY,
                                        None,
                                        &mut checked_ep,
                                    ) {
                                        continue;
                                    }
                                    if strict_worker_sandbox && exec_broker.is_none() {
                                        eprintln!("mote-daemon: interactive UDP PTY denied under --privsep without Monitor broker");
                                        if let Some(ref alog) = audit_log {
                                            alog.record_with_signer(
                                                &hub.server_id,
                                                now_s,
                                                cid,
                                                &hex_encode(&cli_pub[..8]),
                                                "privsep_pty_denied",
                                                &sess_name,
                                            );
                                        }
                                        continue;
                                    }
                                    let (proc, sess) = match open_or_attach_pty(
                                        &detached,
                                        &auth_store,
                                        &sess_name,
                                        cli_pub,
                                        CAP_PTY,
                                        &shell,
                                        strict_worker_sandbox,
                                        exec_broker.as_ref(),
                                        target_user.as_deref(),
                                        allow_root_users,
                                        keys,
                                        tag,
                                        confirm_mac,
                                        now,
                                    ) {
                                        Ok(ok) => ok,
                                        Err(e) => {
                                            let msg = fmt_rt_err(e);
                                            if is_user_denied_err(&msg) {
                                                if let Some(ref alog) = audit_log {
                                                    alog.record_with_signer(
                                                        &hub.server_id,
                                                        now_s,
                                                        cid,
                                                        &hex_encode(&cli_pub[..8]),
                                                        "user_denied",
                                                        &msg,
                                                    );
                                                }
                                            }
                                            continue;
                                        }
                                    };
                                    if let Some(ref alog) = audit_log {
                                        alog.record_with_signer(
                                            &hub.server_id,
                                            now_s,
                                            cid,
                                            &hex_encode(&cli_pub[..8]),
                                            "udp_pty_open",
                                            &sess_name,
                                        );
                                    }
                                    active.push(ActiveUdpPty {
                                        cid,
                                        sess,
                                        proc,
                                        client_addr: src,
                                        session_name: sess_name,
                                        auth_identity,
                                        last_checked_epoch: checked_ep,
                                        target_user,
                                        unsent_udp: VecDeque::new(),
                                        vt_replies: VecDeque::new(),
                                        child_exit: None,
                                        eof_seen_at_us: None,
                                        last_pub_gen: 0,
                                        last_pub_exit: None,
                                        last_pub_active: false,
                                    });
                                }
                            }
                        }
                    } else if pkt[0] == PKT_V2_DATA && pkt.len() >= 10 {
                        let cid = u64::from_le_bytes(pkt[2..10].try_into().unwrap());
                        if let Some(st) = active.iter_mut().find(|s| s.cid == cid) {
                            if let Ok(evs) = st.sess.on_packet(pkt, tag, now) {
                                for ev in evs {
                                    if matches!(ev, ServerEvent::Roamed { .. }) {
                                        st.client_addr = src;
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        let mut i = 0usize;
        while i < active.len() {
            let now = epoch.elapsed().as_micros() as u64;
            let revoked = {
                let st = &mut active[i];
                !is_session_still_authorized_with_policy(
                    &auth_store,
                    &st.auth_identity,
                    CAP_PTY,
                    None,
                    &mut st.last_checked_epoch,
                )
            };
            if revoked {
                let mut revoked = active.swap_remove(i);
                if let Ok(pkts) = revoked.sess.force_revoke_close(now) {
                    for p in pkts {
                        let _ = sock.send_to(&p, revoked.client_addr);
                    }
                }
                let actor = hex_encode(&revoked.sess.peer_identity[..8]);
                let mut detail = String::with_capacity(8 + revoked.session_name.len());
                detail.push_str("udp_pty:");
                detail.push_str(&revoked.session_name);
                audit_rec(
                    &audit_log,
                    Some(&hub.server_id),
                    revoked.cid,
                    &actor,
                    "session_revoked",
                    &detail,
                );
                deactivate_collab_session(&collab, &revoked.session_name, &revoked.sess.peer_identity);
                drop(revoked);
                continue;
            }
            let st = &mut active[i];
            for chunk in drain_collab_input(&collab, &st.session_name, &st.sess.peer_identity) {
                let _ = st.proc.write_nonblocking(&chunk);
            }
            let pty_dead = pump_server_pty_step(
                &mut st.sess,
                &mut st.proc,
                &mut st.vt_replies,
                &mut pty_buf,
                &mut st.child_exit,
                &mut st.eof_seen_at_us,
                now,
                300_000,
            );
            sync_collab_if_dirty(
                &collab,
                &st.session_name,
                st.sess.peer_identity,
                &st.sess.sync.term,
                st.child_exit.map(|e| e.to_exit_code()),
                !pty_dead && !st.sess.is_closed(),
                &mut st.last_pub_gen,
                &mut st.last_pub_exit,
                &mut st.last_pub_active,
            );
            if let Ok(pkts) = st.sess.poll_tx(now) {
                for p in pkts {
                    if st.unsent_udp.len() < 128 {
                        st.unsent_udp.push_back(p);
                    }
                }
            }
            while let Some(front) = st.unsent_udp.front() {
                match sock.send_to(front, st.client_addr) {
                    Ok(_) => {
                        st.unsent_udp.pop_front();
                    }
                    Err(e) if is_would_block(&e) => break,
                    Err(_) => break,
                }
            }

            if st.sess.is_closed() {
                let mut done = active.swap_remove(i);
                if !pty_dead {
                    let owner = done.sess.peer_identity;
                    let sync = done.sess.take_sync();
                    store_detached(
                        &detached,
                        &auth_store,
                        done.session_name,
                        done.cid,
                        owner,
                        done.auth_identity,
                        done.last_checked_epoch,
                        done.target_user,
                        done.proc,
                        sync,
                        &stop,
                    );
                }
            } else {
                i += 1;
            }
        }

        reap_detached(&detached, &mut pty_buf);
        std::thread::sleep(Duration::from_millis(4));
    }
    Ok(())
}

struct ClientAudit<'a> {
    log: &'a Option<Arc<PersistentAuditLog>>,
    signer: &'a HostSigner,
    cid: u64,
    actor: &'a str,
}

impl ClientAudit<'_> {
    #[cold]
    #[inline(never)]
    fn rec(&self, kind: &str, detail: &str) {
        audit_rec(
            self.log,
            Some(self.signer),
            self.cid,
            self.actor,
            kind,
            detail,
        );
    }
}

fn fmt_host_port_plain(host: &str, port: u16) -> String {
    let mut s = String::with_capacity(host.len() + 9);
    if host.contains(':') && !host.starts_with('[') {
        s.push('[');
        s.push_str(host);
        s.push_str("]:");
    } else {
        s.push_str(host);
        s.push(':');
    }
    push_u64_str(&mut s, port as u64);
    s
}

struct RevSubStream {
    chan_id: u64,
    peer: TcpStream,
    tx_buf: Vec<u8>,
    tx_off: usize,
    peer_eof: bool,
    mote_eof: bool,
    shutdown_sent: bool,
    close_sent: bool,
    aborted: bool,
}

impl RevSubStream {
    fn new(chan_id: u64, peer: TcpStream) -> Self {
        let _ = peer.set_nodelay(true);
        enable_tcp_keepalive(&peer);
        let _ = peer.set_nonblocking(true);
        Self {
            chan_id,
            peer,
            tx_buf: Vec::new(),
            tx_off: 0,
            peer_eof: false,
            mote_eof: false,
            shutdown_sent: false,
            close_sent: false,
            aborted: false,
        }
    }

    fn has_pending_write(&self) -> bool {
        self.tx_off < self.tx_buf.len()
    }

    fn flush_to_peer(&mut self) -> bool {
        let mut progressed = false;
        while self.tx_off < self.tx_buf.len() {
            match self.peer.write(&self.tx_buf[self.tx_off..]) {
                Ok(0) => {
                    self.aborted = true;
                    break;
                }
                Ok(n) => {
                    self.tx_off += n;
                    progressed = true;
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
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
        if self.mote_eof && !self.has_pending_write() && !self.shutdown_sent && !self.aborted {
            let _ = self.peer.shutdown(Shutdown::Write);
            self.shutdown_sent = true;
        }
        progressed
    }

    fn is_done(&self) -> bool {
        self.aborted || (self.peer_eof && self.mote_eof && !self.has_pending_write())
    }
}

fn send_rev_mux_frame(
    ch: &mut TcpV2Channel,
    frame: &Mote2Frame,
    last_tx: &mut Instant,
) -> Result<(), RtErr> {
    let _ = ch.conn.set_nonblocking(false);
    let res = ch.send_frame(frame);
    let _ = ch.conn.set_nonblocking(true);
    if res.is_ok() {
        *last_tx = Instant::now();
    }
    res
}

fn wait_rev_mux(
    mote_conn: &TcpStream,
    listener: Option<&TcpListener>,
    streams: &[RevSubStream],
) {
    #[cfg(unix)]
    {
        use std::os::fd::AsRawFd;
        let mut pfds = Vec::with_capacity(2 + streams.len());
        pfds.push(libc::pollfd {
            fd: mote_conn.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        });
        if let Some(lst) = listener {
            pfds.push(libc::pollfd {
                fd: lst.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            });
        }
        for st in streams {
            let mut ev: libc::c_short = 0;
            if !st.peer_eof && !st.aborted {
                ev |= libc::POLLIN;
            }
            if st.has_pending_write() && !st.aborted {
                ev |= libc::POLLOUT;
            }
            if ev != 0 {
                pfds.push(libc::pollfd {
                    fd: st.peer.as_raw_fd(),
                    events: ev,
                    revents: 0,
                });
            }
        }
        let _ = unsafe { libc::poll(pfds.as_mut_ptr(), pfds.len() as libc::nfds_t, 20) };
    }
    #[cfg(windows)]
    {
        let _ = (mote_conn, listener, streams);
        std::thread::sleep(Duration::from_millis(2));
    }
}

/// Shared multiplexed `-R` reverse port forwarding engine (server & client).
/// Keeps the remote listener alive across unlimited sequential and concurrent inbound
/// connections (up to `MAX_FWD_CONNS` simultaneous sub-streams) with periodic encrypted
/// keepalives + `SO_KEEPALIVE` dead-peer teardown.
#[cold]
#[inline(never)]
fn run_rev_fwd_mux(
    mut ch: TcpV2Channel,
    control_chan_id: u64,
    listener: Option<TcpListener>,
    local_dst: Option<SocketAddr>,
    mut rev: Option<&mut SessionRevocationGuard<'_>>,
    stop: Arc<AtomicBool>,
) -> Result<(), RtErr> {
    let _ = ch.conn.set_nodelay(true);
    enable_tcp_keepalive(&ch.conn);
    let _ = ch.conn.set_write_timeout(Some(EXEC_IO_TIMEOUT));
    let _ = ch.conn.set_nonblocking(true);

    let mut streams: Vec<RevSubStream> = Vec::new();
    let mut next_sub_id: u64 = control_chan_id.saturating_add(1).max(2);
    let mut peer_rx = [0u8; MAX_TCP_EXT_DATA];
    let mut last_mote_rx = Instant::now();
    let mut last_mote_tx = Instant::now();
    let mut tunnel_closed = false;

    while !stop.load(Ordering::Relaxed) && !tunnel_closed {
        if rev.as_deref_mut().is_some_and(SessionRevocationGuard::is_revoked) {
            let _ = ch.conn.set_nonblocking(false);
            let _ = ch.send_frame(&Mote2Frame::ChanClose {
                chan_id: control_chan_id,
                code: 0x1000_006F,
            });
            let _ = ch.conn.flush();
            let _ = ch.conn.shutdown(Shutdown::Both);
            return Ok(());
        }
        if last_mote_rx.elapsed() >= TUNNEL_DEAD_PEER_TIMEOUT {
            return Err(RtErr::Msg("reverse forward keepalive timeout (dead peer)"));
        }
        let mut did_work = false;

        if last_mote_tx.elapsed() >= TUNNEL_KEEPALIVE_INTERVAL {
            if send_rev_mux_frame(
                &mut ch,
                &Mote2Frame::ChanData {
                    chan_id: control_chan_id,
                    offset: TUNNEL_KEEPALIVE_OFFSET,
                    eof: false,
                    data: Vec::new(),
                },
                &mut last_mote_tx,
            )
            .is_err()
            {
                break;
            }
            did_work = true;
        }

        // Server side: accept inbound TCP connections and open multiplexed sub-channels
        if let Some(ref lst) = listener {
            for _ in 0..8 {
                match lst.accept() {
                    Ok((inbound, _)) => {
                        if streams.len() >= MAX_FWD_CONNS {
                            drop(inbound);
                            continue;
                        }
                        let mut sub_id = next_sub_id;
                        let mut attempts = 0usize;
                        while sub_id == control_chan_id
                            || streams.iter().any(|s| s.chan_id == sub_id)
                        {
                            sub_id = sub_id.wrapping_add(1).max(2);
                            attempts += 1;
                            if attempts > MAX_FWD_CONNS + 4 {
                                break;
                            }
                        }
                        next_sub_id = sub_id.wrapping_add(1).max(2);
                        if send_rev_mux_frame(
                            &mut ch,
                            &Mote2Frame::ChanOpen {
                                chan_id: sub_id,
                                kind: CHAN_KIND_REV_FWD,
                                target_host: String::new(),
                                target_port: 0,
                            },
                            &mut last_mote_tx,
                        )
                        .is_err()
                        {
                            tunnel_closed = true;
                            break;
                        }
                        streams.push(RevSubStream::new(sub_id, inbound));
                        did_work = true;
                    }
                    Err(e) if is_would_block(&e) => break,
                    Err(e) => return Err(RtErr::Io("reverse accept", e)),
                }
            }
            if tunnel_closed {
                break;
            }
        }

        // Read encrypted frames from Mote control+data channel
        if ch.pending.is_empty() {
            match ch.poll_read_nonblocking() {
                Ok(None) | Err(_) => break,
                Ok(Some(0)) => {}
                Ok(Some(_)) => {
                    did_work = true;
                    last_mote_rx = Instant::now();
                }
            }
        }
        while let Some(p) = ch.pending.pop_front() {
            did_work = true;
            last_mote_rx = Instant::now();
            match ch.open_pkt(&p)? {
                Mote2Frame::ChanOpen {
                    chan_id: sub_id,
                    kind: CHAN_KIND_REV_FWD,
                    ..
                } => {
                    if let Some(dst_addr) = local_dst {
                        if sub_id != control_chan_id
                            && streams.len() < MAX_FWD_CONNS
                            && !streams.iter().any(|s| s.chan_id == sub_id)
                        {
                            match TcpStream::connect_timeout(&dst_addr, Duration::from_secs(5)) {
                                Ok(local_conn) => {
                                    streams.push(RevSubStream::new(sub_id, local_conn));
                                }
                                Err(_) => {
                                    if send_rev_mux_frame(
                                        &mut ch,
                                        &Mote2Frame::ChanClose {
                                            chan_id: sub_id,
                                            code: 1,
                                        },
                                        &mut last_mote_tx,
                                    )
                                    .is_err()
                                    {
                                        tunnel_closed = true;
                                        break;
                                    }
                                }
                            }
                        } else if send_rev_mux_frame(
                            &mut ch,
                            &Mote2Frame::ChanClose {
                                chan_id: sub_id,
                                code: 1,
                            },
                            &mut last_mote_tx,
                        )
                        .is_err()
                        {
                            tunnel_closed = true;
                            break;
                        }
                    } else {
                        return Err(RtErr::Msg("unexpected ChanOpen on reverse forward server"));
                    }
                }
                Mote2Frame::ChanData {
                    chan_id: cid,
                    offset,
                    eof,
                    data,
                } => {
                    if cid == control_chan_id {
                        if offset == TUNNEL_KEEPALIVE_OFFSET && !eof && data.is_empty() {
                            // Encrypted keepalive heartbeat; liveness timestamp already updated.
                        } else if eof {
                            tunnel_closed = true;
                            break;
                        }
                    } else if let Some(st) = streams.iter_mut().find(|s| s.chan_id == cid) {
                        if !data.is_empty() {
                            let queued = st.tx_buf.len().saturating_sub(st.tx_off);
                            if queued.saturating_add(data.len()) > MAX_REV_STREAM_TX_BUF {
                                st.aborted = true;
                            } else {
                                st.tx_buf.extend_from_slice(&data);
                                let _ = st.flush_to_peer();
                            }
                        }
                        if eof {
                            st.mote_eof = true;
                            let _ = st.flush_to_peer();
                        }
                    }
                }
                Mote2Frame::ChanClose { chan_id: cid, code } => {
                    if cid == control_chan_id {
                        tunnel_closed = true;
                        break;
                    }
                    if let Some(st) = streams.iter_mut().find(|s| s.chan_id == cid) {
                        if code != 0 {
                            st.aborted = true;
                        } else {
                            st.mote_eof = true;
                            let _ = st.flush_to_peer();
                        }
                    }
                }
                _ => return Err(RtErr::Msg("unexpected reverse forward frame")),
            }
        }
        if tunnel_closed {
            break;
        }

        // Pump active sub-streams: flush queued writes and read peer -> Mote
        for st in &mut streams {
            if (st.has_pending_write() || (st.mote_eof && !st.shutdown_sent)) && st.flush_to_peer()
            {
                did_work = true;
            }
            if !st.aborted && !st.peer_eof {
                for _ in 0..4 {
                    match st.peer.read(&mut peer_rx) {
                        Ok(0) => {
                            st.peer_eof = true;
                            did_work = true;
                            if send_rev_mux_frame(
                                &mut ch,
                                &Mote2Frame::ChanData {
                                    chan_id: st.chan_id,
                                    offset: 0,
                                    eof: true,
                                    data: Vec::new(),
                                },
                                &mut last_mote_tx,
                            )
                            .is_err()
                            {
                                tunnel_closed = true;
                            }
                            break;
                        }
                        Ok(n) => {
                            did_work = true;
                            if send_rev_mux_frame(
                                &mut ch,
                                &Mote2Frame::ChanData {
                                    chan_id: st.chan_id,
                                    offset: 0,
                                    eof: false,
                                    data: peer_rx[..n].to_vec(),
                                },
                                &mut last_mote_tx,
                            )
                            .is_err()
                            {
                                tunnel_closed = true;
                                break;
                            }
                        }
                        Err(e) if is_would_block(&e) => break,
                        Err(_) => {
                            st.aborted = true;
                            break;
                        }
                    }
                }
                if tunnel_closed {
                    break;
                }
            }
        }
        if tunnel_closed {
            break;
        }

        // Notify peer and reap finished/aborted sub-streams
        for st in &mut streams {
            if st.is_done() && !st.close_sent {
                let code = u32::from(st.aborted);
                if send_rev_mux_frame(
                    &mut ch,
                    &Mote2Frame::ChanClose {
                        chan_id: st.chan_id,
                        code,
                    },
                    &mut last_mote_tx,
                )
                .is_err()
                {
                    tunnel_closed = true;
                    break;
                }
                st.close_sent = true;
                did_work = true;
            }
        }
        if tunnel_closed {
            break;
        }
        streams.retain(|st| !st.is_done());

        if !did_work && !tunnel_closed {
            wait_rev_mux(&ch.conn, listener.as_ref(), &streams);
        }
    }

    let _ = ch.conn.set_nonblocking(false);
    let _ = ch.send_frame(&Mote2Frame::ChanClose {
        chan_id: control_chan_id,
        code: 0,
    });
    let _ = ch.conn.flush();
    Ok(())
}

#[cold]
#[inline(never)]
fn serve_tcp_rev_fwd(
    mut ch: TcpV2Channel,
    chan_id: u64,
    target_host: &str,
    target_port: u16,
    rev: &mut SessionRevocationGuard<'_>,
    stop: Arc<AtomicBool>,
) -> Result<(), RtErr> {
    if rev.is_revoked() {
        let _ = ch.send_frame(&Mote2Frame::ChanClose {
            chan_id,
            code: 0x1000_006F,
        });
        let _ = ch.conn.flush();
        let _ = ch.conn.shutdown(Shutdown::Both);
        return Ok(());
    }
    let bind_addr = resolve_host_addr(target_host, target_port)?;
    let listener = TcpListener::bind(bind_addr).map_err(|e| RtErr::Io("reverse bind", e))?;
    let _ = listener.set_nonblocking(true);

    ch.send_frame(&Mote2Frame::ChanData {
        chan_id,
        offset: 0,
        eof: false,
        data: Vec::new(),
    })?;
    let _ = ch.conn.flush();
    run_rev_fwd_mux(ch, chan_id, Some(listener), None, Some(rev), stop)
}

#[cold]
#[inline(never)]
fn serve_tcp_bulk_cp_upload_resume(
    ch: &mut TcpV2Channel,
    chan_id: u64,
    dst_path: &Path,
    max_cp_bytes: u64,
    rev: Option<&mut SessionRevocationGuard<'_>>,
) -> Result<(), RtErr> {
    if fs::symlink_metadata(dst_path)
        .map(|m| m.is_dir())
        .unwrap_or(false)
    {
        return Err(RtErr::Msg("cp destination is a directory"));
    }
    let part_path = cp_part_path(dst_path);
    let mut file = open_or_create_part_file_0600(&part_path)?;
    let existing_len = file
        .metadata()
        .map_err(|e| RtErr::Io("stat part file", e))?
        .len();
    if existing_len > max_cp_bytes {
        return Err(RtErr::Msg("cp exceeds size limit"));
    }
    file.seek(SeekFrom::Start(0))
        .map_err(|e| RtErr::Io("seek part file", e))?;
    let (hasher, prefix_sha) = if existing_len > 0 {
        hash_prefix_exact(&mut file, existing_len)?
    } else {
        (Sha256::new(), [0u8; 32])
    };
    ch.send_frame(&Mote2Frame::ChanData {
        chan_id,
        offset: existing_len,
        eof: false,
        data: if existing_len > 0 {
            prefix_sha.to_vec()
        } else {
            Vec::new()
        },
    })?;
    let _ = ch.conn.flush();

    file.seek(SeekFrom::Start(existing_len))
        .map_err(|e| RtErr::Io("seek part file", e))?;
    let (total, digest) = recv_cp_writer_from(
        ch,
        &mut file,
        chan_id,
        existing_len,
        hasher,
        max_cp_bytes,
        true,
        None,
        rev,
    )?;
    file.sync_all().map_err(|e| RtErr::Io("cp sync", e))?;
    drop(file);
    fs::rename(&part_path, dst_path).map_err(|e| RtErr::Io("cp rename", e))?;
    ch.send_frame(&Mote2Frame::ChanData {
        chan_id,
        offset: total,
        eof: true,
        data: digest.to_vec(),
    })?;
    let _ = ch.conn.flush();
    Ok(())
}

#[cold]
#[inline(never)]
fn serve_tcp_bulk_cp_download_resume(
    ch: &mut TcpV2Channel,
    chan_id: u64,
    src_path: &Path,
    max_cp_bytes: u64,
    rev: Option<&mut SessionRevocationGuard<'_>>,
) -> Result<(), RtErr> {
    let meta = fs::metadata(src_path).map_err(|e| RtErr::Io("cp stat", e))?;
    if !meta.is_file() {
        return Err(RtErr::Msg("cp source is not a regular file"));
    }
    if meta.len() > max_cp_bytes {
        return Err(RtErr::Msg("cp exceeds size limit"));
    }
    let Some(probe) = ch.recv_frame()? else {
        return Err(RtErr::Msg("unexpected EOF waiting for resume probe"));
    };
    let (req_offset, req_prefix_sha) = match probe {
        Mote2Frame::ChanData {
            chan_id: cid,
            offset,
            eof: false,
            data,
        } if cid == chan_id => (offset, data),
        _ => return Err(RtErr::Msg("invalid cp download resume probe")),
    };
    if req_offset > meta.len() {
        return Err(RtErr::Msg("resume offset exceeds remote file size"));
    }
    let mut file = File::open(src_path).map_err(|e| RtErr::Io("cp open", e))?;
    let hasher = if req_offset > 0 {
        if req_prefix_sha.len() != 32 {
            return Err(RtErr::Msg("invalid resume prefix SHA-256 length"));
        }
        let mut expected = [0u8; 32];
        expected.copy_from_slice(&req_prefix_sha);
        let (h, remote_prefix) = hash_prefix_exact(&mut file, req_offset)?;
        if !ct_eq_32(&remote_prefix, &expected) {
            return Err(RtErr::Msg("resume prefix SHA-256 mismatch"));
        }
        h
    } else {
        Sha256::new()
    };
    send_cp_reader_from(
        ch,
        &mut file,
        chan_id,
        req_offset,
        hasher,
        max_cp_bytes,
        true,
        rev,
    )?;
    Ok(())
}

#[cold]
#[inline(never)]
fn send_cp_error_close(ch: &mut TcpV2Channel, chan_id: u64, code: u32) {
    let _ = ch.send_frame(&Mote2Frame::ChanClose { chan_id, code });
    let _ = ch.conn.flush();
    // Graceful half-close + brief drain prevents TCP RST (especially on Windows)
    // from discarding the buffered ChanClose error frame while the client is writing.
    let _ = ch.conn.shutdown(std::net::Shutdown::Write);
    let _ = ch.conn.set_read_timeout(Some(Duration::from_millis(50)));
    let mut drain = [0u8; 4096];
    for _ in 0..8 {
        match ch.conn.read(&mut drain) {
            Ok(0) | Err(_) => break,
            Ok(_) => continue,
        }
    }
}

#[cold]
#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn serve_tcp_bulk_cp_brokered(
    mut ch: TcpV2Channel,
    chan_id: u64,
    path_str: &str,
    mode: u16,
    max_cp_bytes: u64,
    broker: &ExecBrokerClient,
    target_user: &str,
    aud: &ClientAudit<'_>,
    rev: &mut SessionRevocationGuard<'_>,
) -> Result<(), RtErr> {
    if rev.is_revoked() {
        return Err(RtErr::Msg("session revoked"));
    }
    let mut ipc = match broker.open_cp_session(target_user, mode, path_str, max_cp_bytes) {
        Ok(s) => s,
        Err((code, msg)) => {
            if is_user_denied_err(&msg) {
                aud.rec("user_denied", &msg);
            }
            send_cp_error_close(&mut ch, chan_id, code);
            return Err(RtErr::Owned(msg));
        }
    };
    let mut det = String::with_capacity(20 + target_user.len() + path_str.len());
    det.push_str("mode=");
    push_u64_str(&mut det, mode as u64);
    det.push_str(":user=");
    det.push_str(target_user);
    det.push(':');
    det.push_str(path_str);
    aud.rec("bulk_cp", &det);

    let res: Result<(), (Option<u32>, RtErr)> = match mode {
        CP_MODE_UPLOAD | CP_MODE_UPLOAD_DIR => (|| {
            let mut hasher = Sha256::new();
            let mut total = 0u64;
            let worker_sha: [u8; 32];
            loop {
                if rev.is_revoked() {
                    ipc.send_abort();
                    return Err((None, RtErr::Msg("session revoked")));
                }
                let Some(frame) = ch.recv_frame().map_err(|e| {
                    ipc.send_abort();
                    (None, e)
                })?
                else {
                    ipc.send_abort();
                    return Err((None, RtErr::Msg("unexpected EOF during cp transfer")));
                };
                match frame {
                    Mote2Frame::ChanClose { chan_id: cid, code }
                        if cid == chan_id && code != 0 =>
                    {
                        ipc.send_abort();
                        return Err((None, cp_code_to_err(code)));
                    }
                    Mote2Frame::ChanData {
                        chan_id: cid,
                        offset,
                        eof,
                        data,
                    } if cid == chan_id => {
                        if offset != total {
                            ipc.send_abort();
                            return Err((None, RtErr::Msg("cp offset mismatch")));
                        }
                        let next_total = total.checked_add(data.len() as u64).ok_or_else(|| {
                            ipc.send_abort();
                            (Some(CP_ERR_TOO_LARGE), RtErr::Msg("cp exceeds size limit"))
                        })?;
                        if next_total > max_cp_bytes {
                            ipc.send_abort();
                            return Err((
                                Some(CP_ERR_TOO_LARGE),
                                RtErr::Msg("cp exceeds size limit"),
                            ));
                        }
                        if !data.is_empty() {
                            hasher.update(&data);
                            ipc.write_frame(CP_IPC_DATA, &data)
                                .map_err(|(c, m)| (Some(c), RtErr::Owned(m)))?;
                            total = next_total;
                        }
                        if eof {
                            worker_sha = hasher.finalize().into();
                            ipc.write_frame(CP_IPC_EOF, &worker_sha)
                                .map_err(|(c, m)| (Some(c), RtErr::Owned(m)))?;
                            ipc.flush().map_err(|(c, m)| (Some(c), RtErr::Owned(m)))?;
                            break;
                        }
                    }
                    _ => {
                        ipc.send_abort();
                        return Err((None, RtErr::Msg("unexpected frame during cp transfer")));
                    }
                }
            }
            let (tag, pl) = ipc
                .read_frame()
                .map_err(|(c, m)| (Some(c), RtErr::Owned(m)))?;
            if tag != CP_IPC_OK || pl.len() != 40 {
                return Err((Some(CP_ERR_IO), RtErr::Msg("invalid MPC1 upload receipt")));
            }
            let ipc_total = u64::from_le_bytes(pl[0..8].try_into().unwrap());
            let ipc_sha: [u8; 32] = pl[8..40].try_into().unwrap();
            if ipc_total != total || !ct_eq_32(&ipc_sha, &worker_sha) {
                return Err((
                    Some(CP_ERR_IO),
                    RtErr::Msg("SHA-256 mismatch on brokered cp upload"),
                ));
            }
            ch.send_frame(&Mote2Frame::ChanData {
                chan_id,
                offset: total,
                eof: true,
                data: ipc_sha.to_vec(),
            })
            .map_err(|e| (None, e))?;
            let _ = ch.conn.flush();
            Ok(())
        })(),
        CP_MODE_DOWNLOAD | CP_MODE_DOWNLOAD_DIR => (|| {
            let mut hasher = Sha256::new();
            let mut total = 0u64;
            loop {
                if rev.is_revoked() {
                    ipc.send_abort();
                    return Err((None, RtErr::Msg("session revoked")));
                }
                let (tag, pl) = ipc
                    .read_frame()
                    .map_err(|(c, m)| (Some(c), RtErr::Owned(m)))?;
                match tag {
                    CP_IPC_DATA => {
                        let next_total = total.checked_add(pl.len() as u64).ok_or_else(|| {
                            ipc.send_abort();
                            (Some(CP_ERR_TOO_LARGE), RtErr::Msg("cp exceeds size limit"))
                        })?;
                        if next_total > max_cp_bytes {
                            ipc.send_abort();
                            return Err((
                                Some(CP_ERR_TOO_LARGE),
                                RtErr::Msg("cp exceeds size limit"),
                            ));
                        }
                        if !pl.is_empty() {
                            hasher.update(&pl);
                            ch.send_frame(&Mote2Frame::ChanData {
                                chan_id,
                                offset: total,
                                eof: false,
                                data: pl,
                            })
                            .map_err(|e| {
                                ipc.send_abort();
                                (None, e)
                            })?;
                            total = next_total;
                        }
                    }
                    CP_IPC_OK if pl.len() == 40 => {
                        let ipc_total = u64::from_le_bytes(pl[0..8].try_into().unwrap());
                        let ipc_sha: [u8; 32] = pl[8..40].try_into().unwrap();
                        let local_sha: [u8; 32] = hasher.finalize().into();
                        if ipc_total != total || !ct_eq_32(&local_sha, &ipc_sha) {
                            return Err((
                                Some(CP_ERR_IO),
                                RtErr::Msg("SHA-256 mismatch on brokered cp download"),
                            ));
                        }
                        ch.send_frame(&Mote2Frame::ChanData {
                            chan_id,
                            offset: total,
                            eof: true,
                            data: ipc_sha.to_vec(),
                        })
                        .map_err(|e| (None, e))?;
                        let _ = ch.conn.flush();
                        return Ok(());
                    }
                    _ => {
                        ipc.send_abort();
                        return Err((
                            Some(CP_ERR_IO),
                            RtErr::Msg("unexpected MPC1 frame during cp download"),
                        ));
                    }
                }
            }
        })(),
        CP_MODE_UPLOAD_RESUME => (|| {
            let (tag, info_pl) = ipc
                .read_frame()
                .map_err(|(c, m)| (Some(c), RtErr::Owned(m)))?;
            if tag != CP_IPC_RESUME_INFO || info_pl.len() < 8 {
                return Err((Some(CP_ERR_IO), RtErr::Msg("invalid MPC1 resume info")));
            }
            let existing_len = u64::from_le_bytes(info_pl[0..8].try_into().unwrap());
            let prefix_sha = &info_pl[8..];
            if existing_len > max_cp_bytes {
                ipc.send_abort();
                return Err((Some(CP_ERR_TOO_LARGE), RtErr::Msg("cp exceeds size limit")));
            }
            if (existing_len == 0 && !prefix_sha.is_empty())
                || (existing_len > 0 && prefix_sha.len() != 32)
            {
                ipc.send_abort();
                return Err((
                    Some(CP_ERR_RESUME_MISMATCH),
                    RtErr::Msg("invalid MPC1 resume prefix SHA-256"),
                ));
            }
            ch.send_frame(&Mote2Frame::ChanData {
                chan_id,
                offset: existing_len,
                eof: false,
                data: prefix_sha.to_vec(),
            })
            .map_err(|e| {
                ipc.send_abort();
                (None, e)
            })?;
            let _ = ch.conn.flush();

            let mut total = existing_len;
            loop {
                if rev.is_revoked() {
                    ipc.send_abort();
                    return Err((None, RtErr::Msg("session revoked")));
                }
                let Some(frame) = ch.recv_frame().map_err(|e| {
                    ipc.send_abort();
                    (None, e)
                })?
                else {
                    ipc.send_abort();
                    return Err((None, RtErr::Msg("unexpected EOF during cp transfer")));
                };
                match frame {
                    Mote2Frame::ChanClose { chan_id: cid, code }
                        if cid == chan_id && code != 0 =>
                    {
                        ipc.send_abort();
                        return Err((None, cp_code_to_err(code)));
                    }
                    Mote2Frame::ChanData {
                        chan_id: cid,
                        offset,
                        eof,
                        data,
                    } if cid == chan_id => {
                        if offset != total {
                            ipc.send_abort();
                            return Err((None, RtErr::Msg("cp offset mismatch")));
                        }
                        if eof {
                            if data.len() != 32 {
                                ipc.send_abort();
                                return Err((
                                    Some(CP_ERR_RESUME_MISMATCH),
                                    RtErr::Msg("invalid SHA-256 trailer"),
                                ));
                            }
                            ipc.write_frame(CP_IPC_EOF, &data)
                                .map_err(|(c, m)| (Some(c), RtErr::Owned(m)))?;
                            ipc.flush().map_err(|(c, m)| (Some(c), RtErr::Owned(m)))?;
                            break;
                        }
                        let next_total = total.checked_add(data.len() as u64).ok_or_else(|| {
                            ipc.send_abort();
                            (Some(CP_ERR_TOO_LARGE), RtErr::Msg("cp exceeds size limit"))
                        })?;
                        if next_total > max_cp_bytes {
                            ipc.send_abort();
                            return Err((
                                Some(CP_ERR_TOO_LARGE),
                                RtErr::Msg("cp exceeds size limit"),
                            ));
                        }
                        if !data.is_empty() {
                            ipc.write_frame(CP_IPC_DATA, &data)
                                .map_err(|(c, m)| (Some(c), RtErr::Owned(m)))?;
                            total = next_total;
                        }
                    }
                    _ => {
                        ipc.send_abort();
                        return Err((None, RtErr::Msg("unexpected frame during cp transfer")));
                    }
                }
            }
            let (tag, pl) = ipc
                .read_frame()
                .map_err(|(c, m)| (Some(c), RtErr::Owned(m)))?;
            if tag != CP_IPC_OK || pl.len() != 40 {
                return Err((Some(CP_ERR_IO), RtErr::Msg("invalid MPC1 resume receipt")));
            }
            let ipc_total = u64::from_le_bytes(pl[0..8].try_into().unwrap());
            let ipc_sha: [u8; 32] = pl[8..40].try_into().unwrap();
            if ipc_total != total {
                return Err((
                    Some(CP_ERR_IO),
                    RtErr::Msg("length mismatch on brokered cp resume upload"),
                ));
            }
            ch.send_frame(&Mote2Frame::ChanData {
                chan_id,
                offset: total,
                eof: true,
                data: ipc_sha.to_vec(),
            })
            .map_err(|e| (None, e))?;
            let _ = ch.conn.flush();
            Ok(())
        })(),
        CP_MODE_DOWNLOAD_RESUME => (|| {
            let Some(probe) = ch.recv_frame().map_err(|e| {
                ipc.send_abort();
                (None, e)
            })?
            else {
                ipc.send_abort();
                return Err((None, RtErr::Msg("unexpected EOF waiting for resume probe")));
            };
            let (req_offset, req_prefix_sha) = match probe {
                Mote2Frame::ChanData {
                    chan_id: cid,
                    offset,
                    eof: false,
                    data,
                } if cid == chan_id => (offset, data),
                _ => {
                    ipc.send_abort();
                    return Err((None, RtErr::Msg("invalid cp download resume probe")));
                }
            };
            if req_offset > max_cp_bytes {
                ipc.send_abort();
                return Err((Some(CP_ERR_TOO_LARGE), RtErr::Msg("cp exceeds size limit")));
            }
            if req_offset > 0 && req_prefix_sha.len() != 32 {
                ipc.send_abort();
                return Err((
                    Some(CP_ERR_RESUME_MISMATCH),
                    RtErr::Msg("invalid resume prefix SHA-256 length"),
                ));
            }
            let mut info_pl = Vec::with_capacity(8 + req_prefix_sha.len());
            info_pl.extend_from_slice(&req_offset.to_le_bytes());
            if req_offset > 0 {
                info_pl.extend_from_slice(&req_prefix_sha);
            }
            ipc.write_frame(CP_IPC_RESUME_INFO, &info_pl)
                .map_err(|(c, m)| (Some(c), RtErr::Owned(m)))?;
            ipc.flush().map_err(|(c, m)| (Some(c), RtErr::Owned(m)))?;

            let mut total = req_offset;
            loop {
                if rev.is_revoked() {
                    ipc.send_abort();
                    return Err((None, RtErr::Msg("session revoked")));
                }
                let (tag, pl) = ipc
                    .read_frame()
                    .map_err(|(c, m)| (Some(c), RtErr::Owned(m)))?;
                match tag {
                    CP_IPC_DATA => {
                        let next_total = total.checked_add(pl.len() as u64).ok_or_else(|| {
                            ipc.send_abort();
                            (Some(CP_ERR_TOO_LARGE), RtErr::Msg("cp exceeds size limit"))
                        })?;
                        if next_total > max_cp_bytes {
                            ipc.send_abort();
                            return Err((
                                Some(CP_ERR_TOO_LARGE),
                                RtErr::Msg("cp exceeds size limit"),
                            ));
                        }
                        if !pl.is_empty() {
                            ch.send_frame(&Mote2Frame::ChanData {
                                chan_id,
                                offset: total,
                                eof: false,
                                data: pl,
                            })
                            .map_err(|e| {
                                ipc.send_abort();
                                (None, e)
                            })?;
                            total = next_total;
                        }
                    }
                    CP_IPC_OK if pl.len() == 40 => {
                        let ipc_total = u64::from_le_bytes(pl[0..8].try_into().unwrap());
                        let ipc_sha: [u8; 32] = pl[8..40].try_into().unwrap();
                        if ipc_total != total {
                            return Err((
                                Some(CP_ERR_IO),
                                RtErr::Msg("length mismatch on brokered cp resume download"),
                            ));
                        }
                        ch.send_frame(&Mote2Frame::ChanData {
                            chan_id,
                            offset: total,
                            eof: true,
                            data: ipc_sha.to_vec(),
                        })
                        .map_err(|e| (None, e))?;
                        let _ = ch.conn.flush();
                        return Ok(());
                    }
                    _ => {
                        ipc.send_abort();
                        return Err((
                            Some(CP_ERR_IO),
                            RtErr::Msg("unexpected MPC1 frame during cp resume download"),
                        ));
                    }
                }
            }
        })(),
        _ => Err((Some(CP_ERR_IO), RtErr::Msg("invalid cp mode"))),
    };

    if let Err((code_opt, e)) = res {
        if let Some(code) = code_opt.or_else(|| cp_err_to_code(&e)) {
            send_cp_error_close(&mut ch, chan_id, code);
        }
        return Err(e);
    }
    Ok(())
}

#[cold]
#[inline(never)]
fn serve_tcp_bulk_cp(
    mut ch: TcpV2Channel,
    chan_id: u64,
    path: &Path,
    mode: u16,
    max_cp_bytes: u64,
    rev: &mut SessionRevocationGuard<'_>,
) -> Result<(), RtErr> {
    if rev.is_revoked() {
        return Err(RtErr::Msg("session revoked"));
    }
    let res: Result<(), RtErr> = if mode == CP_MODE_UPLOAD {
        recv_cp_to_file(&mut ch, path, chan_id, max_cp_bytes, false, Some(rev)).and_then(
            |(total, digest)| {
                ch.send_frame(&Mote2Frame::ChanData {
                    chan_id,
                    offset: total,
                    eof: true,
                    data: digest.to_vec(),
                })?;
                let _ = ch.conn.flush();
                Ok(())
            },
        )
    } else if mode == CP_MODE_DOWNLOAD {
        send_cp_from_file(&mut ch, path, chan_id, max_cp_bytes, true, Some(rev)).map(|_| ())
    } else if mode == CP_MODE_UPLOAD_DIR {
        check_unpack_dst_dir(path).and_then(|()| {
            let mut reader = CpChannelReader::new(&mut ch, chan_id, max_cp_bytes, false, Some(rev));
            let unpack_res = unpack_dir_stream_inner(&mut reader, path, max_cp_bytes);
            if let Some(ch_err) = reader.take_err() {
                return Err(ch_err);
            }
            unpack_res?;
            let (total, digest) = reader.finish()?;
            ch.send_frame(&Mote2Frame::ChanData {
                chan_id,
                offset: total,
                eof: true,
                data: digest.to_vec(),
            })?;
            let _ = ch.conn.flush();
            Ok(())
        })
    } else if mode == CP_MODE_DOWNLOAD_DIR {
        let mut writer = CpChannelWriter::new(&mut ch, chan_id, max_cp_bytes, Some(rev));
        let pack_res = pack_dir_stream_inner(path, &mut writer, max_cp_bytes);
        if let Some(ch_err) = writer.take_err() {
            Err(ch_err)
        } else {
            match pack_res {
                Ok(_) => writer.finish(true).map(|_| ()),
                Err(e) => Err(e),
            }
        }
    } else if mode == CP_MODE_UPLOAD_RESUME {
        serve_tcp_bulk_cp_upload_resume(&mut ch, chan_id, path, max_cp_bytes, Some(rev))
    } else if mode == CP_MODE_DOWNLOAD_RESUME {
        serve_tcp_bulk_cp_download_resume(&mut ch, chan_id, path, max_cp_bytes, Some(rev))
    } else {
        Err(RtErr::Msg("invalid cp mode"))
    };
    if let Err(e) = res {
        if let Some(code) = cp_err_to_code(&e) {
            send_cp_error_close(&mut ch, chan_id, code);
        }
        return Err(e);
    }
    Ok(())
}

#[cold]
#[inline(never)]
fn deny_chan_policy(
    ch: &mut TcpV2Channel,
    chan_id: u64,
    aud: &ClientAudit<'_>,
    detail: &str,
) -> RtErr {
    aud.rec("policy_denied", detail);
    let _ = ch.send_frame(&Mote2Frame::ChanClose {
        chan_id,
        code: POLICY_DENIED_CHAN_CODE,
    });
    let _ = ch.conn.flush();
    let _ = ch.conn.shutdown(Shutdown::Write);
    let _ = ch.conn.set_read_timeout(Some(Duration::from_millis(50)));
    let mut drain = [0u8; 4096];
    for _ in 0..8 {
        match ch.conn.read(&mut drain) {
            Ok(0) | Err(_) => break,
            Ok(_) => continue,
        }
    }
    RtErr::V2(Mote2CryptoError::CapabilityDenied)
}

#[cold]
#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn handle_tcp_client(
    conn: TcpStream,
    host_signer: HostSigner,
    auth_store: SharedAuthStore,
    authorized_clients: Vec<[u8; 32]>,
    authorized_sk_clients: Vec<SkAuthorizedKey>,
    key_users: Vec<KeyUserBinding>,
    key_policies: Vec<KeyPolicyBinding>,
    trusted_cas: Vec<[u8; 32]>,
    auth_snapshot_epoch: u64,
    audit_log: Option<Arc<PersistentAuditLog>>,
    collab: SharedCollabHub,
    strict_worker_sandbox: bool,
    allow_root_users: bool,
    max_cp_bytes: u64,
    exec_broker: Option<ExecBrokerClient>,
    shell: String,
    detached: SharedDetached,
    accept_stop: Arc<AtomicBool>,
    session_stop: Arc<AtomicBool>,
) -> Result<(), RtErr> {
    let hs_signer = host_signer.clone_signer();

    let Some((link, confirm_mac, mut ch)) = accept_pq_tcp_handshake(
        conn,
        hs_signer,
        authorized_clients,
        authorized_sk_clients,
        key_users,
        key_policies,
        trusted_cas,
        Some(&auth_store),
        Some(&accept_stop),
    )?
    else {
        return Ok(());
    };
    let cid = ch.keys.cid;
    let actor = hex_encode(&link.client_pub[..8]);
    let aud = ClientAudit {
        log: &audit_log,
        signer: &host_signer,
        cid,
        actor: &actor,
    };
    let mut rev = SessionRevocationGuard::new(
        &auth_store,
        &link.auth_identity,
        auth_snapshot_epoch,
        &audit_log,
        &host_signer,
        cid,
        &actor,
        "tcp_session".to_owned(),
    );
    if rev.is_revoked() {
        let _ = ch.conn.shutdown(Shutdown::Both);
        return Ok(());
    }

    let Some(first_pkt) = ch.recv_raw_pkt()? else {
        return Ok(());
    };
    if rev.is_revoked() {
        let _ = ch.conn.shutdown(Shutdown::Both);
        return Ok(());
    }
    let (first_ep, first_num, first_plain) = ch.open_raw_payload(&first_pkt)?;
    if first_plain.is_empty() {
        return Err(RtErr::Msg("empty first frame"));
    }

    // Tag < 0x20 => Interactive PTY state-sync fallback over TCP
    if first_plain[0] < 0x20 {
        if (link.granted_caps & CAP_PTY) == 0 {
            if link.key_policy.no_pty {
                return Err(deny_chan_policy(&mut ch, 0, &aud, "no-pty"));
            }
            if link.key_policy.command.is_some() {
                return Err(deny_chan_policy(&mut ch, 0, &aud, "command-restricted"));
            }
            return Err(RtErr::V2(Mote2CryptoError::CapabilityDenied));
        }
        if strict_worker_sandbox && exec_broker.is_none() {
            let _ = ch.send_frame(&Mote2Frame::ChanClose {
                chan_id: 0,
                code: 0x1000_007E,
            });
            let _ = ch.conn.flush();
            let _ = ch.conn.shutdown(std::net::Shutdown::Write);
            return Err(deny_privsep_pty(&aud, &link.session_name));
        }
        let mut rdet = String::with_capacity(8 + link.session_name.len());
        rdet.push_str("tcp_pty:");
        rdet.push_str(&link.session_name);
        rev.set_detail(rdet);
        rev.set_required_cap(CAP_PTY);
        if rev.is_revoked() {
            let _ = ch.conn.shutdown(Shutdown::Both);
            return Ok(());
        }
        let res = run_tcp_interactive_pty(
            ch,
            link.client_pub,
            *confirm_mac,
            link.granted_caps,
            link.session_name.clone(),
            link.target_user,
            allow_root_users,
            shell,
            strict_worker_sandbox,
            exec_broker,
            detached,
            collab,
            (first_ep, first_num, first_pkt.len(), first_plain),
            &aud,
            &mut rev,
            session_stop,
        );
        if let Err(e) = res {
            let msg = fmt_rt_err(e);
            if is_user_denied_err(&msg) {
                aud.rec("user_denied", &msg);
            }
            return Err(RtErr::Owned(msg));
        }
        return Ok(());
    }

    match decode_mote2_frame(&first_plain)? {
        Mote2Frame::ExecReq { req_id, command } => {
            if let Err(e) = authorize_capability(
                link.granted_caps,
                CAP_EXEC,
                &link.allowed_cmd_prefix,
                &command,
            ) {
                if link.key_policy.command.is_some() {
                    let mut pdet = String::with_capacity(8 + command.len());
                    pdet.push_str("command:");
                    pdet.push_str(&command);
                    aud.rec("policy_denied", &pdet);
                } else {
                    aud.rec("exec_denied", &command);
                }
                return Err(e.into());
            }
            let mut rdet = String::with_capacity(5 + command.len());
            rdet.push_str("exec:");
            rdet.push_str(&command);
            rev.set_detail(rdet);
            rev.set_required_cap(CAP_EXEC);
            rev.set_exec_command(command.clone());
            if rev.is_revoked() {
                let _ = ch.conn.shutdown(Shutdown::Both);
                return Ok(());
            }
            let restricted = !link.allowed_cmd_prefix.is_empty();
            let stdout_b = match serve_tcp_exec_req_with_broker(
                &mut ch,
                req_id,
                &command,
                restricted,
                exec_broker.as_ref(),
                link.target_user.as_deref(),
                allow_root_users,
                || aud.rec("exec", &command),
                Some(&mut rev),
            ) {
                Ok(out) => out,
                Err(e) => {
                    let msg = fmt_rt_err(e);
                    if is_user_denied_err(&msg) {
                        aud.rec("user_denied", &msg);
                    }
                    return Err(RtErr::Owned(msg));
                }
            };
            if stdout_b.len() >= BLOB_AUTO_THRESHOLD {
                let _ = record_output_blob(
                    &collab,
                    Some(&link.session_name),
                    link.client_pub,
                    &stdout_b,
                    &command,
                );
            }
            Ok(())
        }
        Mote2Frame::ChanOpen {
            chan_id,
            kind: CHAN_KIND_COLLAB_ATTACH,
            target_host,
            target_port,
        } => {
            let mut rdet = String::with_capacity(7 + target_host.len());
            rdet.push_str("collab:");
            rdet.push_str(&target_host);
            rev.set_detail(rdet);
            serve_collab_channel(
                ch,
                chan_id,
                &target_host,
                target_port,
                link.client_pub,
                link.granted_caps,
                link.used_cert,
                link.cert_valid_before_s,
                &host_signer,
                audit_log.as_ref(),
                &collab,
                &mut rev,
                session_stop,
            )
        }
        Mote2Frame::ChanOpen {
            chan_id,
            kind: CHAN_KIND_TCP_FWD,
            target_host,
            target_port,
        } => {
            if (link.granted_caps & CAP_PORT_FWD) == 0 {
                if link.key_policy.no_port_forwarding {
                    return Err(deny_chan_policy(&mut ch, chan_id, &aud, "no-port-forwarding"));
                }
                return Err(RtErr::V2(Mote2CryptoError::CapabilityDenied));
            }
            if target_port == 0 {
                return Err(RtErr::Msg("invalid forward target port 0"));
            }
            validate_fwd_host(&target_host)?;
            let det = fmt_host_port_plain(&target_host, target_port);
            if !link
                .key_policy
                .allows_forward_target(&target_host, target_port)
            {
                let mut pdet = String::with_capacity(11 + det.len());
                pdet.push_str("permitopen:");
                pdet.push_str(&det);
                return Err(deny_chan_policy(&mut ch, chan_id, &aud, &pdet));
            }
            let mut rdet = String::with_capacity(8 + det.len());
            rdet.push_str("tcp_fwd:");
            rdet.push_str(&det);
            rev.set_detail(rdet);
            rev.set_required_cap(CAP_PORT_FWD);
            rev.set_fwd_target(target_host.clone(), target_port);
            if rev.is_revoked() {
                let _ = ch.send_frame(&Mote2Frame::ChanClose {
                    chan_id,
                    code: 0x1000_006F,
                });
                let _ = ch.conn.flush();
                let _ = ch.conn.shutdown(Shutdown::Both);
                return Ok(());
            }
            aud.rec("tcp_fwd", &det);
            let dst_addr = resolve_host_addr(&target_host, target_port)?;
            let dst = TcpStream::connect_timeout(&dst_addr, Duration::from_secs(10))
                .map_err(|e| RtErr::Io("connect forward target", e))?;
            relay_encrypted_peer(ch, RelayPeer::Tcp(dst), chan_id, session_stop, Some(&mut rev))
        }
        Mote2Frame::ChanOpen {
            chan_id,
            kind: CHAN_KIND_UNIX_FWD,
            target_host,
            target_port: _,
        } => {
            if (link.granted_caps & CAP_PORT_FWD) == 0 {
                if link.key_policy.no_port_forwarding {
                    return Err(deny_chan_policy(&mut ch, chan_id, &aud, "no-port-forwarding"));
                }
                return Err(RtErr::V2(Mote2CryptoError::CapabilityDenied));
            }
            validate_unix_sock_path(&target_host)?;
            if !link.key_policy.permit_open.is_empty() {
                let mut pdet = String::with_capacity(16 + target_host.len());
                pdet.push_str("permitopen:unix:");
                pdet.push_str(&target_host);
                return Err(deny_chan_policy(&mut ch, chan_id, &aud, &pdet));
            }
            let mut rdet = String::with_capacity(9 + target_host.len());
            rdet.push_str("unix_fwd:");
            rdet.push_str(&target_host);
            rev.set_detail(rdet);
            rev.set_required_cap(CAP_PORT_FWD);
            rev.set_is_unix_fwd();
            if rev.is_revoked() {
                let _ = ch.send_frame(&Mote2Frame::ChanClose {
                    chan_id,
                    code: 0x1000_006F,
                });
                let _ = ch.conn.flush();
                let _ = ch.conn.shutdown(Shutdown::Both);
                return Ok(());
            }
            #[cfg(unix)]
            {
                if let Err(msg) = crate::pty_sys::validate_root_exec_target(
                    unsafe { libc::geteuid() },
                    link.target_user.as_deref(),
                    allow_root_users,
                ) {
                    aud.rec("user_denied", msg);
                    let _ = ch.send_frame(&Mote2Frame::ChanClose {
                        chan_id,
                        code: POLICY_DENIED_CHAN_CODE,
                    });
                    let _ = ch.conn.flush();
                    let _ = ch.conn.shutdown(Shutdown::Write);
                    return Err(RtErr::Msg(msg));
                }
                if let Some(ref u) = link.target_user {
                    if let Err(e) = validate_in_process_target_user(u, allow_root_users) {
                        let msg = e.to_string();
                        aud.rec("user_denied", &msg);
                        let _ = ch.send_frame(&Mote2Frame::ChanClose {
                            chan_id,
                            code: POLICY_DENIED_CHAN_CODE,
                        });
                        let _ = ch.conn.flush();
                        let _ = ch.conn.shutdown(Shutdown::Write);
                        return Err(RtErr::Owned(msg));
                    }
                }
            }
            aud.rec("unix_fwd", &target_host);
            #[cfg(unix)]
            {
                let dst = std::os::unix::net::UnixStream::connect(target_host.as_str())
                    .map_err(|e| RtErr::Io("connect unix forward target", e))?;
                relay_encrypted_peer(
                    ch,
                    RelayPeer::Unix(dst),
                    chan_id,
                    session_stop,
                    Some(&mut rev),
                )
            }
            #[cfg(not(unix))]
            {
                let _ = (chan_id, target_host);
                Err(RtErr::Msg("Unix domain socket forwarding requires Unix"))
            }
        }
        Mote2Frame::ChanOpen {
            chan_id,
            kind: CHAN_KIND_RAW_PTY,
            target_host,
            target_port: _,
        } => {
            if (link.granted_caps & CAP_PTY) == 0 {
                if link.key_policy.no_pty {
                    return Err(deny_chan_policy(&mut ch, chan_id, &aud, "no-pty"));
                }
                if link.key_policy.command.is_some() {
                    return Err(deny_chan_policy(&mut ch, chan_id, &aud, "command-restricted"));
                }
                return Err(RtErr::V2(Mote2CryptoError::CapabilityDenied));
            }
            if strict_worker_sandbox && exec_broker.is_none() {
                let _ = ch.send_frame(&Mote2Frame::ChanClose {
                    chan_id,
                    code: 0x1000_007E,
                });
                let _ = ch.conn.flush();
                let _ = ch.conn.shutdown(std::net::Shutdown::Write);
                return Err(deny_privsep_pty(&aud, &target_host));
            }
            let mut rdet = String::with_capacity(8 + target_host.len());
            rdet.push_str("raw_pty:");
            rdet.push_str(&target_host);
            rev.set_detail(rdet);
            rev.set_required_cap(CAP_PTY);
            if rev.is_revoked() {
                let _ = ch.send_frame(&Mote2Frame::ChanClose {
                    chan_id,
                    code: 0x1000_006F,
                });
                let _ = ch.conn.flush();
                let _ = ch.conn.shutdown(Shutdown::Both);
                return Ok(());
            }
            let res = serve_raw_pty_channel(
                ch,
                chan_id,
                &target_host,
                &shell,
                strict_worker_sandbox,
                exec_broker.as_ref(),
                link.target_user.as_deref(),
                allow_root_users,
                || aud.rec("raw_pty_open", &target_host),
                Some(&mut rev),
                session_stop,
            );
            if let Err(e) = res {
                let msg = fmt_rt_err(e);
                if is_user_denied_err(&msg) {
                    aud.rec("user_denied", &msg);
                }
                return Err(RtErr::Owned(msg));
            }
            Ok(())
        }
        Mote2Frame::ChanOpen {
            chan_id,
            kind: CHAN_KIND_REV_FWD,
            target_host,
            target_port,
        } => {
            if (link.granted_caps & CAP_PORT_FWD) == 0 {
                if link.key_policy.no_port_forwarding {
                    return Err(deny_chan_policy(&mut ch, chan_id, &aud, "no-port-forwarding"));
                }
                return Err(RtErr::V2(Mote2CryptoError::CapabilityDenied));
            }
            if target_port == 0 {
                return Err(RtErr::Msg("invalid port 0"));
            }
            #[cfg(unix)]
            if let Err(msg) = crate::pty_sys::validate_rev_fwd_port_policy(
                unsafe { libc::geteuid() },
                target_port,
                link.target_user.as_deref(),
                allow_root_users,
            ) {
                aud.rec("user_denied", msg);
                let _ = ch.send_frame(&Mote2Frame::ChanClose {
                    chan_id,
                    code: POLICY_DENIED_CHAN_CODE,
                });
                let _ = ch.conn.flush();
                return Err(RtErr::Msg(msg));
            }
            validate_fwd_host(&target_host)?;
            let det = fmt_host_port_plain(&target_host, target_port);
            if !link
                .key_policy
                .allows_forward_target(&target_host, target_port)
            {
                let mut pdet = String::with_capacity(11 + det.len());
                pdet.push_str("permitopen:");
                pdet.push_str(&det);
                return Err(deny_chan_policy(&mut ch, chan_id, &aud, &pdet));
            }
            let mut rdet = String::with_capacity(8 + det.len());
            rdet.push_str("rev_fwd:");
            rdet.push_str(&det);
            rev.set_detail(rdet);
            rev.set_required_cap(CAP_PORT_FWD);
            rev.set_fwd_target(target_host.clone(), target_port);
            aud.rec("rev_fwd", &det);
            serve_tcp_rev_fwd(ch, chan_id, &target_host, target_port, &mut rev, session_stop)
        }
        Mote2Frame::ChanOpen {
            chan_id: 0,
            kind: CHAN_KIND_MUX_PING,
            target_host,
            target_port: 1,
        } if target_host == "mux" => {
            let mut rdet = String::with_capacity(4 + link.session_name.len());
            rdet.push_str("mux:");
            rdet.push_str(&link.session_name);
            rev.set_detail(rdet);
            if rev.is_revoked() {
                let _ = ch.send_frame(&Mote2Frame::ChanClose {
                    chan_id: 0,
                    code: 0x1000_006F,
                });
                let _ = ch.conn.flush();
                let _ = ch.conn.shutdown(Shutdown::Both);
                return Ok(());
            }
            aud.rec("mux_open", &link.session_name);
            serve_tcp_mux_session(
                ch,
                &link,
                allow_root_users,
                max_cp_bytes,
                strict_worker_sandbox,
                exec_broker.as_ref(),
                &collab,
                &aud,
                &mut rev,
                session_stop,
            )
        }
        Mote2Frame::ChanOpen {
            chan_id,
            kind: CHAN_KIND_AGENT_FWD,
            ..
        } => {
            if link.key_policy.no_agent_forwarding {
                return Err(deny_chan_policy(
                    &mut ch,
                    chan_id,
                    &aud,
                    "no-agent-forwarding",
                ));
            }
            if (link.granted_caps & (CAP_PTY | CAP_EXEC)) == 0
                || (link.granted_caps & CAP_READ_ONLY) != 0
            {
                return Err(RtErr::V2(Mote2CryptoError::CapabilityDenied));
            }
            rev.set_detail("agent_fwd".to_owned());
            rev.set_is_agent_fwd();
            if rev.is_revoked() {
                let _ = ch.send_frame(&Mote2Frame::ChanClose {
                    chan_id,
                    code: 0x1000_006F,
                });
                let _ = ch.conn.flush();
                let _ = ch.conn.shutdown(Shutdown::Both);
                return Ok(());
            }
            aud.rec("agent_fwd_open", "standalone");
            crate::agent_fwd::serve_standalone_agent_fwd_channel(
                ch,
                chan_id,
                link.target_user.as_deref(),
                allow_root_users,
                &mut rev,
                session_stop,
            )
        }
        Mote2Frame::ChanOpen {
            chan_id,
            kind: CHAN_KIND_BULK_CP,
            target_host,
            target_port,
        } => {
            if (link.granted_caps & CAP_BULK_CP) == 0 {
                if link.key_policy.no_bulk_cp {
                    return Err(deny_chan_policy(&mut ch, chan_id, &aud, "no-bulk-cp"));
                }
                if link.key_policy.command.is_some() {
                    return Err(deny_chan_policy(&mut ch, chan_id, &aud, "command-restricted"));
                }
                return Err(RtErr::V2(Mote2CryptoError::CapabilityDenied));
            }
            let path = validate_cp_path(&target_host)?;
            let mut det = String::with_capacity(12 + target_host.len());
            det.push_str("mode=");
            push_u64_str(&mut det, target_port as u64);
            det.push(':');
            det.push_str(&target_host);
            let mut rdet = String::with_capacity(8 + det.len());
            rdet.push_str("bulk_cp:");
            rdet.push_str(&det);
            rev.set_detail(rdet);
            rev.set_required_cap(CAP_BULK_CP);

            #[cfg(unix)]
            if let Err(msg) = crate::pty_sys::validate_root_exec_target(
                unsafe { libc::geteuid() },
                link.target_user.as_deref(),
                allow_root_users,
            ) {
                aud.rec("user_denied", msg);
                send_cp_error_close(&mut ch, chan_id, CP_ERR_PERMISSION);
                return Err(RtErr::Msg(msg));
            }
            if let Some(ref u) = link.target_user {
                if let Some(ref brk) = exec_broker {
                    return serve_tcp_bulk_cp_brokered(
                        ch,
                        chan_id,
                        &target_host,
                        target_port,
                        max_cp_bytes,
                        brk,
                        u,
                        &aud,
                        &mut rev,
                    );
                }
                if let Err(e) = validate_in_process_target_user(u, allow_root_users) {
                    let msg = e.to_string();
                    aud.rec("user_denied", &msg);
                    send_cp_error_close(&mut ch, chan_id, CP_ERR_PERMISSION);
                    return Err(RtErr::Owned(msg));
                }
            }
            aud.rec("bulk_cp", &det);
            serve_tcp_bulk_cp(ch, chan_id, path, target_port, max_cp_bytes, &mut rev)
        }
        _ => Err(RtErr::Msg("unsupported daemon TCP frame")),
    }
}

const MAX_MUX_EXECS: usize = 32;
const MAX_MUX_FWDS: usize = 32;
const MAX_MUX_CPS: usize = 8;
const MAX_MUX_AGENTS: usize = 16;
const MAX_MUX_TX_BUF: usize = 262_144;
const MAX_MUX_STDIN_BUF: usize = 65_536;

struct MuxExec {
    req_id: u64,
    command: String,
    backend: ExecBackend,
    pending_stdin: Vec<u8>,
    stdin_off: usize,
    client_stdin_eof: bool,
    backend_stdin_closed: bool,
    stdout_eof: bool,
    stderr_eof: bool,
    exit_code: Option<u32>,
    blob_capture: Option<Vec<u8>>,
    stdin_credit_unacked: usize,
}

impl MuxExec {
    fn flush_stdin(&mut self) -> (bool, usize) {
        if self.backend_stdin_closed {
            return (false, 0);
        }
        let mut progressed = false;
        let mut drained = 0usize;
        while self.stdin_off < self.pending_stdin.len() {
            match self
                .backend
                .write_stdin_nonblocking(&self.pending_stdin[self.stdin_off..])
            {
                Ok(0) => break,
                Ok(n) => {
                    self.stdin_off += n;
                    drained = drained.saturating_add(n);
                    progressed = true;
                }
                Err(e) if is_would_block(&e) => break,
                Err(_) => {
                    self.backend.close_stdin();
                    self.backend_stdin_closed = true;
                    self.pending_stdin.clear();
                    self.stdin_off = 0;
                    progressed = true;
                    break;
                }
            }
        }
        if self.stdin_off == self.pending_stdin.len() {
            self.pending_stdin.clear();
            self.stdin_off = 0;
        } else if self.stdin_off >= 16_384 {
            self.pending_stdin.drain(..self.stdin_off);
            self.stdin_off = 0;
        }
        if self.client_stdin_eof && self.pending_stdin.is_empty() && !self.backend_stdin_closed {
            self.backend.close_stdin();
            self.backend_stdin_closed = true;
            progressed = true;
        }
        (progressed, drained)
    }
}

struct MuxTcpFwd {
    chan_id: u64,
    target_host: String,
    target_port: u16,
    stream: Option<TcpStream>,
    tx_buf: Vec<u8>,
    tx_off: usize,
    peer_eof: bool,
    mote_eof: bool,
    shutdown_sent: bool,
    aborted: bool,
}

impl MuxTcpFwd {
    fn flush_to_peer(&mut self) -> bool {
        let Some(ref mut s) = self.stream else {
            return false;
        };
        let mut progressed = false;
        while self.tx_off < self.tx_buf.len() {
            match s.write(&self.tx_buf[self.tx_off..]) {
                Ok(0) => {
                    self.aborted = true;
                    break;
                }
                Ok(n) => {
                    self.tx_off += n;
                    progressed = true;
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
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
        if self.mote_eof && self.tx_off >= self.tx_buf.len() && !self.shutdown_sent && !self.aborted
        {
            let _ = s.shutdown(Shutdown::Write);
            self.shutdown_sent = true;
        }
        progressed
    }

    fn is_done(&self) -> bool {
        self.aborted
            || (self.stream.is_some()
                && self.peer_eof
                && self.mote_eof
                && self.tx_off >= self.tx_buf.len())
    }
}

enum MuxBulkCp {
    Upload {
        chan_id: u64,
        dst_path: PathBuf,
        guard: TempFileGuard,
        file: Option<File>,
        hasher: Sha256,
        total: u64,
    },
    Download {
        chan_id: u64,
        file: File,
        hasher: Sha256,
        total: u64,
    },
    BrokerUpload {
        chan_id: u64,
        stream: BrokerCpStream,
        hasher: Sha256,
        total: u64,
    },
    BrokerDownload {
        chan_id: u64,
        stream: BrokerCpStream,
        hasher: Sha256,
        total: u64,
    },
}

impl MuxBulkCp {
    fn chan_id(&self) -> u64 {
        match self {
            Self::Upload { chan_id, .. }
            | Self::Download { chan_id, .. }
            | Self::BrokerUpload { chan_id, .. }
            | Self::BrokerDownload { chan_id, .. } => *chan_id,
        }
    }

    fn abort_broker(&mut self) {
        match self {
            Self::BrokerUpload { stream, .. } | Self::BrokerDownload { stream, .. } => {
                stream.send_abort();
            }
            Self::Upload { .. } | Self::Download { .. } => {}
        }
    }
}

struct MuxAgentFwd {
    chan_id: u64,
    bound_req_id: Option<u64>,
    sock: crate::agent_fwd::RemoteAgentSocket,
}

fn seal_mux_exec_error(
    ch: &mut TcpV2Channel,
    tx_buf: &mut Vec<u8>,
    req_id: u64,
    code: u32,
    msg: &str,
) -> Result<(), RtErr> {
    if !msg.is_empty() {
        let mut line = msg.as_bytes().to_vec();
        if !line.ends_with(b"\n") {
            line.push(b'\n');
        }
        let take = line.len().min(MAX_TCP_EXT_DATA);
        ch.seal_exec_data_into(req_id, STREAM_STDERR, false, &line[..take], tx_buf)?;
    }
    ch.seal_exec_data_into(req_id, STREAM_STDERR, true, &[], tx_buf)?;
    ch.seal_exec_data_into(req_id, STREAM_STDOUT, true, &[], tx_buf)?;
    ch.seal_frame_into(&Mote2Frame::ExecExit { req_id, exit_code: code }, false, tx_buf)
}

fn authorize_mux_exec(
    live_caps: u32,
    initial_cmd_prefix: &str,
    live_cmd_prefix: Option<&str>,
    command: &str,
) -> Result<(), Mote2CryptoError> {
    authorize_capability(live_caps, CAP_EXEC, initial_cmd_prefix, command)?;
    if let Some(live_prefix) = live_cmd_prefix {
        authorize_capability(live_caps, CAP_EXEC, live_prefix, command)?;
    }
    Ok(())
}

fn close_revoked_mux_session(
    ch: &mut TcpV2Channel,
    execs: &mut Vec<MuxExec>,
    tcp_fwds: &mut Vec<MuxTcpFwd>,
    bulk_cps: &mut Vec<MuxBulkCp>,
    agent_fwds: &mut Vec<MuxAgentFwd>,
) {
    // Immediately drop all child processes, forwards, temp files, and remote agent sockets.
    execs.clear();
    tcp_fwds.clear();
    for cp in bulk_cps.iter_mut() {
        cp.abort_broker();
    }
    bulk_cps.clear();
    agent_fwds.clear();
    let _ = ch.conn.set_nonblocking(false);
    let _ = ch.send_frame(&Mote2Frame::ChanClose {
        chan_id: 0,
        code: 0x1000_006F,
    });
    let _ = ch.conn.flush();
    let _ = ch.conn.shutdown(Shutdown::Both);
}

/// Persistent multi-request multiplexed MOTE/2 TCP session loop (`ControlMaster` & `-A`).
/// Serves sequential or interleaved `ExecReq`, `CHAN_KIND_TCP_FWD`, `CHAN_KIND_BULK_CP`,
/// `CHAN_KIND_AGENT_FWD`, and `CHAN_KIND_MUX_PING` over a single PQ-authenticated `TcpV2Channel`,
/// enforcing `CAP_*` and live `SIGHUP` revocation + policy tightening on every request and mid-stream.
#[cold]
#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn serve_tcp_mux_session(
    mut ch: TcpV2Channel,
    link: &ConfirmedClientMeta,
    allow_root_users: bool,
    max_cp_bytes: u64,
    strict_worker_sandbox: bool,
    exec_broker: Option<&ExecBrokerClient>,
    collab: &SharedCollabHub,
    aud: &ClientAudit<'_>,
    rev: &mut SessionRevocationGuard<'_>,
    stop: Arc<AtomicBool>,
) -> Result<(), RtErr> {
    ignore_sigpipe();
    ch.send_frame(&Mote2Frame::ChanData {
        chan_id: 0,
        offset: 0,
        eof: true,
        data: b"MUX1".to_vec(),
    })?;
    let _ = ch.conn.flush();

    let _ = ch.conn.set_read_timeout(None);
    let _ = ch.conn.set_write_timeout(None);
    let _ = ch.conn.set_nodelay(true);
    enable_tcp_keepalive(&ch.conn);
    ch.conn
        .set_nonblocking(true)
        .map_err(|e| RtErr::Io("mux tcp nonblocking", e))?;

    let mut tx_buf: Vec<u8> = Vec::with_capacity(65_536);
    let mut tx_off = 0usize;
    let mut execs: Vec<MuxExec> = Vec::new();
    let mut tcp_fwds: Vec<MuxTcpFwd> = Vec::new();
    let mut bulk_cps: Vec<MuxBulkCp> = Vec::new();
    let mut agent_fwds: Vec<MuxAgentFwd> = Vec::new();
    let in_flight_connects = Arc::new(AtomicUsize::new(0));
    let (fwd_conn_tx, fwd_conn_rx) =
        std::sync::mpsc::channel::<(u64, Result<TcpStream, String>)>();

    let mut io_chunk = [0u8; MAX_TCP_EXT_DATA];
    let mut rx_tmp = [0u8; 16_384];
    let mut ag_chunks: Vec<(u64, bool, Vec<u8>)> = Vec::new();
    let mut session_closed = false;
    let mut last_policy_epoch = rev.last_checked_epoch;

    while !stop.load(Ordering::Relaxed) && !session_closed {
        if rev.is_revoked() {
            close_revoked_mux_session(
                &mut ch,
                &mut execs,
                &mut tcp_fwds,
                &mut bulk_cps,
                &mut agent_fwds,
            );
            return Ok(());
        }

        let mut did_work = false;

        // Re-check all active mux sub-channels whenever `SIGHUP` updates AuthStore.
        if current_reload_epoch() != last_policy_epoch {
            let cur_store_epoch = rev.store_reload_epoch();
            if cur_store_epoch != last_policy_epoch {
                let Some((live_caps, live_policy)) = rev.live_policy_and_caps(link.granted_caps)
                else {
                    rev.mark_revoked();
                    close_revoked_mux_session(
                        &mut ch,
                        &mut execs,
                        &mut tcp_fwds,
                        &mut bulk_cps,
                        &mut agent_fwds,
                    );
                    return Ok(());
                };
                last_policy_epoch = cur_store_epoch;

                let mut eidx = 0usize;
                while eidx < execs.len() {
                    if authorize_mux_exec(
                        live_caps,
                        &link.allowed_cmd_prefix,
                        live_policy.command.as_deref(),
                        &execs[eidx].command,
                    )
                    .is_err()
                    {
                        let dropped = execs.swap_remove(eidx);
                        let mut pdet = String::with_capacity(8 + dropped.command.len());
                        pdet.push_str("command:");
                        pdet.push_str(&dropped.command);
                        aud.rec("policy_denied", &pdet);
                        let _ = seal_mux_exec_error(
                            &mut ch,
                            &mut tx_buf,
                            dropped.req_id,
                            126,
                            "policy_denied",
                        );
                        agent_fwds.retain(|a| a.bound_req_id != Some(dropped.req_id));
                        did_work = true;
                    } else {
                        eidx += 1;
                    }
                }

                let mut fidx = 0usize;
                while fidx < tcp_fwds.len() {
                    let cap_ok = (live_caps & CAP_PORT_FWD) != 0;
                    let target_ok = live_policy.allows_forward_target(
                        &tcp_fwds[fidx].target_host,
                        tcp_fwds[fidx].target_port,
                    );
                    if !cap_ok || !target_ok {
                        let dropped = tcp_fwds.swap_remove(fidx);
                        if !cap_ok {
                            aud.rec("policy_denied", "no-port-forwarding");
                        } else {
                            let det =
                                fmt_host_port_plain(&dropped.target_host, dropped.target_port);
                            aud.rec("policy_denied", &format!("permitopen:{det}"));
                        }
                        let _ = ch.seal_frame_into(
                            &Mote2Frame::ChanClose {
                                chan_id: dropped.chan_id,
                                code: POLICY_DENIED_CHAN_CODE,
                            },
                            false,
                            &mut tx_buf,
                        );
                        did_work = true;
                    } else {
                        fidx += 1;
                    }
                }

                if (live_caps & CAP_BULK_CP) == 0 && !bulk_cps.is_empty() {
                    let reason = if live_policy.no_bulk_cp {
                        "no-bulk-cp"
                    } else {
                        "command-restricted"
                    };
                    for mut dropped in bulk_cps.drain(..) {
                        dropped.abort_broker();
                        aud.rec("policy_denied", reason);
                        let _ = ch.seal_frame_into(
                            &Mote2Frame::ChanClose {
                                chan_id: dropped.chan_id(),
                                code: CP_ERR_PERMISSION,
                            },
                            false,
                            &mut tx_buf,
                        );
                    }
                    did_work = true;
                }

                if (live_policy.no_agent_forwarding
                    || (live_caps & (CAP_PTY | CAP_EXEC)) == 0
                    || (live_caps & CAP_READ_ONLY) != 0)
                    && !agent_fwds.is_empty()
                {
                    for dropped in agent_fwds.drain(..) {
                        aud.rec("policy_denied", "no-agent-forwarding");
                        let _ = ch.seal_frame_into(
                            &Mote2Frame::ChanClose {
                                chan_id: dropped.chan_id,
                                code: POLICY_DENIED_CHAN_CODE,
                            },
                            false,
                            &mut tx_buf,
                        );
                    }
                    did_work = true;
                }
            }
        }

        // 1. Collect completed async outbound TCP forward connections.
        while let Ok((cid, res)) = fwd_conn_rx.try_recv() {
            did_work = true;
            if let Some(pos) = tcp_fwds.iter().position(|f| f.chan_id == cid) {
                match res {
                    Ok(stream) => {
                        let _ = stream.set_nodelay(true);
                        enable_tcp_keepalive(&stream);
                        let _ = stream.set_nonblocking(true);
                        tcp_fwds[pos].stream = Some(stream);
                        let _ = tcp_fwds[pos].flush_to_peer();
                    }
                    Err(_) => {
                        tcp_fwds.swap_remove(pos);
                        let _ = ch.seal_frame_into(
                            &Mote2Frame::ChanClose {
                                chan_id: cid,
                                code: 1,
                            },
                            false,
                            &mut tx_buf,
                        );
                    }
                }
            }
        }

        // 2. Flush encrypted TX bytes to client.
        match flush_tcp_tx(&mut ch.conn, &mut tx_buf, &mut tx_off) {
            Ok(p) => did_work |= p,
            Err(_) => break,
        }

        // 3. Read encrypted frames from client (bounded by TX room; per-req_id stdin window
        //    prevents head-of-line blocking so ExecSignal, MUX_PING, and sibling channels stay live).
        if ch.pending.len() < 8 && tx_buf.len().saturating_sub(tx_off) < MAX_MUX_TX_BUF {
            match poll_tcp_nb(&mut ch.conn, &mut ch.tb, &mut ch.pending, &mut rx_tmp) {
                Ok(None) | Err(_) => break,
                Ok(Some(0)) => {}
                Ok(Some(_)) => did_work = true,
            }
        }

        while tx_buf.len().saturating_sub(tx_off) < MAX_MUX_TX_BUF {
            let Some(pkt) = ch.pending.pop_front() else {
                break;
            };
            did_work = true;
            if rev.is_revoked() {
                execs.clear();
                tcp_fwds.clear();
                for cp in &mut bulk_cps {
                    cp.abort_broker();
                }
                bulk_cps.clear();
                agent_fwds.clear();
                let _ = ch.conn.set_nonblocking(false);
                let _ = ch.send_frame(&Mote2Frame::ChanClose {
                    chan_id: 0,
                    code: 0x1000_006F,
                });
                let _ = ch.conn.flush();
                let _ = ch.conn.shutdown(Shutdown::Both);
                return Ok(());
            }
            let frame = ch.open_pkt(&pkt)?;
            match frame {
                Mote2Frame::ExecReq { req_id, command } => {
                    let Some((live_caps, live_policy)) =
                        rev.live_policy_and_caps(link.granted_caps)
                    else {
                        rev.mark_revoked();
                        close_revoked_mux_session(
                            &mut ch,
                            &mut execs,
                            &mut tcp_fwds,
                            &mut bulk_cps,
                            &mut agent_fwds,
                        );
                        return Ok(());
                    };
                    if let Err(e) = authorize_mux_exec(
                        live_caps,
                        &link.allowed_cmd_prefix,
                        live_policy.command.as_deref(),
                        &command,
                    ) {
                        if live_policy.command.is_some() || link.key_policy.command.is_some() {
                            let mut pdet = String::with_capacity(8 + command.len());
                            pdet.push_str("command:");
                            pdet.push_str(&command);
                            aud.rec("policy_denied", &pdet);
                        } else {
                            aud.rec("exec_denied", &command);
                        }
                        seal_mux_exec_error(&mut ch, &mut tx_buf, req_id, 126, &e.to_string())?;
                        continue;
                    }
                    if strict_worker_sandbox && exec_broker.is_none() {
                        aud.rec("exec_denied", &command);
                        seal_mux_exec_error(
                            &mut ch,
                            &mut tx_buf,
                            req_id,
                            126,
                            "privsep worker requires exec broker",
                        )?;
                        continue;
                    }
                    if execs.len() >= MAX_MUX_EXECS || execs.iter().any(|e| e.req_id == req_id) {
                        seal_mux_exec_error(
                            &mut ch,
                            &mut tx_buf,
                            req_id,
                            126,
                            "mux exec limit or duplicate req_id",
                        )?;
                        continue;
                    }
                    let agent_sock_path: Option<&str> = agent_fwds
                        .iter()
                        .find(|a| a.bound_req_id == Some(req_id))
                        .or_else(|| agent_fwds.iter().find(|a| a.bound_req_id.is_none()))
                        .map(|a| a.sock.path_str());
                    let restricted =
                        !link.allowed_cmd_prefix.is_empty() || live_policy.command.is_some();
                    match ExecBackend::spawn_with_env(
                        &command,
                        restricted,
                        exec_broker,
                        link.target_user.as_deref(),
                        allow_root_users,
                        agent_sock_path,
                    ) {
                        Ok(backend) => {
                            aud.rec("exec", &command);
                            execs.push(MuxExec {
                                req_id,
                                command,
                                backend,
                                pending_stdin: Vec::new(),
                                stdin_off: 0,
                                client_stdin_eof: false,
                                backend_stdin_closed: false,
                                stdout_eof: false,
                                stderr_eof: false,
                                exit_code: None,
                                blob_capture: Some(Vec::new()),
                                stdin_credit_unacked: 0,
                            });
                        }
                        Err(e) => {
                            let msg = fmt_rt_err(e);
                            if is_user_denied_err(&msg) {
                                aud.rec("user_denied", &msg);
                            }
                            seal_mux_exec_error(&mut ch, &mut tx_buf, req_id, 127, &msg)?;
                        }
                    }
                }
                Mote2Frame::ExecData {
                    req_id,
                    stream: STREAM_STDIN,
                    eof,
                    data,
                } => {
                    if let Some(pos) = execs.iter().position(|e| e.req_id == req_id) {
                        let mut overflowed = false;
                        {
                            let ex = &mut execs[pos];
                            if !data.is_empty() && !ex.backend_stdin_closed && !ex.client_stdin_eof {
                                let queued = ex.pending_stdin.len().saturating_sub(ex.stdin_off);
                                // Hard per-exec DoS cap (4x the 64 KiB client window): fail closed
                                // on a non-windowed peer rather than silently dropping bytes or
                                // blocking sibling channels on the shared mux session.
                                if queued.saturating_add(data.len()) > MAX_MUX_STDIN_BUF * 4 {
                                    overflowed = true;
                                } else {
                                    ex.pending_stdin.extend_from_slice(&data);
                                    let (_, local_drained) = ex.flush_stdin();
                                    let credit = match &mut ex.backend {
                                        ExecBackend::Local(_) => local_drained,
                                        ExecBackend::Broker(b) => b.take_stdin_credit(),
                                    };
                                    ex.stdin_credit_unacked =
                                        ex.stdin_credit_unacked.saturating_add(credit);
                                }
                            }
                            if !overflowed && eof {
                                ex.client_stdin_eof = true;
                                let (_, local_drained) = ex.flush_stdin();
                                let credit = match &mut ex.backend {
                                    ExecBackend::Local(_) => local_drained,
                                    ExecBackend::Broker(b) => b.take_stdin_credit(),
                                };
                                ex.stdin_credit_unacked =
                                    ex.stdin_credit_unacked.saturating_add(credit);
                            }
                        }
                        if overflowed {
                            let dropped = execs.swap_remove(pos);
                            agent_fwds.retain(|a| a.bound_req_id != Some(dropped.req_id));
                            seal_mux_exec_error(
                                &mut ch,
                                &mut tx_buf,
                                req_id,
                                125,
                                "mux stdin window exceeded",
                            )?;
                        }
                    }
                }
                Mote2Frame::ExecSignal { req_id, signal } => {
                    if let Some(ex) = execs.iter_mut().find(|e| e.req_id == req_id) {
                        let _ = ex.backend.send_signal(signal);
                    }
                }
                Mote2Frame::ChanOpen {
                    chan_id,
                    kind: CHAN_KIND_MUX_PING,
                    ..
                } => {
                    ch.seal_frame_into(
                        &Mote2Frame::ChanData {
                            chan_id,
                            offset: 0,
                            eof: true,
                            data: b"MUX1".to_vec(),
                        },
                        false,
                        &mut tx_buf,
                    )?;
                }
                Mote2Frame::ChanOpen {
                    chan_id,
                    kind: CHAN_KIND_TCP_FWD,
                    target_host,
                    target_port,
                } => {
                    let Some((live_caps, live_policy)) =
                        rev.live_policy_and_caps(link.granted_caps)
                    else {
                        rev.mark_revoked();
                        close_revoked_mux_session(
                            &mut ch,
                            &mut execs,
                            &mut tcp_fwds,
                            &mut bulk_cps,
                            &mut agent_fwds,
                        );
                        return Ok(());
                    };
                    let dup = chan_id == 0
                        || tcp_fwds.iter().any(|f| f.chan_id == chan_id)
                        || bulk_cps.iter().any(|c| c.chan_id() == chan_id)
                        || agent_fwds.iter().any(|a| a.chan_id == chan_id);
                    if dup
                        || tcp_fwds.len() >= MAX_MUX_FWDS
                        || (live_caps & CAP_PORT_FWD) == 0
                        || target_port == 0
                        || validate_fwd_host(&target_host).is_err()
                    {
                        if (live_caps & CAP_PORT_FWD) == 0
                            && (live_policy.no_port_forwarding
                                || link.key_policy.no_port_forwarding)
                        {
                            aud.rec("policy_denied", "no-port-forwarding");
                        }
                        ch.seal_frame_into(
                            &Mote2Frame::ChanClose {
                                chan_id,
                                code: POLICY_DENIED_CHAN_CODE,
                            },
                            false,
                            &mut tx_buf,
                        )?;
                        continue;
                    }
                    if !live_policy.allows_forward_target(&target_host, target_port)
                        || !link
                            .key_policy
                            .allows_forward_target(&target_host, target_port)
                    {
                        let det = fmt_host_port_plain(&target_host, target_port);
                        aud.rec("policy_denied", &format!("permitopen:{det}"));
                        ch.seal_frame_into(
                            &Mote2Frame::ChanClose {
                                chan_id,
                                code: POLICY_DENIED_CHAN_CODE,
                            },
                            false,
                            &mut tx_buf,
                        )?;
                        continue;
                    }
                    let Some(connect_slot) =
                        ActiveSlotGuard::try_acquire(&in_flight_connects, MAX_MUX_FWDS)
                    else {
                        ch.seal_frame_into(
                            &Mote2Frame::ChanClose { chan_id, code: 1 },
                            false,
                            &mut tx_buf,
                        )?;
                        continue;
                    };
                    let det = fmt_host_port_plain(&target_host, target_port);
                    aud.rec("tcp_fwd", &det);
                    tcp_fwds.push(MuxTcpFwd {
                        chan_id,
                        target_host: target_host.clone(),
                        target_port,
                        stream: None,
                        tx_buf: Vec::new(),
                        tx_off: 0,
                        peer_eof: false,
                        mote_eof: false,
                        shutdown_sent: false,
                        aborted: false,
                    });
                    let tx_c = fwd_conn_tx.clone();
                    std::thread::spawn(move || {
                        let _connect_slot = connect_slot;
                        let res = resolve_host_addr(&target_host, target_port)
                            .map_err(|e| e.to_string())
                            .and_then(|addr| {
                                TcpStream::connect_timeout(&addr, Duration::from_secs(10))
                                    .map_err(|e| e.to_string())
                            });
                        let _ = tx_c.send((chan_id, res));
                    });
                }
                Mote2Frame::ChanOpen {
                    chan_id,
                    kind: CHAN_KIND_BULK_CP,
                    target_host,
                    target_port,
                } => {
                    let Some((live_caps, live_policy)) =
                        rev.live_policy_and_caps(link.granted_caps)
                    else {
                        rev.mark_revoked();
                        close_revoked_mux_session(
                            &mut ch,
                            &mut execs,
                            &mut tcp_fwds,
                            &mut bulk_cps,
                            &mut agent_fwds,
                        );
                        return Ok(());
                    };
                    let dup = chan_id == 0
                        || tcp_fwds.iter().any(|f| f.chan_id == chan_id)
                        || bulk_cps.iter().any(|c| c.chan_id() == chan_id)
                        || agent_fwds.iter().any(|a| a.chan_id == chan_id);
                    if dup
                        || bulk_cps.len() >= MAX_MUX_CPS
                        || (live_caps & CAP_BULK_CP) == 0
                    {
                        if (live_caps & CAP_BULK_CP) == 0 {
                            if live_policy.no_bulk_cp || link.key_policy.no_bulk_cp {
                                aud.rec("policy_denied", "no-bulk-cp");
                            } else if live_policy.command.is_some()
                                || link.key_policy.command.is_some()
                            {
                                aud.rec("policy_denied", "command-restricted");
                            }
                        }
                        ch.seal_frame_into(
                            &Mote2Frame::ChanClose {
                                chan_id,
                                code: CP_ERR_PERMISSION,
                            },
                            false,
                            &mut tx_buf,
                        )?;
                        continue;
                    }
                    let path = match validate_cp_path(&target_host) {
                        Ok(p) => p,
                        Err(e) => {
                            let code = cp_err_to_code(&e).unwrap_or(CP_ERR_IO);
                            ch.seal_frame_into(
                                &Mote2Frame::ChanClose { chan_id, code },
                                false,
                                &mut tx_buf,
                            )?;
                            continue;
                        }
                    };
                    #[cfg(unix)]
                    if let Err(msg) = crate::pty_sys::validate_root_exec_target(
                        unsafe { libc::geteuid() },
                        link.target_user.as_deref(),
                        allow_root_users,
                    ) {
                        aud.rec("user_denied", msg);
                        ch.seal_frame_into(
                            &Mote2Frame::ChanClose {
                                chan_id,
                                code: CP_ERR_PERMISSION,
                            },
                            false,
                            &mut tx_buf,
                        )?;
                        continue;
                    }
                    if let Some(ref u) = link.target_user {
                        if let Some(brk) = exec_broker {
                            if target_port != CP_MODE_UPLOAD && target_port != CP_MODE_DOWNLOAD {
                                ch.seal_frame_into(
                                    &Mote2Frame::ChanClose {
                                        chan_id,
                                        code: CP_ERR_IO,
                                    },
                                    false,
                                    &mut tx_buf,
                                )?;
                                continue;
                            }
                            match brk.open_cp_session(u, target_port, &target_host, max_cp_bytes) {
                                Ok(stream) => {
                                    let mut det = String::with_capacity(20 + u.len() + target_host.len());
                                    det.push_str("mode=");
                                    push_u64_str(&mut det, target_port as u64);
                                    det.push_str(":user=");
                                    det.push_str(u);
                                    det.push(':');
                                    det.push_str(&target_host);
                                    aud.rec("bulk_cp", &det);
                                    let cp_state = if target_port == CP_MODE_UPLOAD {
                                        MuxBulkCp::BrokerUpload {
                                            chan_id,
                                            stream,
                                            hasher: Sha256::new(),
                                            total: 0,
                                        }
                                    } else {
                                        MuxBulkCp::BrokerDownload {
                                            chan_id,
                                            stream,
                                            hasher: Sha256::new(),
                                            total: 0,
                                        }
                                    };
                                    bulk_cps.push(cp_state);
                                }
                                Err((code, msg)) => {
                                    if is_user_denied_err(&msg) {
                                        aud.rec("user_denied", &msg);
                                    }
                                    ch.seal_frame_into(
                                        &Mote2Frame::ChanClose { chan_id, code },
                                        false,
                                        &mut tx_buf,
                                    )?;
                                }
                            }
                            continue;
                        }
                        if strict_worker_sandbox {
                            let msg = format!(
                                "privsep worker cannot perform user={u} bulk_cp without broker"
                            );
                            aud.rec("user_denied", &msg);
                            ch.seal_frame_into(
                                &Mote2Frame::ChanClose {
                                    chan_id,
                                    code: CP_ERR_PERMISSION,
                                },
                                false,
                                &mut tx_buf,
                            )?;
                            continue;
                        }
                        if let Err(e) = validate_in_process_target_user(u, allow_root_users) {
                            aud.rec("user_denied", &e.to_string());
                            ch.seal_frame_into(
                                &Mote2Frame::ChanClose {
                                    chan_id,
                                    code: CP_ERR_PERMISSION,
                                },
                                false,
                                &mut tx_buf,
                            )?;
                            continue;
                        }
                    }
                    let cp_open_res: Result<MuxBulkCp, RtErr> = (|| {
                        if target_port == CP_MODE_UPLOAD {
                            let (guard, file) = open_exclusive_temp_sibling(path)?;
                            Ok(MuxBulkCp::Upload {
                                chan_id,
                                dst_path: path.to_path_buf(),
                                guard,
                                file: Some(file),
                                hasher: Sha256::new(),
                                total: 0,
                            })
                        } else if target_port == CP_MODE_DOWNLOAD {
                            let meta = fs::metadata(path).map_err(|e| RtErr::Io("cp stat", e))?;
                            if !meta.is_file() {
                                return Err(RtErr::Msg("cp source is not a regular file"));
                            }
                            if meta.len() > max_cp_bytes {
                                return Err(RtErr::Msg("cp exceeds size limit"));
                            }
                            let file = File::open(path).map_err(|e| RtErr::Io("cp open", e))?;
                            Ok(MuxBulkCp::Download {
                                chan_id,
                                file,
                                hasher: Sha256::new(),
                                total: 0,
                            })
                        } else {
                            Err(RtErr::Msg("invalid cp mode"))
                        }
                    })();
                    match cp_open_res {
                        Ok(cp_state) => {
                            aud.rec("bulk_cp", &target_host);
                            bulk_cps.push(cp_state);
                        }
                        Err(e) => {
                            let code = cp_err_to_code(&e).unwrap_or(CP_ERR_IO);
                            ch.seal_frame_into(
                                &Mote2Frame::ChanClose { chan_id, code },
                                false,
                                &mut tx_buf,
                            )?;
                        }
                    }
                }
                Mote2Frame::ChanOpen {
                    chan_id,
                    kind: CHAN_KIND_AGENT_FWD,
                    target_host,
                    target_port: _,
                } => {
                    let Some((live_caps, live_policy)) =
                        rev.live_policy_and_caps(link.granted_caps)
                    else {
                        rev.mark_revoked();
                        close_revoked_mux_session(
                            &mut ch,
                            &mut execs,
                            &mut tcp_fwds,
                            &mut bulk_cps,
                            &mut agent_fwds,
                        );
                        return Ok(());
                    };
                    let dup = chan_id == 0
                        || tcp_fwds.iter().any(|f| f.chan_id == chan_id)
                        || bulk_cps.iter().any(|c| c.chan_id() == chan_id)
                        || agent_fwds.iter().any(|a| a.chan_id == chan_id);
                    if !dup
                        && (live_policy.no_agent_forwarding
                            || link.key_policy.no_agent_forwarding)
                    {
                        aud.rec("policy_denied", "no-agent-forwarding");
                        ch.seal_frame_into(
                            &Mote2Frame::ChanClose {
                                chan_id,
                                code: POLICY_DENIED_CHAN_CODE,
                            },
                            false,
                            &mut tx_buf,
                        )?;
                        continue;
                    }
                    if dup
                        || agent_fwds.len() >= MAX_MUX_AGENTS
                        || (live_caps & (CAP_PTY | CAP_EXEC)) == 0
                        || (live_caps & CAP_READ_ONLY) != 0
                    {
                        ch.seal_frame_into(
                            &Mote2Frame::ChanClose { chan_id, code: 1 },
                            false,
                            &mut tx_buf,
                        )?;
                        continue;
                    }
                    let bound_req_id = target_host
                        .strip_prefix("req:")
                        .and_then(|s| s.parse::<u64>().ok());
                    match crate::agent_fwd::RemoteAgentSocket::create(
                        link.target_user.as_deref(),
                        allow_root_users,
                    ) {
                        Ok(sock) => {
                            aud.rec("agent_fwd_open", "mux");
                            ch.seal_frame_into(
                                &Mote2Frame::ChanData {
                                    chan_id,
                                    offset: 0,
                                    eof: false,
                                    data: sock.path_str().as_bytes().to_vec(),
                                },
                                false,
                                &mut tx_buf,
                            )?;
                            agent_fwds.push(MuxAgentFwd {
                                chan_id,
                                bound_req_id,
                                sock,
                            });
                        }
                        Err(_) => {
                            ch.seal_frame_into(
                                &Mote2Frame::ChanClose { chan_id, code: 1 },
                                false,
                                &mut tx_buf,
                            )?;
                        }
                    }
                }
                Mote2Frame::ChanData {
                    chan_id,
                    offset,
                    eof,
                    data,
                } => {
                    if let Some(fwd) = tcp_fwds.iter_mut().find(|f| f.chan_id == chan_id) {
                        if !data.is_empty() && !fwd.aborted {
                            let queued = fwd.tx_buf.len().saturating_sub(fwd.tx_off);
                            if queued.saturating_add(data.len()) > MAX_REV_STREAM_TX_BUF {
                                fwd.aborted = true;
                            } else {
                                fwd.tx_buf.extend_from_slice(&data);
                                let _ = fwd.flush_to_peer();
                            }
                        }
                        if eof {
                            fwd.mote_eof = true;
                            let _ = fwd.flush_to_peer();
                        }
                    } else if let Some(ag) = agent_fwds.iter_mut().find(|a| a.chan_id == chan_id) {
                        ag.sock.write_from_client(offset, eof, &data);
                    } else if let Some(pos) = bulk_cps.iter().position(|c| c.chan_id() == chan_id) {
                        let mut finished = false;
                        let mut err_code: Option<u32> = None;
                        match &mut bulk_cps[pos] {
                            MuxBulkCp::Upload {
                                dst_path,
                                guard,
                                file,
                                hasher,
                                total,
                                ..
                            } => {
                                if offset != *total {
                                    err_code = Some(CP_ERR_IO);
                                } else {
                                    let next_total = total.checked_add(data.len() as u64);
                                    if next_total.is_none_or(|t| t > max_cp_bytes) {
                                        err_code = Some(CP_ERR_TOO_LARGE);
                                    } else {
                                        let write_res: Result<(), RtErr> = (|| {
                                            if !data.is_empty() {
                                                hasher.update(&data);
                                                if let Some(f) = file.as_mut() {
                                                    f.write_all(&data)
                                                        .map_err(|e| RtErr::Io("cp write", e))?;
                                                }
                                                *total = next_total.unwrap();
                                            }
                                            if eof {
                                                if let Some(mut f) = file.take() {
                                                    f.flush()
                                                        .map_err(|e| RtErr::Io("cp flush", e))?;
                                                    f.sync_all()
                                                        .map_err(|e| RtErr::Io("cp sync", e))?;
                                                }
                                                fs::rename(guard.path(), dst_path.as_path())
                                                    .map_err(|e| RtErr::Io("cp rename", e))?;
                                                guard.disarm();
                                                let digest: [u8; 32] =
                                                    hasher.clone().finalize().into();
                                                ch.seal_frame_into(
                                                    &Mote2Frame::ChanData {
                                                        chan_id,
                                                        offset: *total,
                                                        eof: true,
                                                        data: digest.to_vec(),
                                                    },
                                                    false,
                                                    &mut tx_buf,
                                                )?;
                                                finished = true;
                                            }
                                            Ok(())
                                        })();
                                        if let Err(e) = write_res {
                                            err_code =
                                                Some(cp_err_to_code(&e).unwrap_or(CP_ERR_IO));
                                        }
                                    }
                                }
                            }
                            MuxBulkCp::BrokerUpload {
                                stream,
                                hasher,
                                total,
                                ..
                            } => {
                                if offset != *total {
                                    stream.send_abort();
                                    err_code = Some(CP_ERR_IO);
                                } else {
                                    let next_total = total.checked_add(data.len() as u64);
                                    if next_total.is_none_or(|t| t > max_cp_bytes) {
                                        stream.send_abort();
                                        err_code = Some(CP_ERR_TOO_LARGE);
                                    } else {
                                        let mut broker_err: Option<u32> = None;
                                        if !data.is_empty() {
                                            hasher.update(&data);
                                            let mut off = 0usize;
                                            while off < data.len() {
                                                let take =
                                                    (data.len() - off).min(MAX_CP_IPC_PAYLOAD);
                                                if let Err((c, _)) = stream.write_frame(
                                                    CP_IPC_DATA,
                                                    &data[off..off + take],
                                                ) {
                                                    broker_err = Some(c);
                                                    break;
                                                }
                                                off += take;
                                            }
                                            if broker_err.is_none() {
                                                *total = next_total.unwrap();
                                            }
                                        }
                                        if broker_err.is_none() && eof {
                                            let worker_sha: [u8; 32] =
                                                hasher.clone().finalize().into();
                                            if let Err((c, _)) = stream
                                                .write_frame(CP_IPC_EOF, &worker_sha)
                                                .and_then(|()| stream.flush())
                                            {
                                                broker_err = Some(c);
                                            } else {
                                                match stream.read_frame() {
                                                    Ok((CP_IPC_OK, pl)) if pl.len() == 40 => {
                                                        let ipc_total = u64::from_le_bytes(
                                                            pl[0..8].try_into().unwrap(),
                                                        );
                                                        let ipc_sha: [u8; 32] =
                                                            pl[8..40].try_into().unwrap();
                                                        if ipc_total != *total
                                                            || !ct_eq_32(&ipc_sha, &worker_sha)
                                                        {
                                                            broker_err = Some(CP_ERR_IO);
                                                        } else {
                                                            ch.seal_frame_into(
                                                                &Mote2Frame::ChanData {
                                                                    chan_id,
                                                                    offset: *total,
                                                                    eof: true,
                                                                    data: ipc_sha.to_vec(),
                                                                },
                                                                false,
                                                                &mut tx_buf,
                                                            )?;
                                                            finished = true;
                                                        }
                                                    }
                                                    Ok(_) => {
                                                        broker_err = Some(CP_ERR_IO);
                                                    }
                                                    Err((c, _)) => {
                                                        broker_err = Some(c);
                                                    }
                                                }
                                            }
                                        }
                                        if let Some(c) = broker_err {
                                            err_code = Some(c);
                                        }
                                    }
                                }
                            }
                            MuxBulkCp::Download { .. } | MuxBulkCp::BrokerDownload { .. } => {
                                bulk_cps[pos].abort_broker();
                                err_code = Some(CP_ERR_IO);
                            }
                        }
                        if let Some(code) = err_code {
                            bulk_cps.swap_remove(pos);
                            ch.seal_frame_into(
                                &Mote2Frame::ChanClose { chan_id, code },
                                false,
                                &mut tx_buf,
                            )?;
                        } else if finished {
                            bulk_cps.swap_remove(pos);
                        }
                    }
                }
                Mote2Frame::ChanClose { chan_id, .. } => {
                    if chan_id == 0 {
                        session_closed = true;
                        break;
                    }
                    tcp_fwds.retain(|f| f.chan_id != chan_id);
                    for cp in &mut bulk_cps {
                        if cp.chan_id() == chan_id {
                            cp.abort_broker();
                        }
                    }
                    bulk_cps.retain(|c| c.chan_id() != chan_id);
                    agent_fwds.retain(|a| a.chan_id != chan_id);
                }
                _ => {
                    return Err(RtErr::Msg("unsupported frame in multiplexed session"));
                }
            }
        }
        if session_closed {
            break;
        }

        // 4. Pump active multiplexed exec processes.
        let mut idx = 0usize;
        while idx < execs.len() {
            let ex = &mut execs[idx];
            ex.backend.pump();
            let (stdin_prog, local_drained) = ex.flush_stdin();
            let stdin_drained = match &mut ex.backend {
                ExecBackend::Local(_) => local_drained,
                ExecBackend::Broker(b) => b.take_stdin_credit(),
            };
            if stdin_prog || stdin_drained > 0 {
                did_work = true;
            }
            if stdin_drained > 0 {
                ex.stdin_credit_unacked = ex.stdin_credit_unacked.saturating_add(stdin_drained);
            }
            if !ex.backend_stdin_closed
                && (ex.stdin_credit_unacked >= 16_384
                    || (ex.stdin_credit_unacked > 0 && ex.pending_stdin.is_empty()))
                && tx_buf.len().saturating_sub(tx_off) < MAX_MUX_TX_BUF
            {
                let credit = (ex.stdin_credit_unacked as u32).to_le_bytes();
                ex.stdin_credit_unacked = 0;
                ch.seal_exec_data_into(ex.req_id, STREAM_STDIN, false, &credit, &mut tx_buf)?;
                did_work = true;
            }
            if !ex.stdout_eof && tx_buf.len().saturating_sub(tx_off) < MAX_MUX_TX_BUF {
                for _ in 0..8 {
                    if tx_buf.len().saturating_sub(tx_off) >= MAX_MUX_TX_BUF {
                        break;
                    }
                    match ex.backend.read_stdout_nonblocking(&mut io_chunk) {
                        Ok(0) => {
                            ex.stdout_eof = true;
                            did_work = true;
                            ch.seal_exec_data_into(
                                ex.req_id,
                                STREAM_STDOUT,
                                true,
                                &[],
                                &mut tx_buf,
                            )?;
                            break;
                        }
                        Ok(n) => {
                            did_work = true;
                            if let Some(ref mut cap) = ex.blob_capture {
                                if cap.len().saturating_add(n) <= MAX_BLOB_SIZE {
                                    cap.extend_from_slice(&io_chunk[..n]);
                                } else {
                                    ex.blob_capture = None;
                                }
                            }
                            ch.seal_exec_data_into(
                                ex.req_id,
                                STREAM_STDOUT,
                                false,
                                &io_chunk[..n],
                                &mut tx_buf,
                            )?;
                        }
                        Err(e) if is_would_block(&e) => break,
                        Err(_) => {
                            ex.stdout_eof = true;
                            did_work = true;
                            ch.seal_exec_data_into(
                                ex.req_id,
                                STREAM_STDOUT,
                                true,
                                &[],
                                &mut tx_buf,
                            )?;
                            break;
                        }
                    }
                }
            }
            if !ex.stderr_eof && tx_buf.len().saturating_sub(tx_off) < MAX_MUX_TX_BUF {
                for _ in 0..8 {
                    if tx_buf.len().saturating_sub(tx_off) >= MAX_MUX_TX_BUF {
                        break;
                    }
                    match ex.backend.read_stderr_nonblocking(&mut io_chunk) {
                        Ok(0) => {
                            ex.stderr_eof = true;
                            did_work = true;
                            ch.seal_exec_data_into(
                                ex.req_id,
                                STREAM_STDERR,
                                true,
                                &[],
                                &mut tx_buf,
                            )?;
                            break;
                        }
                        Ok(n) => {
                            did_work = true;
                            ch.seal_exec_data_into(
                                ex.req_id,
                                STREAM_STDERR,
                                false,
                                &io_chunk[..n],
                                &mut tx_buf,
                            )?;
                        }
                        Err(e) if is_would_block(&e) => break,
                        Err(_) => {
                            ex.stderr_eof = true;
                            did_work = true;
                            ch.seal_exec_data_into(
                                ex.req_id,
                                STREAM_STDERR,
                                true,
                                &[],
                                &mut tx_buf,
                            )?;
                            break;
                        }
                    }
                }
            }
            if ex.exit_code.is_none() {
                if let Some(code) = ex.backend.try_wait() {
                    ex.exit_code = Some(code);
                    did_work = true;
                }
            }
            let done_exit = if ex.stdout_eof && ex.stderr_eof {
                ex.exit_code.or_else(|| ex.backend.is_aborted().then_some(1))
            } else {
                None
            };
            if let Some(code) = done_exit {
                let finished = execs.swap_remove(idx);
                ch.seal_frame_into(
                    &Mote2Frame::ExecExit {
                        req_id: finished.req_id,
                        exit_code: code,
                    },
                    false,
                    &mut tx_buf,
                )?;
                if let Some(out_b) = finished.blob_capture {
                    if out_b.len() >= BLOB_AUTO_THRESHOLD {
                        let _ = record_output_blob(
                            collab,
                            Some(&link.session_name),
                            link.client_pub,
                            &out_b,
                            &finished.command,
                        );
                    }
                }
                // Reap any per-request agent socket bound exclusively to this finished req_id.
                agent_fwds.retain(|a| a.bound_req_id != Some(finished.req_id));
                did_work = true;
            } else {
                idx += 1;
            }
        }

        // 5. Pump active multiplexed TCP port forwards.
        let mut fidx = 0usize;
        while fidx < tcp_fwds.len() {
            let fwd = &mut tcp_fwds[fidx];
            if fwd.flush_to_peer() {
                did_work = true;
            }
            if !fwd.aborted
                && !fwd.peer_eof
                && tx_buf.len().saturating_sub(tx_off) < MAX_MUX_TX_BUF
            {
                if let Some(ref mut stream) = fwd.stream {
                    for _ in 0..4 {
                        if tx_buf.len().saturating_sub(tx_off) >= MAX_MUX_TX_BUF {
                            break;
                        }
                        match stream.read(&mut io_chunk) {
                            Ok(0) => {
                                fwd.peer_eof = true;
                                did_work = true;
                                ch.seal_frame_into(
                                    &Mote2Frame::ChanData {
                                        chan_id: fwd.chan_id,
                                        offset: 0,
                                        eof: true,
                                        data: Vec::new(),
                                    },
                                    false,
                                    &mut tx_buf,
                                )?;
                                break;
                            }
                            Ok(n) => {
                                did_work = true;
                                ch.seal_frame_into(
                                    &Mote2Frame::ChanData {
                                        chan_id: fwd.chan_id,
                                        offset: 0,
                                        eof: false,
                                        data: io_chunk[..n].to_vec(),
                                    },
                                    false,
                                    &mut tx_buf,
                                )?;
                            }
                            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                            Err(e) if is_would_block(&e) => break,
                            Err(_) => {
                                fwd.aborted = true;
                                break;
                            }
                        }
                    }
                }
            }
            if fwd.is_done() {
                let done = tcp_fwds.swap_remove(fidx);
                ch.seal_frame_into(
                    &Mote2Frame::ChanClose {
                        chan_id: done.chan_id,
                        code: u32::from(done.aborted),
                    },
                    false,
                    &mut tx_buf,
                )?;
                did_work = true;
            } else {
                fidx += 1;
            }
        }

        // 6. Pump active multiplexed bulk_cp downloads.
        let mut cidx = 0usize;
        while cidx < bulk_cps.len() {
            let mut remove_cp = false;
            if tx_buf.len().saturating_sub(tx_off) < MAX_MUX_TX_BUF {
                match &mut bulk_cps[cidx] {
                    MuxBulkCp::Download {
                        chan_id,
                        file,
                        hasher,
                        total,
                    } => {
                        let cid = *chan_id;
                        for _ in 0..4 {
                            if tx_buf.len().saturating_sub(tx_off) >= MAX_MUX_TX_BUF {
                                break;
                            }
                            match file.read(&mut io_chunk) {
                                Ok(0) => {
                                    let digest: [u8; 32] = hasher.clone().finalize().into();
                                    ch.seal_frame_into(
                                        &Mote2Frame::ChanData {
                                            chan_id: cid,
                                            offset: *total,
                                            eof: true,
                                            data: digest.to_vec(),
                                        },
                                        false,
                                        &mut tx_buf,
                                    )?;
                                    remove_cp = true;
                                    did_work = true;
                                    break;
                                }
                                Ok(n) => {
                                    let next_total = total.checked_add(n as u64);
                                    if next_total.is_none_or(|t| t > max_cp_bytes) {
                                        ch.seal_frame_into(
                                            &Mote2Frame::ChanClose {
                                                chan_id: cid,
                                                code: CP_ERR_TOO_LARGE,
                                            },
                                            false,
                                            &mut tx_buf,
                                        )?;
                                        remove_cp = true;
                                        did_work = true;
                                        break;
                                    }
                                    hasher.update(&io_chunk[..n]);
                                    ch.seal_frame_into(
                                        &Mote2Frame::ChanData {
                                            chan_id: cid,
                                            offset: *total,
                                            eof: false,
                                            data: io_chunk[..n].to_vec(),
                                        },
                                        false,
                                        &mut tx_buf,
                                    )?;
                                    *total = next_total.unwrap();
                                    did_work = true;
                                }
                                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                                Err(_) => {
                                    ch.seal_frame_into(
                                        &Mote2Frame::ChanClose {
                                            chan_id: cid,
                                            code: CP_ERR_IO,
                                        },
                                        false,
                                        &mut tx_buf,
                                    )?;
                                    remove_cp = true;
                                    did_work = true;
                                    break;
                                }
                            }
                        }
                    }
                    MuxBulkCp::BrokerDownload {
                        chan_id,
                        stream,
                        hasher,
                        total,
                    } => {
                        let cid = *chan_id;
                        for _ in 0..4 {
                            if tx_buf.len().saturating_sub(tx_off) >= MAX_MUX_TX_BUF {
                                break;
                            }
                            match stream.read_frame() {
                                Ok((CP_IPC_DATA, pl)) => {
                                    let next_total = total.checked_add(pl.len() as u64);
                                    if next_total.is_none_or(|t| t > max_cp_bytes) {
                                        stream.send_abort();
                                        ch.seal_frame_into(
                                            &Mote2Frame::ChanClose {
                                                chan_id: cid,
                                                code: CP_ERR_TOO_LARGE,
                                            },
                                            false,
                                            &mut tx_buf,
                                        )?;
                                        remove_cp = true;
                                        did_work = true;
                                        break;
                                    }
                                    if !pl.is_empty() {
                                        hasher.update(&pl);
                                        let mut off = 0usize;
                                        while off < pl.len() {
                                            let take = (pl.len() - off).min(MAX_TCP_EXT_DATA);
                                            ch.seal_frame_into(
                                                &Mote2Frame::ChanData {
                                                    chan_id: cid,
                                                    offset: *total,
                                                    eof: false,
                                                    data: pl[off..off + take].to_vec(),
                                                },
                                                false,
                                                &mut tx_buf,
                                            )?;
                                            *total += take as u64;
                                            off += take;
                                        }
                                        did_work = true;
                                    }
                                }
                                Ok((CP_IPC_OK, pl)) if pl.len() == 40 => {
                                    let ipc_total =
                                        u64::from_le_bytes(pl[0..8].try_into().unwrap());
                                    let ipc_sha: [u8; 32] = pl[8..40].try_into().unwrap();
                                    let local_sha: [u8; 32] = hasher.clone().finalize().into();
                                    if ipc_total != *total || !ct_eq_32(&local_sha, &ipc_sha) {
                                        ch.seal_frame_into(
                                            &Mote2Frame::ChanClose {
                                                chan_id: cid,
                                                code: CP_ERR_IO,
                                            },
                                            false,
                                            &mut tx_buf,
                                        )?;
                                    } else {
                                        ch.seal_frame_into(
                                            &Mote2Frame::ChanData {
                                                chan_id: cid,
                                                offset: *total,
                                                eof: true,
                                                data: ipc_sha.to_vec(),
                                            },
                                            false,
                                            &mut tx_buf,
                                        )?;
                                    }
                                    remove_cp = true;
                                    did_work = true;
                                    break;
                                }
                                Ok(_) => {
                                    stream.send_abort();
                                    ch.seal_frame_into(
                                        &Mote2Frame::ChanClose {
                                            chan_id: cid,
                                            code: CP_ERR_IO,
                                        },
                                        false,
                                        &mut tx_buf,
                                    )?;
                                    remove_cp = true;
                                    did_work = true;
                                    break;
                                }
                                Err((code, _)) => {
                                    ch.seal_frame_into(
                                        &Mote2Frame::ChanClose {
                                            chan_id: cid,
                                            code,
                                        },
                                        false,
                                        &mut tx_buf,
                                    )?;
                                    remove_cp = true;
                                    did_work = true;
                                    break;
                                }
                            }
                        }
                    }
                    MuxBulkCp::Upload { .. } | MuxBulkCp::BrokerUpload { .. } => {}
                }
            }
            if remove_cp {
                bulk_cps.swap_remove(cidx);
            } else {
                cidx += 1;
            }
        }

        // 7. Pump active remote SSH agent sockets (gated on outbound tx_buf headroom).
        for ag in &mut agent_fwds {
            if tx_buf.len().saturating_sub(tx_off) < MAX_MUX_TX_BUF {
                ag_chunks.clear();
                if ag.sock.pump_accept_and_read(&mut ag_chunks) {
                    did_work = true;
                    for (conn_id, eof, data) in ag_chunks.drain(..) {
                        ch.seal_frame_into(
                            &Mote2Frame::ChanData {
                                chan_id: ag.chan_id,
                                offset: conn_id,
                                eof,
                                data,
                            },
                            false,
                            &mut tx_buf,
                        )?;
                    }
                }
            } else if ag.sock.flush_tx_only() {
                did_work = true;
            }
        }

        // 8. Immediate low-latency TX flush.
        if tx_off < tx_buf.len() {
            match flush_tcp_tx(&mut ch.conn, &mut tx_buf, &mut tx_off) {
                Ok(p) => did_work |= p,
                Err(_) => break,
            }
        }

        let tx_room_now = tx_buf.len().saturating_sub(tx_off) < MAX_MUX_TX_BUF;
        let has_ready_in = !ch.pending.is_empty() && tx_room_now;
        let has_ready_out =
            execs.iter().any(|e| e.backend.has_buffered_output()) && tx_room_now;
        let has_active_dl = bulk_cps.iter().any(|c| {
            matches!(
                c,
                MuxBulkCp::Download { .. } | MuxBulkCp::BrokerDownload { .. }
            )
        }) && tx_room_now;

        if !did_work && !has_ready_in && !has_ready_out && !has_active_dl {
            let short_wait = execs
                .iter()
                .any(|e| e.stdout_eof && e.stderr_eof && e.exit_code.is_none())
                || tcp_fwds.iter().any(|f| f.stream.is_none());
            #[cfg(unix)]
            {
                use std::os::fd::AsRawFd;
                #[cfg(any(target_os = "linux", target_os = "android"))]
                const POLL_PEER_HUP: i16 = libc::POLLRDHUP;
                #[cfg(not(any(target_os = "linux", target_os = "android")))]
                const POLL_PEER_HUP: i16 = 0;

                let mut pfds: Vec<libc::pollfd> = Vec::with_capacity(
                    1 + execs.len() * 3 + tcp_fwds.len() + agent_fwds.len() * 2,
                );
                let mut conn_ev = POLL_PEER_HUP;
                if tx_room_now {
                    conn_ev |= libc::POLLIN;
                }
                if tx_off < tx_buf.len() {
                    conn_ev |= libc::POLLOUT;
                }
                pfds.push(libc::pollfd {
                    fd: ch.conn.as_raw_fd(),
                    events: conn_ev,
                    revents: 0,
                });
                let tx_room = tx_room_now;
                for ex in &execs {
                    match &ex.backend {
                        ExecBackend::Local(p) => {
                            if !ex.backend_stdin_closed && ex.stdin_off < ex.pending_stdin.len() {
                                if let Some(fd) = p.stdin_fd() {
                                    pfds.push(libc::pollfd {
                                        fd,
                                        events: libc::POLLOUT,
                                        revents: 0,
                                    });
                                }
                            }
                            if !ex.stdout_eof && tx_room {
                                if let Some(fd) = p.stdout_fd() {
                                    pfds.push(libc::pollfd {
                                        fd,
                                        events: libc::POLLIN,
                                        revents: 0,
                                    });
                                }
                            }
                            if !ex.stderr_eof && tx_room {
                                if let Some(fd) = p.stderr_fd() {
                                    pfds.push(libc::pollfd {
                                        fd,
                                        events: libc::POLLIN,
                                        revents: 0,
                                    });
                                }
                            }
                        }
                        ExecBackend::Broker(b) => {
                            let mut bev = 0i16;
                            if b.wants_rx() {
                                bev |= libc::POLLIN;
                            }
                            if b.has_pending_tx()
                                || (!ex.backend_stdin_closed
                                    && ex.stdin_off < ex.pending_stdin.len()
                                    && b.can_accept_stdin())
                            {
                                bev |= libc::POLLOUT;
                            }
                            if bev != 0 {
                                pfds.push(libc::pollfd {
                                    fd: b.raw_fd(),
                                    events: bev,
                                    revents: 0,
                                });
                            }
                        }
                    }
                }
                for fwd in &tcp_fwds {
                    if let Some(ref s) = fwd.stream {
                        let mut fev = 0i16;
                        if !fwd.peer_eof && !fwd.aborted && tx_room {
                            fev |= libc::POLLIN;
                        }
                        if fwd.tx_off < fwd.tx_buf.len() && !fwd.aborted {
                            fev |= libc::POLLOUT;
                        }
                        if fev != 0 {
                            pfds.push(libc::pollfd {
                                fd: s.as_raw_fd(),
                                events: fev,
                                revents: 0,
                            });
                        }
                    }
                }
                for ag in &agent_fwds {
                    ag.sock.push_poll_fds(&mut pfds, tx_room);
                }
                let timeout_ms: libc::c_int = if short_wait { 5 } else { 20 };
                let prc = unsafe {
                    libc::poll(pfds.as_mut_ptr(), pfds.len() as libc::nfds_t, timeout_ms)
                };
                if prc > 0
                    && (pfds[0].revents
                        & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL | POLL_PEER_HUP))
                        != 0
                    && (pfds[0].revents & libc::POLLIN) == 0
                {
                    break;
                }
            }
            #[cfg(not(unix))]
            {
                let _ = short_wait;
                std::thread::sleep(Duration::from_millis(1));
            }
        }
    }
    Ok(())
}

#[cold]
#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn run_tcp_interactive_pty(
    mut ch: TcpV2Channel,
    client_pub: [u8; 32],
    confirm_mac: [u8; 32],
    granted_caps: u32,
    session_name: String,
    target_user: Option<String>,
    allow_root_users: bool,
    shell: String,
    strict_worker_sandbox: bool,
    exec_broker: Option<ExecBrokerClient>,
    detached: SharedDetached,
    collab: SharedCollabHub,
    first_packet: (u32, u64, usize, Vec<u8>),
    aud: &ClientAudit<'_>,
    rev: &mut SessionRevocationGuard<'_>,
    stop: Arc<AtomicBool>,
) -> Result<(), RtErr> {
    let _ = ch.conn.set_nonblocking(true);
    let now = ch.epoch.elapsed().as_micros() as u64;
    let cid = ch.keys.cid;
    let (mut proc, mut sess) = open_or_attach_pty(
        &detached,
        rev.auth_store,
        &session_name,
        client_pub,
        granted_caps,
        &shell,
        strict_worker_sandbox,
        exec_broker.as_ref(),
        target_user.as_deref(),
        allow_root_users,
        ch.keys,
        1,
        confirm_mac,
        now,
    )?;
    aud.rec("tcp_pty_open", &session_name);

    let (first_ep, first_num, first_wire_len, first_plain) = first_packet;
    let _ = sess.on_decrypted_payload(first_ep, first_num, first_wire_len, &first_plain, 1, now);
    let mut last_pub_gen = sess.sync.term.mod_gen();
    let mut last_pub_exit: Option<u32> = None;
    let mut last_pub_active = true;
    let _ = publish_session_snapshot(
        &collab,
        &session_name,
        client_pub,
        vt_clean_text(&sess.sync.term),
        None,
        true,
    );

    let mut pty_buf = [0u8; 8192];
    let mut rx_buf = [0u8; 8192];
    let mut vt_replies: VecDeque<Vec<u8>> = VecDeque::new();
    let mut child_exit: Option<PtyExit> = None;
    let mut eof_seen_at_us: Option<u64> = None;
    let mut tcp_eof = false;
    let mut was_revoked = false;

    while !sess.is_closed() && !tcp_eof && !stop.load(Ordering::Relaxed) {
        let now = ch.epoch.elapsed().as_micros() as u64;
        if rev.is_revoked() {
            was_revoked = true;
            if let Ok(pkts) = sess.force_revoke_close(now) {
                let _ = ch.conn.set_nonblocking(false);
                for p in pkts {
                    let _ = write_tcp_frame(&mut ch.conn, &p);
                }
                let _ = ch.conn.flush();
            }
            let _ = ch.conn.shutdown(Shutdown::Both);
            deactivate_collab_session(&collab, &session_name, &client_pub);
            break;
        }
        if ch.pending.is_empty() {
            match poll_tcp_nb(&mut ch.conn, &mut ch.tb, &mut ch.pending, &mut rx_buf) {
                Ok(None) | Err(_) => tcp_eof = true,
                Ok(Some(_)) => {}
            }
        }
        while let Some(p) = ch.pending.pop_front() {
            let _ = sess.on_packet(&p, 1, now);
        }
        for chunk in drain_collab_input(&collab, &session_name, &client_pub) {
            let _ = proc.write_nonblocking(&chunk);
        }

        let pty_dead = pump_server_pty_step(
            &mut sess,
            &mut proc,
            &mut vt_replies,
            &mut pty_buf,
            &mut child_exit,
            &mut eof_seen_at_us,
            now,
            300_000,
        );
        sync_collab_if_dirty(
            &collab,
            &session_name,
            client_pub,
            &sess.sync.term,
            child_exit.map(|e| e.to_exit_code()),
            !pty_dead && !sess.is_closed(),
            &mut last_pub_gen,
            &mut last_pub_exit,
            &mut last_pub_active,
        );

        if let Ok(pkts) = sess.poll_tx(now) {
            let _ = ch.conn.set_nonblocking(false);
            for p in pkts {
                if write_tcp_frame(&mut ch.conn, &p).is_err() {
                    tcp_eof = true;
                    break;
                }
            }
            let _ = ch.conn.set_nonblocking(true);
        }
        std::thread::sleep(Duration::from_millis(4));
    }

    let pty_dead = child_exit.is_some() || proc.try_wait().is_some() || proc.is_eof();
    if !pty_dead && !was_revoked {
        let sync = sess.take_sync();
        store_detached(
            &detached,
            rev.auth_store,
            session_name,
            cid,
            client_pub,
            rev.identity.clone(),
            rev.last_checked_epoch,
            target_user,
            proc,
            sync,
            &stop,
        );
    }
    Ok(())
}

pub(crate) enum RelayPeer {
    Tcp(TcpStream),
    #[cfg(unix)]
    Unix(std::os::unix::net::UnixStream),
}

impl RelayPeer {
    fn prepare(&self) {
        match self {
            Self::Tcp(s) => {
                let _ = s.set_nodelay(true);
                enable_tcp_keepalive(s);
                let _ = s.set_write_timeout(Some(EXEC_IO_TIMEOUT));
                let _ = s.set_nonblocking(true);
            }
            #[cfg(unix)]
            Self::Unix(s) => {
                let _ = s.set_write_timeout(Some(EXEC_IO_TIMEOUT));
                let _ = s.set_nonblocking(true);
            }
        }
    }

    fn set_nonblocking(&self, nb: bool) {
        match self {
            Self::Tcp(s) => {
                let _ = s.set_nonblocking(nb);
            }
            #[cfg(unix)]
            Self::Unix(s) => {
                let _ = s.set_nonblocking(nb);
            }
        }
    }

    fn shutdown_write(&self) {
        match self {
            Self::Tcp(s) => {
                let _ = s.shutdown(Shutdown::Write);
            }
            #[cfg(unix)]
            Self::Unix(s) => {
                let _ = s.shutdown(Shutdown::Write);
            }
        }
    }

    fn shutdown_both(&self) {
        match self {
            Self::Tcp(s) => {
                let _ = s.shutdown(Shutdown::Both);
            }
            #[cfg(unix)]
            Self::Unix(s) => {
                let _ = s.shutdown(Shutdown::Both);
            }
        }
    }

    fn read_buf(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self {
            Self::Tcp(s) => s.read(buf),
            #[cfg(unix)]
            Self::Unix(s) => s.read(buf),
        }
    }

    fn write_all_buf(&mut self, data: &[u8]) -> std::io::Result<()> {
        match self {
            Self::Tcp(s) => s.write_all(data),
            #[cfg(unix)]
            Self::Unix(s) => s.write_all(data),
        }
    }

    #[cfg(unix)]
    fn as_raw_fd(&self) -> std::os::fd::RawFd {
        use std::os::fd::AsRawFd;
        match self {
            Self::Tcp(s) => s.as_raw_fd(),
            Self::Unix(s) => s.as_raw_fd(),
        }
    }
}

fn wait_relay_peer(mote_conn: &TcpStream, raw_peer: &RelayPeer, mote_eof: bool, peer_eof: bool) {
    #[cfg(unix)]
    {
        use std::os::fd::AsRawFd;
        let timeout = Duration::from_millis(50);
        match (!mote_eof, !peer_eof) {
            (true, true) => {
                let _ = crate::pty_sys::poll_two(
                    mote_conn.as_raw_fd(),
                    Some(raw_peer.as_raw_fd()),
                    timeout,
                );
            }
            (true, false) => {
                let _ = crate::pty_sys::poll_two(mote_conn.as_raw_fd(), None, timeout);
            }
            (false, true) => {
                let _ = crate::pty_sys::poll_two(raw_peer.as_raw_fd(), None, timeout);
            }
            (false, false) => {}
        }
    }
    #[cfg(windows)]
    {
        let _ = (mote_conn, raw_peer, mote_eof, peer_eof);
        std::thread::sleep(Duration::from_millis(2));
    }
}

/// Unified encrypted MOTE/2 relay loop shared by TCP `-L`/`-R`, SOCKS5 `-D`, ProxyJump `-J`,
/// and Unix domain socket forwarding (`CHAN_KIND_UNIX_FWD`).
#[cold]
#[inline(never)]
pub(crate) fn relay_encrypted_peer(
    mut ch: TcpV2Channel,
    mut raw_peer: RelayPeer,
    chan_id: u64,
    stop: Arc<AtomicBool>,
    mut rev: Option<&mut SessionRevocationGuard<'_>>,
) -> Result<(), RtErr> {
    let _ = ch.conn.set_nodelay(true);
    enable_tcp_keepalive(&ch.conn);
    let _ = ch.conn.set_write_timeout(Some(EXEC_IO_TIMEOUT));
    let _ = ch.conn.set_nonblocking(true);
    raw_peer.prepare();

    let mut peer_rx = [0u8; MAX_TCP_EXT_DATA];
    let mut peer_eof = false;
    let mut mote_eof = false;
    let mut last_activity = Instant::now();
    let mut last_mote_rx = Instant::now();
    let mut last_mote_tx = Instant::now();

    while !stop.load(Ordering::Relaxed) && !(peer_eof && mote_eof) {
        if rev.as_deref_mut().is_some_and(SessionRevocationGuard::is_revoked) {
            let _ = ch.conn.set_nonblocking(false);
            let _ = ch.send_frame(&Mote2Frame::ChanClose {
                chan_id,
                code: 0x1000_006F,
            });
            let _ = ch.conn.flush();
            let _ = ch.conn.shutdown(Shutdown::Both);
            raw_peer.shutdown_both();
            return Ok(());
        }
        if last_activity.elapsed() >= FWD_IDLE_TIMEOUT {
            return Err(RtErr::Msg("port forward idle timeout"));
        }
        if !mote_eof && last_mote_rx.elapsed() >= TUNNEL_DEAD_PEER_TIMEOUT {
            return Err(RtErr::Msg("port forward keepalive timeout (dead peer)"));
        }
        let mut did_work = false;

        if !mote_eof && last_mote_tx.elapsed() >= TUNNEL_KEEPALIVE_INTERVAL {
            let _ = ch.conn.set_nonblocking(false);
            let res = ch.send_frame(&Mote2Frame::ChanData {
                chan_id,
                offset: TUNNEL_KEEPALIVE_OFFSET,
                eof: false,
                data: Vec::new(),
            });
            let _ = ch.conn.set_nonblocking(true);
            if res.is_err() {
                break;
            }
            last_mote_tx = Instant::now();
            did_work = true;
        }

        // Encrypted Mote -> raw peer
        if !mote_eof {
            if ch.pending.is_empty() {
                match ch.poll_read_nonblocking() {
                    Ok(None) => {
                        mote_eof = true;
                        did_work = true;
                        raw_peer.shutdown_write();
                    }
                    Ok(Some(0)) => {}
                    Ok(Some(_)) => {
                        did_work = true;
                        last_mote_rx = Instant::now();
                    }
                    Err(_) => {
                        mote_eof = true;
                        peer_eof = true;
                    }
                }
            }
            while let Some(p) = ch.pending.pop_front() {
                did_work = true;
                last_mote_rx = Instant::now();
                match ch.open_pkt(&p)? {
                    Mote2Frame::ChanData {
                        chan_id: cid,
                        offset,
                        eof,
                        data,
                    } if cid == chan_id => {
                        if offset == TUNNEL_KEEPALIVE_OFFSET && !eof && data.is_empty() {
                            continue;
                        }
                        last_activity = Instant::now();
                        if !data.is_empty() {
                            raw_peer.set_nonblocking(false);
                            if raw_peer.write_all_buf(&data).is_err() {
                                mote_eof = true;
                                peer_eof = true;
                                break;
                            }
                            raw_peer.set_nonblocking(true);
                        }
                        if eof {
                            mote_eof = true;
                            raw_peer.shutdown_write();
                            break;
                        }
                    }
                    Mote2Frame::ChanClose { chan_id: cid, .. } if cid == chan_id => {
                        mote_eof = true;
                        peer_eof = true;
                        break;
                    }
                    _ => return Err(RtErr::Msg("unexpected relay frame")),
                }
            }
        }

        // Raw peer -> encrypted Mote
        if !peer_eof {
            match raw_peer.read_buf(&mut peer_rx) {
                Ok(0) => {
                    peer_eof = true;
                    did_work = true;
                    last_activity = Instant::now();
                    last_mote_tx = Instant::now();
                    let _ = ch.conn.set_nonblocking(false);
                    let _ = ch.send_frame(&Mote2Frame::ChanData {
                        chan_id,
                        offset: 0,
                        eof: true,
                        data: Vec::new(),
                    });
                    let _ = ch.conn.set_nonblocking(true);
                }
                Ok(n) => {
                    did_work = true;
                    last_activity = Instant::now();
                    last_mote_tx = Instant::now();
                    let _ = ch.conn.set_nonblocking(false);
                    if ch
                        .send_frame(&Mote2Frame::ChanData {
                            chan_id,
                            offset: 0,
                            eof: false,
                            data: peer_rx[..n].to_vec(),
                        })
                        .is_err()
                    {
                        mote_eof = true;
                        peer_eof = true;
                    }
                    let _ = ch.conn.set_nonblocking(true);
                }
                Err(e) if is_would_block(&e) => {}
                Err(_) => {
                    peer_eof = true;
                    mote_eof = true;
                }
            }
        }

        if !did_work && !(peer_eof && mote_eof) {
            wait_relay_peer(&ch.conn, &raw_peer, mote_eof, peer_eof);
        }
    }

    let _ = ch.conn.set_nonblocking(false);
    let _ = ch.send_frame(&Mote2Frame::ChanClose { chan_id, code: 0 });
    let _ = ch.conn.flush();
    Ok(())
}

/// Shared worker spawn for `-L` TCP, `-L` Unix, and `-J` ProxyJump forwarding channels.
#[inline(never)]
#[allow(clippy::too_many_arguments)]
pub(crate) fn spawn_fwd_channel(
    slot: ActiveSlotGuard,
    target_spec: String,
    key_or_agent: String,
    expected_server_pub: [u8; 32],
    cert_bytes: Vec<u8>,
    session_tag: &'static str,
    chan_kind: u8,
    target_host: String,
    target_port: u16,
    local_peer: RelayPeer,
    stop: Arc<AtomicBool>,
) {
    std::thread::spawn(move || {
        let _slot = slot;
        if let Ok((mut ch, _)) = connect_pq_tcp_with_cert(
            &target_spec,
            4443,
            &key_or_agent,
            expected_server_pub,
            CAP_PORT_FWD,
            session_tag,
            &cert_bytes,
        ) {
            if ch
                .send_frame(&Mote2Frame::ChanOpen {
                    chan_id: 1,
                    kind: chan_kind,
                    target_host,
                    target_port,
                })
                .is_ok()
            {
                let _ = relay_encrypted_peer(ch, local_peer, 1, stop, None);
            }
        }
    });
}

#[cold]
#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn run_tcp_accept_loop(
    listener: TcpListener,
    host_signer: HostSigner,
    auth_store: SharedAuthStore,
    audit_log: Option<Arc<PersistentAuditLog>>,
    collab: SharedCollabHub,
    strict_worker_sandbox: bool,
    allow_root_users: bool,
    max_cp_bytes: u64,
    exec_broker: Option<ExecBrokerClient>,
    sh: String,
    det: SharedDetached,
    drain_timeout: Duration,
    st: Arc<AtomicBool>,
    has_udp: bool,
) {
    let active_tcp = Arc::new(AtomicUsize::new(0));
    let force_stop = Arc::new(AtomicBool::new(false));
    let mut last_reap = Instant::now();
    let mut last_detached_purge_epoch = snapshot_auth_with_policies_and_epoch(&auth_store).5;
    let mut drain_buf = [0u8; 4096];
    while !check_daemon_stop(&st) {
        let _ = poll_and_log_sighup(&auth_store);
        purge_revoked_detached(
            &det,
            &auth_store,
            &audit_log,
            &host_signer,
            &collab,
            &mut last_detached_purge_epoch,
        );
        match listener.accept() {
            Ok((conn, _)) => {
                let _ = conn.set_nonblocking(false);
                let Some(slot) = ActiveSlotGuard::try_acquire(&active_tcp, MAX_TCP_CLIENTS) else {
                    drop(conn);
                    continue;
                };
                let signer_c = host_signer.clone_signer();
                let astore_c = auth_store.clone();
                let (a, sk, ku, kp, c, snap_ep) =
                    snapshot_auth_with_policies_and_epoch(&auth_store);
                let alog = audit_log.clone();
                let col_c = collab.clone();
                let brk_c = exec_broker.clone();
                let shell_c = sh.clone();
                let det_c = det.clone();
                let st_accept = st.clone();
                let st_sess = force_stop.clone();
                std::thread::spawn(move || {
                    let _slot = slot;
                    if let Err(e) = handle_tcp_client(
                        conn,
                        signer_c,
                        astore_c,
                        a,
                        sk,
                        ku,
                        kp,
                        c,
                        snap_ep,
                        alog,
                        col_c,
                        strict_worker_sandbox,
                        allow_root_users,
                        max_cp_bytes,
                        brk_c,
                        shell_c,
                        det_c,
                        st_accept,
                        st_sess,
                    ) {
                        eprintln!("mote-daemon: tcp session closed: {}", fmt_rt_err(e));
                    }
                });
            }
            Err(e) if is_would_block(&e) => {
                if !has_udp && last_reap.elapsed() >= Duration::from_millis(250) {
                    reap_detached(&det, &mut drain_buf);
                    last_reap = Instant::now();
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(_) => break,
        }
    }

    // Stop accepting new TCP connections immediately while allowing active workers to drain.
    drop(listener);
    let in_flight = active_tcp.load(Ordering::Acquire);
    if in_flight > 0 && !drain_timeout.is_zero() {
        eprintln!(
            "mote-daemon: draining {in_flight} active TCP session(s) (timeout={}s)",
            drain_timeout.as_secs()
        );
        let drain_start = Instant::now();
        while active_tcp.load(Ordering::Acquire) > 0
            && !is_force_stop_signal()
            && drain_start.elapsed() < drain_timeout
        {
            std::thread::sleep(Duration::from_millis(10));
        }
    }
    force_stop.store(true, Ordering::Release);
    if active_tcp.load(Ordering::Acquire) > 0 {
        let unwind_start = Instant::now();
        while active_tcp.load(Ordering::Acquire) > 0
            && unwind_start.elapsed() < Duration::from_millis(250)
        {
            std::thread::sleep(Duration::from_millis(5));
        }
    }
}

/// Start the unified multi-session Mote daemon (UDP + TCP simultaneously).
pub fn run_daemon(cfg: DaemonConfig) -> Result<(), String> {
    run_daemon_with_options(cfg, DaemonOptions::default())
}

/// Start the unified multi-session Mote daemon with v0.3 operational options
/// (`SIGHUP` hot-reload paths, persistent signed JSONL audit log, `--run-as`, `--sandbox`).
pub fn run_daemon_with_options(cfg: DaemonConfig, opts: DaemonOptions) -> Result<(), String> {
    run_daemon_inner(cfg, opts).map_err(fmt_rt_err)
}

#[cold]
#[inline(never)]
fn run_daemon_inner(cfg: DaemonConfig, opts: DaemonOptions) -> Result<(), RtErr> {
    if cfg.authorized_clients.is_empty()
        && opts.authorized_sk_clients.is_empty()
        && cfg.trusted_cas.is_empty()
        && opts.authorized_keys_command.is_none()
    {
        return Err(RtErr::Msg(
            "daemon requires at least one authorized key, CA, or --authorized-keys-command",
        ));
    }
    if let Some(ref ac) = opts.authorized_keys_command {
        if ac.command.as_os_str().is_empty() || !ac.command.is_absolute() {
            return Err(RtErr::Msg("--authorized-keys-command must be an absolute path"));
        }
        if let Some(ref u) = ac.user {
            crate::openssh_compat::validate_target_os_user(u, opts.allow_root_users)?;
        }
        #[cfg(unix)]
        if opts.run_as_user.is_none() && !opts.strict_worker_sandbox {
            let euid = unsafe { libc::geteuid() };
            crate::v03_ops::validate_auth_cmd_root_policy(
                euid,
                ac.user.as_deref(),
                opts.allow_root_users,
            )
            .map_err(RtErr::Owned)?;
        }
    }
    let host_signer = if let Some(ref brk) = opts.exec_broker {
        if let Some(host_pub) = brk.host_public_key() {
            HostSigner::Broker {
                public: host_pub,
                broker: brk.clone(),
            }
        } else if opts.strict_worker_sandbox {
            return Err(RtErr::Msg(
                "privsep worker requires Monitor host-key signing broker (MHS1)",
            ));
        } else {
            HostSigner::Local(IdentityKey::from_seed(*cfg.server_id_seed))
        }
    } else if opts.strict_worker_sandbox {
        return Err(RtErr::Msg("privsep worker requires Monitor broker"));
    } else {
        HostSigner::Local(IdentityKey::from_seed(*cfg.server_id_seed))
    };
    let server_pub = host_signer.public();
    let host_pub = hex_encode(&server_pub);
    let host_fp = crate::openssh_compat::format_openssh_fingerprint_sha256(&server_pub);
    let detached: SharedDetached = Arc::new(Mutex::new(Vec::new()));
    let mode_label = if opts.strict_worker_sandbox {
        "privsep-worker"
    } else if opts.sandbox {
        "sandbox"
    } else {
        "standard"
    };
    eprintln!(
        "mote-daemon v{} starting (mode={mode_label}, keys={}, sk={}, cas={}, fp={host_fp})",
        env!("CARGO_PKG_VERSION"),
        cfg.authorized_clients.len(),
        opts.authorized_sk_clients.len(),
        cfg.trusted_cas.len(),
    );

    // Install SIGHUP handler early so reload signals before socket setup never terminate the daemon.
    install_sighup_handler();

    // Bind sockets BEFORE dropping privileges so privileged ports (e.g., 443) succeed.
    let udp_sock = if let Some(udp_addr) = cfg.udp_bind {
        let sock = UdpSocket::bind(udp_addr).map_err(|e| RtErr::Io("bind udp", e))?;
        sock.set_nonblocking(true)
            .map_err(|e| RtErr::Io("udp nonblocking", e))?;
        let local = sock.local_addr().map_err(|e| RtErr::Io("udp local", e))?;
        eprintln!("mote-daemon: UDP {} pub={host_pub}", fmt_sock_addr(local));
        Some(sock)
    } else {
        None
    };

    let tcp_listener = if let Some(tcp_addr) = cfg.tcp_bind {
        let listener = TcpListener::bind(tcp_addr).map_err(|e| RtErr::Io("bind tcp", e))?;
        listener
            .set_nonblocking(true)
            .map_err(|e| RtErr::Io("tcp nonblocking", e))?;
        let local = listener
            .local_addr()
            .map_err(|e| RtErr::Io("tcp local", e))?;
        eprintln!("mote-daemon: TCP {} pub={host_pub}", fmt_sock_addr(local));
        Some(listener)
    } else {
        None
    };

    let audit_log = if opts.strict_worker_sandbox {
        // Under --privsep, the Monitor owns `audit.jsonl` and its `(seq, prev_hash)` chain;
        // the worker never opens `--audit-log` and routes structured audit events over `MAU1`.
        opts.exec_broker
            .as_ref()
            .map(|brk| Arc::new(PersistentAuditLog::from_broker(brk.clone())))
    } else {
        match opts.audit_log_path {
            Some(ref p) => Some(Arc::new(
                PersistentAuditLog::open_verified(p, &server_pub).map_err(RtErr::Owned)?,
            )),
            None => None,
        }
    };

    if let Some(ref user) = opts.run_as_user {
        drop_privileges_to_user(user).map_err(RtErr::Owned)?;
    }
    if opts.strict_worker_sandbox {
        apply_process_hardening(!cfg!(windows)).map_err(RtErr::Owned)?;
        apply_strict_worker_sandbox().map_err(RtErr::Owned)?;
        eprintln!(
            "mote-daemon: privsep worker locked (no-exec/no-fork; host-key + exec + PTY + cp via Monitor broker)"
        );
    } else if opts.sandbox {
        apply_process_hardening(true).map_err(RtErr::Owned)?;
        apply_daemon_seccomp().map_err(RtErr::Owned)?;
    } else {
        apply_process_hardening(false).map_err(RtErr::Owned)?;
    }

    for b in &opts.key_users {
        crate::openssh_compat::validate_target_os_user(&b.target_user, opts.allow_root_users)?;
    }
    let allow_root_users = opts.allow_root_users;
    let max_cp_bytes = opts.max_cp_bytes.unwrap_or(MAX_CP_FILE_BYTES);
    let drain_timeout = Duration::from_secs(
        opts.drain_timeout_secs
            .unwrap_or(DEFAULT_DRAIN_TIMEOUT_SECS)
            .min(MAX_DRAIN_TIMEOUT_SECS),
    );
    let auth_store: SharedAuthStore = Arc::new(std::sync::RwLock::new(AuthStore {
        authorized_clients: cfg.authorized_clients,
        authorized_sk_clients: opts.authorized_sk_clients,
        key_users: opts.key_users,
        key_policies: opts.key_policies,
        trusted_cas: cfg.trusted_cas,
        auth_path: opts.auth_path,
        ca_path: opts.ca_path,
        auth_cmd: opts.authorized_keys_command,
        auth_cmd_broker: opts.exec_broker.clone(),
        auth_cmd_cache: SharedAuthCmdCache::default(),
        strict_worker_sandbox: opts.strict_worker_sandbox,
        allow_root_users,
        reloaded_epoch: current_reload_epoch(),
    }));
    let collab = new_shared_collab_hub();
    let strict_worker = opts.strict_worker_sandbox;

    let has_udp = udp_sock.is_some();
    let udp_broker = opts.exec_broker.clone();
    let udp_handle = udp_sock.map(|sock| {
        let udp_signer = host_signer.clone_signer();
        let astore = auth_store.clone();
        let alog = audit_log.clone();
        let col = collab.clone();
        let sh = cfg.shell.clone();
        let det = detached.clone();
        let st = cfg.stop.clone();
        std::thread::spawn(move || {
            let _ = run_udp_daemon_loop(
                sock,
                udp_signer,
                astore,
                alog,
                col,
                strict_worker,
                allow_root_users,
                udp_broker,
                sh,
                det,
                drain_timeout,
                st,
            );
        })
    });

    if let Some(listener) = tcp_listener {
        run_tcp_accept_loop(
            listener,
            host_signer,
            auth_store,
            audit_log,
            collab,
            strict_worker,
            allow_root_users,
            max_cp_bytes,
            opts.exec_broker,
            cfg.shell,
            detached.clone(),
            drain_timeout,
            cfg.stop,
            has_udp,
        );
    }

    if let Some(h) = udp_handle {
        let _ = h.join();
    }
    if let Ok(mut list) = detached.lock() {
        list.clear();
    }
    Ok(())
}

/// Interactive PQ PTY client running over TCP/443 fallback transport.
pub fn run_live_tcp_client(
    target_spec: &str,
    key_or_agent: &str,
    expected_server_pub: [u8; 32],
    session_name: &str,
) -> Result<u8, String> {
    run_live_tcp_client_with_cert(target_spec, key_or_agent, expected_server_pub, session_name, &[])
}

pub fn run_live_tcp_client_with_cert(
    target_spec: &str,
    key_or_agent: &str,
    expected_server_pub: [u8; 32],
    session_name: &str,
    cert_bytes: &[u8],
) -> Result<u8, String> {
    run_live_tcp_client_with_cert_timeout(
        target_spec,
        key_or_agent,
        expected_server_pub,
        session_name,
        cert_bytes,
        None,
    )
}

pub(crate) fn run_live_tcp_client_with_cert_timeout(
    target_spec: &str,
    key_or_agent: &str,
    expected_server_pub: [u8; 32],
    session_name: &str,
    cert_bytes: &[u8],
    timeout_override: Option<Duration>,
) -> Result<u8, String> {
    run_live_tcp_client_inner(
        target_spec,
        key_or_agent,
        expected_server_pub,
        session_name,
        cert_bytes,
        timeout_override,
    )
    .map_err(fmt_rt_err)
}

#[cold]
#[inline(never)]
fn run_live_tcp_client_inner(
    target_spec: &str,
    key_or_agent: &str,
    expected_server_pub: [u8; 32],
    session_name: &str,
    cert_bytes: &[u8],
    timeout_override: Option<Duration>,
) -> Result<u8, RtErr> {
    let tty = LocalTty::enter_raw().map_err(|e| RtErr::Io("tty", e))?;
    let mut ui = ClientTtyDriver::new(&tty);

    let (mut ch, cc_pkt) = connect_pq_tcp_with_cert_timeout(
        target_spec,
        4443,
        key_or_agent,
        expected_server_pub,
        CAP_ALL_INTERACTIVE,
        session_name,
        cert_bytes,
        timeout_override,
    )?;
    let now_est = ch.epoch.elapsed().as_micros() as u64;
    let mut cli = ClientSession::from_v2(
        ch.keys,
        expected_server_pub,
        cc_pkt,
        ui.rows,
        ui.cols,
        now_est,
    );
    cli.confirmed_by_server = true;
    cli.send_resize(ui.rows, ui.cols, now_est);
    let _ = ch.conn.set_nonblocking(true);
    let mut rx_buf = [0u8; 8192];

    let mut saw_server_pkt = false;
    while !cli.is_closed() {
        let now = ch.epoch.elapsed().as_micros() as u64;
        ui.step_input(&tty, &mut cli, now);

        if let Ok(pkts) = cli.poll_tx(now) {
            let _ = ch.conn.set_nonblocking(false);
            for p in pkts {
                if write_tcp_frame(&mut ch.conn, &p).is_err() {
                    if !saw_server_pkt {
                        return Err(RtErr::Msg(
                            "interactive PTY closed by server (if server uses --privsep, switch to --sandbox)",
                        ));
                    }
                    return Err(RtErr::Msg("tcp write failed"));
                }
            }
            let _ = ch.conn.set_nonblocking(true);
        }
        match poll_tcp_nb(&mut ch.conn, &mut ch.tb, &mut ch.pending, &mut rx_buf) {
            Ok(None) | Err(_) => break,
            Ok(Some(_)) => {
                while let Some(p) = ch.pending.pop_front() {
                    if let Ok(evs) = cli.on_packet(&p, now) {
                        saw_server_pkt = true;
                        ui.on_events(evs);
                    }
                }
            }
        }
        ui.render(&tty, &cli);
        std::thread::sleep(Duration::from_millis(4));
    }
    match cli.lifecycle {
        Lifecycle::Closed { exit_code, .. } => Ok(exit_code.min(255) as u8),
        _ if !saw_server_pkt => Err(RtErr::Msg(
            "interactive PTY closed by server (if server uses --privsep, switch to --sandbox)",
        )),
        _ => Ok(0),
    }
}

/// Local port forwarding (`-L local_bind:dst_host:dst_port`) over encrypted PQ Mote tunnel.
pub fn run_local_port_forward(
    local_bind: SocketAddr,
    dst_host: &str,
    dst_port: u16,
    target_spec: &str,
    key_or_agent: &str,
    expected_server_pub: [u8; 32],
    stop: Arc<AtomicBool>,
) -> Result<(), String> {
    run_local_port_forward_with_cert(
        local_bind,
        dst_host,
        dst_port,
        target_spec,
        key_or_agent,
        expected_server_pub,
        &[],
        stop,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn run_local_port_forward_with_cert(
    local_bind: SocketAddr,
    dst_host: &str,
    dst_port: u16,
    target_spec: &str,
    key_or_agent: &str,
    expected_server_pub: [u8; 32],
    cert_bytes: &[u8],
    stop: Arc<AtomicBool>,
) -> Result<(), String> {
    run_local_port_forward_inner(
        local_bind,
        dst_host,
        dst_port,
        target_spec,
        key_or_agent,
        expected_server_pub,
        cert_bytes,
        stop,
    )
    .map_err(fmt_rt_err)
}

/// Shared TCP forward accept loop used by both `-L` local forward and `-J` ProxyJump.
#[inline(never)]
#[allow(clippy::too_many_arguments)]
pub(crate) fn run_tcp_fwd_accept_loop(
    listener: TcpListener,
    target_spec: &str,
    key_or_agent: &str,
    expected_server_pub: [u8; 32],
    cert_bytes: &[u8],
    session_tag: &'static str,
    dst_host: &str,
    dst_port: u16,
    stop: Arc<AtomicBool>,
    poll_ms: u64,
) -> Result<(), RtErr> {
    let active_fwd = Arc::new(AtomicUsize::new(0));
    while !stop.load(Ordering::Relaxed) {
        match listener.accept() {
            Ok((local_conn, _)) => {
                let _ = local_conn.set_nonblocking(false);
                let Some(slot) = ActiveSlotGuard::try_acquire(&active_fwd, MAX_FWD_CONNS) else {
                    drop(local_conn);
                    continue;
                };
                spawn_fwd_channel(
                    slot,
                    target_spec.to_owned(),
                    key_or_agent.to_owned(),
                    expected_server_pub,
                    cert_bytes.to_vec(),
                    session_tag,
                    CHAN_KIND_TCP_FWD,
                    dst_host.to_owned(),
                    dst_port,
                    RelayPeer::Tcp(local_conn),
                    stop.clone(),
                );
            }
            Err(e) if is_would_block(&e) => {
                std::thread::sleep(Duration::from_millis(poll_ms));
            }
            Err(e) => return Err(RtErr::Io("local accept", e)),
        }
    }
    Ok(())
}

#[cold]
#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn run_local_port_forward_inner(
    local_bind: SocketAddr,
    dst_host: &str,
    dst_port: u16,
    target_spec: &str,
    key_or_agent: &str,
    expected_server_pub: [u8; 32],
    cert_bytes: &[u8],
    stop: Arc<AtomicBool>,
) -> Result<(), RtErr> {
    if dst_port == 0 {
        return Err(RtErr::Msg("invalid forward target port 0"));
    }
    validate_fwd_host(dst_host)?;
    let listener =
        TcpListener::bind(local_bind).map_err(|e| RtErr::Io("local forward bind", e))?;
    let _ = listener.set_nonblocking(true);
    let actual_bind = listener
        .local_addr()
        .map_err(|e| RtErr::Io("local_addr", e))?;
    if !client_quiet_mode() {
        eprintln!(
            "mote-forward: -L {} -> {dst_host}:{dst_port}",
            fmt_sock_addr(actual_bind)
        );
    }
    run_tcp_fwd_accept_loop(
        listener,
        target_spec,
        key_or_agent,
        expected_server_pub,
        cert_bytes,
        "fwd",
        dst_host,
        dst_port,
        stop,
        10,
    )
}

/// Remote port forwarding (`-R remote_bind_ip:remote_bind_port:local_dst_host:local_dst_port`).
#[allow(clippy::too_many_arguments)]
pub fn run_remote_port_forward(
    remote_bind_ip: &str,
    remote_bind_port: u16,
    local_dst_host: &str,
    local_dst_port: u16,
    target_spec: &str,
    key_or_agent: &str,
    expected_server_pub: [u8; 32],
    stop: Arc<AtomicBool>,
) -> Result<(), String> {
    run_remote_port_forward_with_cert(
        remote_bind_ip,
        remote_bind_port,
        local_dst_host,
        local_dst_port,
        target_spec,
        key_or_agent,
        expected_server_pub,
        &[],
        stop,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn run_remote_port_forward_with_cert(
    remote_bind_ip: &str,
    remote_bind_port: u16,
    local_dst_host: &str,
    local_dst_port: u16,
    target_spec: &str,
    key_or_agent: &str,
    expected_server_pub: [u8; 32],
    cert_bytes: &[u8],
    stop: Arc<AtomicBool>,
) -> Result<(), String> {
    run_remote_port_forward_inner(
        remote_bind_ip,
        remote_bind_port,
        local_dst_host,
        local_dst_port,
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
fn run_remote_port_forward_inner(
    remote_bind_ip: &str,
    remote_bind_port: u16,
    local_dst_host: &str,
    local_dst_port: u16,
    target_spec: &str,
    key_or_agent: &str,
    expected_server_pub: [u8; 32],
    cert_bytes: &[u8],
    stop: Arc<AtomicBool>,
) -> Result<(), RtErr> {
    if local_dst_port == 0 {
        return Err(RtErr::Msg("invalid local target port 0"));
    }
    validate_fwd_host(remote_bind_ip)?;
    validate_fwd_host(local_dst_host)?;
    let (mut ch, _) = connect_pq_tcp_with_cert(
        target_spec,
        4443,
        key_or_agent,
        expected_server_pub,
        CAP_PORT_FWD,
        "rfwd",
        cert_bytes,
    )?;
    ch.send_frame(&Mote2Frame::ChanOpen {
        chan_id: 1,
        kind: CHAN_KIND_REV_FWD,
        target_host: remote_bind_ip.to_owned(),
        target_port: remote_bind_port,
    })?;

    let _ = ch.conn.set_read_timeout(Some(client_connect_timeout()));
    match ch.recv_frame()? {
        None => return Err(RtErr::Msg("rfwd closed before bind ack")),
        Some(Mote2Frame::ChanClose {
            chan_id: 1,
            code: POLICY_DENIED_CHAN_CODE,
        }) => return Err(RtErr::Msg("reverse forward denied by server policy")),
        Some(Mote2Frame::ChanData {
            chan_id: 1,
            eof: false,
            ..
        }) => {}
        Some(_) => return Err(RtErr::Msg("invalid reverse forward bind ack")),
    }
    let _ = ch.conn.set_read_timeout(Some(EXEC_IO_TIMEOUT));

    let local_addr = resolve_host_addr(local_dst_host, local_dst_port)?;
    run_rev_fwd_mux(ch, 1, None, Some(local_addr), None, stop)
}

/// Encrypted, SHA-256 verified file upload (`mote cp local_path host:remote_path`).
pub fn run_cp_upload(
    local_path: &str,
    target_spec: &str,
    remote_path: &str,
    key_or_agent: &str,
    expected_server_pub: [u8; 32],
) -> Result<(u64, [u8; 32]), String> {
    run_cp_upload_with_cert(
        local_path,
        target_spec,
        remote_path,
        key_or_agent,
        expected_server_pub,
        &[],
    )
}

pub fn run_cp_upload_with_cert(
    local_path: &str,
    target_spec: &str,
    remote_path: &str,
    key_or_agent: &str,
    expected_server_pub: [u8; 32],
    cert_bytes: &[u8],
) -> Result<(u64, [u8; 32]), String> {
    run_cp_upload_inner(
        local_path,
        target_spec,
        remote_path,
        key_or_agent,
        expected_server_pub,
        cert_bytes,
    )
    .map_err(fmt_rt_err)
}

#[inline(never)]
fn verify_cp_upload_receipt(
    ch: &mut TcpV2Channel,
    total: u64,
    local_sha: [u8; 32],
) -> Result<(u64, [u8; 32]), RtErr> {
    match ch.recv_frame()? {
        None => Err(RtErr::Msg("unexpected EOF waiting for SHA-256 receipt")),
        Some(Mote2Frame::ChanClose { chan_id: 1, code }) if code != 0 => Err(cp_code_to_err(code)),
        Some(Mote2Frame::ChanData {
            chan_id: 1,
            offset,
            eof: true,
            data,
        }) => {
            if offset != total || data.len() != 32 {
                return Err(RtErr::Msg("invalid SHA-256 receipt"));
            }
            let mut remote_sha = [0u8; 32];
            remote_sha.copy_from_slice(&data);
            if !ct_eq_32(&local_sha, &remote_sha) {
                return Err(RtErr::Msg("SHA-256 mismatch on remote upload"));
            }
            Ok((total, local_sha))
        }
        Some(_) => Err(RtErr::Msg("unexpected cp receipt frame")),
    }
}

#[inline(never)]
fn open_cp_channel(
    target_spec: &str,
    key_or_agent: &str,
    expected_server_pub: [u8; 32],
    cert_bytes: &[u8],
    session_tag: &'static str,
    remote_path: &str,
    mode: u16,
) -> Result<TcpV2Channel, RtErr> {
    let (mut ch, _) = connect_pq_tcp_with_cert(
        target_spec,
        4443,
        key_or_agent,
        expected_server_pub,
        CAP_BULK_CP,
        session_tag,
        cert_bytes,
    )?;
    ch.send_frame(&Mote2Frame::ChanOpen {
        chan_id: 1,
        kind: CHAN_KIND_BULK_CP,
        target_host: remote_path.to_owned(),
        target_port: mode,
    })?;
    Ok(ch)
}

#[cold]
#[inline(never)]
fn run_cp_upload_inner(
    local_path: &str,
    target_spec: &str,
    remote_path: &str,
    key_or_agent: &str,
    expected_server_pub: [u8; 32],
    cert_bytes: &[u8],
) -> Result<(u64, [u8; 32]), RtErr> {
    let _ = validate_cp_path(remote_path)?;
    let src_path = Path::new(local_path);
    let meta = fs::metadata(src_path).map_err(|e| RtErr::Io("cp stat", e))?;
    if !meta.is_file() {
        return Err(RtErr::Msg("cp source is not a regular file"));
    }

    let mut ch = open_cp_channel(
        target_spec,
        key_or_agent,
        expected_server_pub,
        cert_bytes,
        "cp",
        remote_path,
        CP_MODE_UPLOAD,
    )?;
    let (total, local_sha) = match send_cp_from_file(&mut ch, src_path, 1, MAX_CP_FILE_BYTES, false, None) {
        Ok(ok) => ok,
        Err(send_err) => {
            if let Ok(Some(Mote2Frame::ChanClose { chan_id: 1, code })) = ch.recv_frame() {
                if code != 0 {
                    return Err(cp_code_to_err(code));
                }
            }
            return Err(send_err);
        }
    };
    verify_cp_upload_receipt(&mut ch, total, local_sha)
}

/// Resumable, SHA-256 prefix-verified file upload (`mote cp --resume local_path host:remote_path`).
/// Returns `(resumed_from_offset, total_bytes, full_sha256)`.
pub fn run_cp_upload_resume(
    local_path: &str,
    target_spec: &str,
    remote_path: &str,
    key_or_agent: &str,
    expected_server_pub: [u8; 32],
) -> Result<(u64, u64, [u8; 32]), String> {
    run_cp_upload_resume_with_cert(
        local_path,
        target_spec,
        remote_path,
        key_or_agent,
        expected_server_pub,
        &[],
    )
}

pub fn run_cp_upload_resume_with_cert(
    local_path: &str,
    target_spec: &str,
    remote_path: &str,
    key_or_agent: &str,
    expected_server_pub: [u8; 32],
    cert_bytes: &[u8],
) -> Result<(u64, u64, [u8; 32]), String> {
    run_cp_upload_resume_inner(
        local_path,
        target_spec,
        remote_path,
        key_or_agent,
        expected_server_pub,
        cert_bytes,
    )
    .map_err(fmt_rt_err)
}

#[cold]
#[inline(never)]
fn run_cp_upload_resume_inner(
    local_path: &str,
    target_spec: &str,
    remote_path: &str,
    key_or_agent: &str,
    expected_server_pub: [u8; 32],
    cert_bytes: &[u8],
) -> Result<(u64, u64, [u8; 32]), RtErr> {
    let _ = validate_cp_path(remote_path)?;
    let src_path = Path::new(local_path);
    let meta = fs::metadata(src_path).map_err(|e| RtErr::Io("cp stat", e))?;
    if !meta.is_file() {
        return Err(RtErr::Msg("cp source is not a regular file"));
    }

    let mut ch = open_cp_channel(
        target_spec,
        key_or_agent,
        expected_server_pub,
        cert_bytes,
        "cp",
        remote_path,
        CP_MODE_UPLOAD_RESUME,
    )?;
    let _ = ch.conn.flush();

    let (remote_offset, remote_prefix) = match ch.recv_frame()? {
        None => return Err(RtErr::Msg("unexpected EOF waiting for upload resume state")),
        Some(Mote2Frame::ChanClose { chan_id: 1, code }) if code != 0 => {
            return Err(cp_code_to_err(code));
        }
        Some(Mote2Frame::ChanData {
            chan_id: 1,
            offset,
            eof: false,
            data,
        }) => (offset, data),
        Some(_) => return Err(RtErr::Msg("unexpected frame waiting for upload resume state")),
    };

    if remote_offset > meta.len() {
        let _ = ch.send_frame(&Mote2Frame::ChanClose {
            chan_id: 1,
            code: CP_ERR_RESUME_MISMATCH,
        });
        let _ = ch.conn.flush();
        return Err(RtErr::Msg(
            "resume failed: remote partial file exceeds local file size",
        ));
    }

    let mut file = File::open(src_path).map_err(|e| RtErr::Io("cp open", e))?;
    let hasher = if remote_offset > 0 {
        if remote_prefix.len() != 32 {
            let _ = ch.send_frame(&Mote2Frame::ChanClose {
                chan_id: 1,
                code: CP_ERR_RESUME_MISMATCH,
            });
            let _ = ch.conn.flush();
            return Err(RtErr::Msg("invalid remote resume prefix SHA-256"));
        }
        let mut expected = [0u8; 32];
        expected.copy_from_slice(&remote_prefix);
        let (h, local_prefix) = hash_prefix_exact(&mut file, remote_offset)?;
        if !ct_eq_32(&local_prefix, &expected) {
            let _ = ch.send_frame(&Mote2Frame::ChanClose {
                chan_id: 1,
                code: CP_ERR_RESUME_MISMATCH,
            });
            let _ = ch.conn.flush();
            return Err(RtErr::Msg("resume prefix SHA-256 mismatch (fail-closed)"));
        }
        h
    } else {
        Sha256::new()
    };

    let (total, local_sha) = match send_cp_reader_from(
        &mut ch,
        &mut file,
        1,
        remote_offset,
        hasher,
        MAX_CP_FILE_BYTES,
        true,
        None,
    ) {
        Ok(ok) => ok,
        Err(send_err) => {
            if let Ok(Some(Mote2Frame::ChanClose { chan_id: 1, code })) = ch.recv_frame() {
                if code != 0 {
                    return Err(cp_code_to_err(code));
                }
            }
            return Err(send_err);
        }
    };
    let (verified_total, verified_sha) = verify_cp_upload_receipt(&mut ch, total, local_sha)?;
    Ok((remote_offset, verified_total, verified_sha))
}

/// Encrypted, SHA-256 verified file download (`mote cp host:remote_path local_path`).
pub fn run_cp_download(
    target_spec: &str,
    remote_path: &str,
    local_path: &str,
    key_or_agent: &str,
    expected_server_pub: [u8; 32],
) -> Result<(u64, [u8; 32]), String> {
    run_cp_download_with_cert(
        target_spec,
        remote_path,
        local_path,
        key_or_agent,
        expected_server_pub,
        &[],
    )
}

pub fn run_cp_download_with_cert(
    target_spec: &str,
    remote_path: &str,
    local_path: &str,
    key_or_agent: &str,
    expected_server_pub: [u8; 32],
    cert_bytes: &[u8],
) -> Result<(u64, [u8; 32]), String> {
    run_cp_download_inner(
        target_spec,
        remote_path,
        local_path,
        key_or_agent,
        expected_server_pub,
        cert_bytes,
    )
    .map_err(fmt_rt_err)
}

#[cold]
#[inline(never)]
fn run_cp_download_inner(
    target_spec: &str,
    remote_path: &str,
    local_path: &str,
    key_or_agent: &str,
    expected_server_pub: [u8; 32],
    cert_bytes: &[u8],
) -> Result<(u64, [u8; 32]), RtErr> {
    let _ = validate_cp_path(remote_path)?;
    let dst_path = validate_cp_path(local_path)?;
    let mut ch = open_cp_channel(
        target_spec,
        key_or_agent,
        expected_server_pub,
        cert_bytes,
        "cp",
        remote_path,
        CP_MODE_DOWNLOAD,
    )?;
    let _ = ch.conn.flush();
    recv_cp_to_file(&mut ch, dst_path, 1, MAX_CP_FILE_BYTES, true, None)
}

/// Resumable, SHA-256 prefix-verified file download (`mote cp --resume host:remote_path local_path`).
/// Returns `(resumed_from_offset, total_bytes, full_sha256)`.
pub fn run_cp_download_resume(
    target_spec: &str,
    remote_path: &str,
    local_path: &str,
    key_or_agent: &str,
    expected_server_pub: [u8; 32],
) -> Result<(u64, u64, [u8; 32]), String> {
    run_cp_download_resume_with_cert(
        target_spec,
        remote_path,
        local_path,
        key_or_agent,
        expected_server_pub,
        &[],
    )
}

pub fn run_cp_download_resume_with_cert(
    target_spec: &str,
    remote_path: &str,
    local_path: &str,
    key_or_agent: &str,
    expected_server_pub: [u8; 32],
    cert_bytes: &[u8],
) -> Result<(u64, u64, [u8; 32]), String> {
    run_cp_download_resume_inner(
        target_spec,
        remote_path,
        local_path,
        key_or_agent,
        expected_server_pub,
        cert_bytes,
    )
    .map_err(fmt_rt_err)
}

#[cold]
#[inline(never)]
fn run_cp_download_resume_inner(
    target_spec: &str,
    remote_path: &str,
    local_path: &str,
    key_or_agent: &str,
    expected_server_pub: [u8; 32],
    cert_bytes: &[u8],
) -> Result<(u64, u64, [u8; 32]), RtErr> {
    let _ = validate_cp_path(remote_path)?;
    let dst_path = validate_cp_path(local_path)?;
    if fs::symlink_metadata(dst_path)
        .map(|m| m.is_dir())
        .unwrap_or(false)
    {
        return Err(RtErr::Msg("cp destination is a directory"));
    }

    let part_path = cp_part_path(dst_path);
    let mut seed_from_dst = false;
    let (local_offset, hasher, prefix_sha) = if fs::symlink_metadata(&part_path).is_ok() {
        let mut pf = open_existing_regular_nofollow(&part_path)?;
        let len = pf
            .metadata()
            .map_err(|e| RtErr::Io("stat part file", e))?
            .len();
        if len > 0 {
            let (h, sha) = hash_prefix_exact(&mut pf, len)?;
            (len, h, Some(sha))
        } else {
            (0, Sha256::new(), None)
        }
    } else if fs::symlink_metadata(dst_path).is_ok() {
        let mut df = open_existing_regular_nofollow(dst_path)?;
        let len = df
            .metadata()
            .map_err(|e| RtErr::Io("cp stat", e))?
            .len();
        if len > 0 {
            seed_from_dst = true;
            let (h, sha) = hash_prefix_exact(&mut df, len)?;
            (len, h, Some(sha))
        } else {
            (0, Sha256::new(), None)
        }
    } else {
        (0, Sha256::new(), None)
    };

    let mut ch = open_cp_channel(
        target_spec,
        key_or_agent,
        expected_server_pub,
        cert_bytes,
        "cp",
        remote_path,
        CP_MODE_DOWNLOAD_RESUME,
    )?;
    ch.send_frame(&Mote2Frame::ChanData {
        chan_id: 1,
        offset: local_offset,
        eof: false,
        data: match prefix_sha {
            Some(sha) => sha.to_vec(),
            None => Vec::new(),
        },
    })?;
    let _ = ch.conn.flush();

    // Receive first response frame BEFORE touching/staging disk so prefix mismatch fails closed
    // without modifying or creating any file.
    let Some(first_frame) = ch.recv_frame()? else {
        return Err(RtErr::Msg("unexpected EOF during cp resume download"));
    };
    if let Mote2Frame::ChanClose { chan_id: 1, code } = first_frame {
        if code != 0 {
            return Err(cp_code_to_err(code));
        }
    }

    let mut part_file = open_or_create_part_file_0600(&part_path)?;
    if seed_from_dst && local_offset > 0 {
        let mut src_dst = open_existing_regular_nofollow(dst_path)?;
        part_file
            .set_len(0)
            .map_err(|e| RtErr::Io("truncate part file", e))?;
        part_file
            .seek(SeekFrom::Start(0))
            .map_err(|e| RtErr::Io("seek part file", e))?;
        let mut copy_buf = [0u8; 16_384];
        let mut copied = 0u64;
        while copied < local_offset {
            let take = (copy_buf.len() as u64).min(local_offset - copied) as usize;
            let n = src_dst
                .read(&mut copy_buf[..take])
                .map_err(|e| RtErr::Io("copy partial dst", e))?;
            if n == 0 {
                return Err(RtErr::Msg("partial destination shrank during resume"));
            }
            part_file
                .write_all(&copy_buf[..n])
                .map_err(|e| RtErr::Io("write part file", e))?;
            copied += n as u64;
        }
    } else {
        part_file
            .seek(SeekFrom::Start(local_offset))
            .map_err(|e| RtErr::Io("seek part file", e))?;
    }

    let (total, sha) = recv_cp_writer_from(
        &mut ch,
        &mut part_file,
        1,
        local_offset,
        hasher,
        MAX_CP_FILE_BYTES,
        true,
        Some(first_frame),
        None,
    )?;
    part_file.sync_all().map_err(|e| RtErr::Io("cp sync", e))?;
    drop(part_file);
    fs::rename(&part_path, dst_path).map_err(|e| RtErr::Io("cp rename", e))?;
    Ok((local_offset, total, sha))
}

/// Encrypted, SHA-256 verified recursive directory upload (`mote cp -r local_dir host:remote_dir`).
pub fn run_cp_dir_upload(
    local_dir: &str,
    target_spec: &str,
    remote_dir: &str,
    key_or_agent: &str,
    expected_server_pub: [u8; 32],
    cert_bytes: &[u8],
) -> Result<(u64, [u8; 32]), String> {
    run_cp_dir_upload_inner(
        local_dir,
        target_spec,
        remote_dir,
        key_or_agent,
        expected_server_pub,
        cert_bytes,
    )
    .map_err(fmt_rt_err)
}

#[cold]
#[inline(never)]
fn run_cp_dir_upload_inner(
    local_dir: &str,
    target_spec: &str,
    remote_dir: &str,
    key_or_agent: &str,
    expected_server_pub: [u8; 32],
    cert_bytes: &[u8],
) -> Result<(u64, [u8; 32]), RtErr> {
    let _ = validate_cp_path(remote_dir)?;
    let src_dir = Path::new(local_dir);
    let meta = fs::symlink_metadata(src_dir).map_err(|e| RtErr::Io("stat src_dir", e))?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(RtErr::Msg(
            "cp -r source must be a real directory (not a symlink)",
        ));
    }
    let mut ch = open_cp_channel(
        target_spec,
        key_or_agent,
        expected_server_pub,
        cert_bytes,
        "cpdir",
        remote_dir,
        CP_MODE_UPLOAD_DIR,
    )?;
    let send_res = {
        let mut writer = CpChannelWriter::new(&mut ch, 1, MAX_CP_FILE_BYTES, None);
        let pack_res = pack_dir_stream_inner(src_dir, &mut writer, MAX_CP_FILE_BYTES);
        if let Some(ch_err) = writer.take_err() {
            Err(ch_err)
        } else {
            match pack_res {
                Ok(_) => writer.finish(false),
                Err(e) => Err(e),
            }
        }
    };
    let (total, local_sha) = match send_res {
        Ok(ok) => ok,
        Err(send_err) => {
            if let Ok(Some(Mote2Frame::ChanClose { chan_id: 1, code })) = ch.recv_frame() {
                if code != 0 {
                    return Err(cp_code_to_err(code));
                }
            }
            return Err(send_err);
        }
    };
    verify_cp_upload_receipt(&mut ch, total, local_sha)
}

/// Encrypted, SHA-256 verified recursive directory download (`mote cp -r host:remote_dir local_dir`).
#[inline(never)]
pub fn run_cp_dir_download(
    target_spec: &str,
    remote_dir: &str,
    local_dir: &str,
    key_or_agent: &str,
    expected_server_pub: [u8; 32],
    cert_bytes: &[u8],
) -> Result<(u64, [u8; 32]), String> {
    run_cp_dir_download_inner(
        target_spec,
        remote_dir,
        local_dir,
        key_or_agent,
        expected_server_pub,
        cert_bytes,
    )
    .map_err(fmt_rt_err)
}

#[cold]
#[inline(never)]
fn run_cp_dir_download_inner(
    target_spec: &str,
    remote_dir: &str,
    local_dir: &str,
    key_or_agent: &str,
    expected_server_pub: [u8; 32],
    cert_bytes: &[u8],
) -> Result<(u64, [u8; 32]), RtErr> {
    let _ = validate_cp_path(remote_dir)?;
    let dst_path = validate_cp_path(local_dir)?;
    check_unpack_dst_dir(dst_path)?;
    let mut ch = open_cp_channel(
        target_spec,
        key_or_agent,
        expected_server_pub,
        cert_bytes,
        "cpdir",
        remote_dir,
        CP_MODE_DOWNLOAD_DIR,
    )?;
    let _ = ch.conn.flush();
    let mut reader = CpChannelReader::new(&mut ch, 1, MAX_CP_FILE_BYTES, true, None);
    let unpack_res = unpack_dir_stream_inner(&mut reader, dst_path, MAX_CP_FILE_BYTES);
    if let Some(ch_err) = reader.take_err() {
        return Err(ch_err);
    }
    unpack_res?;
    reader.finish()
}
