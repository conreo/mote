//! Mote v0.2 Multi-Session Unified Daemon & Client Transport Engine:
//! - Single long-running daemon serving UDP (roaming interactive PTYs routed by `cid`)
//!   AND TCP/443 (interactive PTY fallback, binary `exec` with stdin piping, `-L`/`-R`
//!   port forwarding, and SHA-256 verified chunked `mote cp` file transfers).
//! - Persistent owner-isolated named PTY sessions (`-s <name>`) survive disconnect and
//!   re-attach seamlessly across UDP and TCP transports.
//! - Per-IP handshake rate limiting, bounded concurrent sessions/clients, zero external deps.

use std::collections::VecDeque;
use std::fs::{self, File};
use std::io::{Read, Write};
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
    CAP_ALL_INTERACTIVE, CAP_BULK_CP, CAP_EXEC, CAP_PORT_FWD, CAP_PTY, HS2_MSG_CLIENT_CONFIRM,
    HS2_MSG_CLIENT_HELLO, PKT_V2_DATA, PKT_V2_HANDSHAKE_FRAG,
};
use crate::mote2_features::{
    decode_mote2_frame, Mote2Frame, CHAN_KIND_BULK_CP, CHAN_KIND_COLLAB_ATTACH, CHAN_KIND_RAW_PTY,
    CHAN_KIND_REV_FWD, CHAN_KIND_TCP_FWD, CHAN_KIND_UNIX_FWD, MAX_DAEMON_SESSIONS,
    MAX_TCP_EXT_DATA,
};
use crate::mote2_runtime::{
    accept_pq_tcp_handshake, addr_tag, client_connect_timeout, client_quiet_mode,
    connect_pq_tcp_with_cert, connect_pq_tcp_with_cert_timeout, fmt_rt_err, is_would_block,
    new_daemon_hub, poll_tcp_nb, serve_tcp_exec_req_with_broker, wall_unix_seconds,
    write_tcp_frame, RtErr, TcpV2Channel, EXEC_IO_TIMEOUT,
};
use crate::openssh_compat::{resolve_host_addr, SkAuthorizedKey};
use crate::privsep::{
    apply_daemon_seccomp, apply_strict_worker_sandbox, ExecBrokerClient, ManagedPty,
};
use crate::pty_sys::{create_exclusive_file_0600, LocalTty, PtyExit};
use crate::runtime::{handle_udp_client_hello2, pump_server_pty_step, ClientTtyDriver};
use crate::session::{ClientSession, Lifecycle, ServerEvent, ServerSession};
use crate::sync::StateSyncServer;
use crate::v03_ops::{
    apply_process_hardening, auth_slices_allow_identity, check_unpack_dst_dir,
    current_reload_epoch, drop_privileges_to_user, fmt_sock_addr, install_sighup_handler,
    is_session_still_authorized, pack_dir_archive, poll_sighup_reload, push_u64_str,
    serve_raw_pty_channel, snapshot_auth_full_with_epoch, unpack_dir_archive,
    validate_unix_sock_path, AuthStore, PersistentAuditLog, SessionAuthIdentity,
    SessionRevocationGuard, SharedAuthStore,
};
use crate::varint::hex_encode;
use crate::vt::VirtualTerminal;

pub const CP_MODE_UPLOAD: u16 = 1;
pub const CP_MODE_DOWNLOAD: u16 = 2;
pub const CP_MODE_UPLOAD_DIR: u16 = 3;
pub const CP_MODE_DOWNLOAD_DIR: u16 = 4;
pub const MAX_CP_FILE_BYTES: u64 = 256 * 1024 * 1024;
const MAX_TCP_CLIENTS: usize = 64;
pub(crate) const MAX_FWD_CONNS: usize = 64;
const MAX_UDP_SESSIONS: usize = MAX_DAEMON_SESSIONS;
const MAX_HS_PER_IP_PER_SEC: u32 = 16;
const MAX_RATE_TRACKED_IPS: usize = 256;
const DETACHED_PTY_TTL: Duration = Duration::from_secs(3600);
pub(crate) const FWD_IDLE_TIMEOUT: Duration = Duration::from_secs(120);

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
struct TempFileGuard(Option<PathBuf>);

impl TempFileGuard {
    fn new(path: PathBuf) -> Self {
        Self(Some(path))
    }

    fn path(&self) -> &Path {
        self.0.as_deref().unwrap_or_else(|| Path::new(""))
    }

    fn disarm(&mut self) {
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
    pub auth_path: Option<PathBuf>,
    pub ca_path: Option<PathBuf>,
    pub audit_log_path: Option<PathBuf>,
    pub run_as_user: Option<String>,
    pub sandbox: bool,
    pub strict_worker_sandbox: bool,
    pub exec_broker: Option<ExecBrokerClient>,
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
    audit_id: Option<&IdentityKey>,
    cid: u64,
    actor: &str,
    kind: &str,
    detail: &str,
) {
    if let (Some(ref alog), Some(id)) = (audit_log, audit_id) {
        alog.record(id, wall_unix_seconds(), cid, actor, kind, detail);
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
    audit_id: &IdentityKey,
    collab: &SharedCollabHub,
    last_epoch: &mut u64,
) {
    if current_reload_epoch() == *last_epoch {
        return;
    }
    purge_revoked_detached_slow(detached, auth_store, audit_log, audit_id, collab, last_epoch);
}

#[cold]
#[inline(never)]
fn purge_revoked_detached_slow(
    detached: &SharedDetached,
    auth_store: &SharedAuthStore,
    audit_log: &Option<Arc<PersistentAuditLog>>,
    audit_id: &IdentityKey,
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
                !is_session_still_authorized(auth_store, &d.auth_identity, &mut d.last_checked_epoch)
            };
            if revoked {
                let d = list.swap_remove(i);
                let actor = hex_encode(&d.owner_pub[..8]);
                let mut detail = String::with_capacity(13 + d.name.len());
                detail.push_str("detached_pty:");
                detail.push_str(&d.name);
                audit_rec(
                    audit_log,
                    Some(audit_id),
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
    granted_caps: u32,
) -> Option<DetachedPty> {
    if (granted_caps & CAP_PTY) == 0 || !is_valid_session_name(name) {
        return None;
    }
    let mut list = detached.lock().ok()?;
    reap_detached_locked(&mut list, &mut []);
    let pos = list
        .iter()
        .position(|d| d.name == name && ct_eq_32(&d.owner_pub, owner_pub))?;
    let mut d = list.swap_remove(pos);
    if !is_session_still_authorized(auth_store, &d.auth_identity, &mut d.last_checked_epoch) {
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
    proc: ManagedPty,
    sync: StateSyncServer,
    stop: &AtomicBool,
) {
    if stop.load(Ordering::Relaxed) || !is_valid_session_name(&name) {
        return;
    }
    if !is_session_still_authorized(auth_store, &auth_identity, &mut last_checked_epoch) {
        drop(proc);
        return;
    }
    if let Ok(mut list) = detached.lock() {
        reap_detached_locked(&mut list, &mut []);
        if let Some(pos) = list
            .iter()
            .position(|d| d.name == name && ct_eq_32(&d.owner_pub, &owner_pub))
        {
            list.swap_remove(pos);
        }
        if list.len() < MAX_DAEMON_SESSIONS {
            list.push(DetachedPty {
                name,
                cid,
                owner_pub,
                auth_identity,
                last_checked_epoch,
                proc,
                sync,
                detached_at: Instant::now(),
            });
        }
    }
}

fn validate_cp_path(path: &str) -> Result<&Path, RtErr> {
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
fn open_exclusive_temp_sibling(dst_path: &Path) -> Result<(TempFileGuard, File), RtErr> {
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

#[inline(never)]
fn send_cp_reader(
    ch: &mut TcpV2Channel,
    reader: &mut dyn Read,
    chan_id: u64,
    send_sha_in_eof: bool,
    mut rev: Option<&mut SessionRevocationGuard<'_>>,
) -> Result<(u64, [u8; 32]), RtErr> {
    let mut hasher = Sha256::new();
    let mut chunk = vec![0u8; MAX_TCP_EXT_DATA];
    let mut total: u64 = 0;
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
            .ok_or("file exceeds 256 MiB cp limit")?;
        if next_total > MAX_CP_FILE_BYTES {
            return Err(RtErr::Msg("file exceeds 256 MiB cp limit"));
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

#[cold]
#[inline(never)]
fn send_cp_from_file(
    ch: &mut TcpV2Channel,
    src_path: &Path,
    chan_id: u64,
    send_sha_in_eof: bool,
    rev: Option<&mut SessionRevocationGuard<'_>>,
) -> Result<(u64, [u8; 32]), RtErr> {
    let meta = fs::metadata(src_path).map_err(|e| RtErr::Io("cp stat", e))?;
    if !meta.is_file() {
        return Err(RtErr::Msg("cp source is not a regular file"));
    }
    if meta.len() > MAX_CP_FILE_BYTES {
        return Err(RtErr::Msg("file exceeds 256 MiB cp limit"));
    }
    let mut file = File::open(src_path).map_err(|e| RtErr::Io("cp open", e))?;
    send_cp_reader(ch, &mut file, chan_id, send_sha_in_eof, rev)
}

const CP_ERR_IO: u32 = 5;
const CP_ERR_NOT_FOUND: u32 = 2;
const CP_ERR_PERMISSION: u32 = 13;
const CP_ERR_IS_DIR: u32 = 21;
const CP_ERR_INVALID_PATH: u32 = 22;
const CP_ERR_TOO_LARGE: u32 = 27;

#[cold]
#[inline(never)]
fn cp_err_to_code(e: &RtErr) -> Option<u32> {
    match e {
        RtErr::Io(_, ioe) => Some(match ioe.kind() {
            std::io::ErrorKind::NotFound => CP_ERR_NOT_FOUND,
            std::io::ErrorKind::PermissionDenied => CP_ERR_PERMISSION,
            _ => CP_ERR_IO,
        }),
        RtErr::Msg(m) => {
            if m.contains("is a directory") {
                Some(CP_ERR_IS_DIR)
            } else if m.contains("256 MiB") {
                Some(CP_ERR_TOO_LARGE)
            } else if m.contains("invalid file path") || m.contains("regular file") {
                Some(CP_ERR_INVALID_PATH)
            } else {
                None
            }
        }
        RtErr::Owned(s) => {
            if s.contains("No such file") || s.contains("not found") {
                Some(CP_ERR_NOT_FOUND)
            } else if s.contains("Permission denied") {
                Some(CP_ERR_PERMISSION)
            } else if s.contains("directory") {
                Some(CP_ERR_IS_DIR)
            } else if s.contains("256 MiB") {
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
        CP_ERR_TOO_LARGE => RtErr::Msg("file exceeds 256 MiB cp limit"),
        CP_ERR_INVALID_PATH => RtErr::Msg("invalid remote path or not a regular file"),
        _ => RtErr::Msg("remote cp I/O error"),
    }
}

#[inline(never)]
fn recv_cp_writer(
    ch: &mut TcpV2Channel,
    writer: &mut dyn Write,
    chan_id: u64,
    expect_sha_trailer: bool,
    mut rev: Option<&mut SessionRevocationGuard<'_>>,
) -> Result<(u64, [u8; 32]), RtErr> {
    let mut hasher = Sha256::new();
    let mut total: u64 = 0;
    loop {
        if rev.as_deref_mut().is_some_and(SessionRevocationGuard::is_revoked) {
            return Err(RtErr::Msg("session revoked"));
        }
        let Some(frame) = ch.recv_frame()? else {
            return Err(RtErr::Msg("unexpected EOF during cp transfer"));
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
                        return Err(RtErr::Msg("SHA-256 mismatch on download"));
                    }
                    writer.flush().map_err(|e| RtErr::Io("cp flush", e))?;
                    return Ok((total, local_sha));
                }
                let next_total = total
                    .checked_add(data.len() as u64)
                    .ok_or("cp exceeds 256 MiB limit")?;
                if next_total > MAX_CP_FILE_BYTES {
                    return Err(RtErr::Msg("cp exceeds 256 MiB limit"));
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

#[cold]
#[inline(never)]
fn recv_cp_to_file(
    ch: &mut TcpV2Channel,
    dst_path: &Path,
    chan_id: u64,
    expect_sha_trailer: bool,
    rev: Option<&mut SessionRevocationGuard<'_>>,
) -> Result<(u64, [u8; 32]), RtErr> {
    let (mut guard, mut file) = open_exclusive_temp_sibling(dst_path)?;
    let res = recv_cp_writer(ch, &mut file, chan_id, expect_sha_trailer, rev)?;
    drop(file);
    fs::rename(guard.path(), dst_path).map_err(|e| RtErr::Io("cp rename", e))?;
    guard.disarm();
    Ok(res)
}

#[inline(never)]
fn send_cp_from_bytes(
    ch: &mut TcpV2Channel,
    mut bytes: &[u8],
    chan_id: u64,
    send_sha_in_eof: bool,
    rev: Option<&mut SessionRevocationGuard<'_>>,
) -> Result<(u64, [u8; 32]), RtErr> {
    if bytes.len() as u64 > MAX_CP_FILE_BYTES {
        return Err(RtErr::Msg("archive exceeds 256 MiB cp limit"));
    }
    send_cp_reader(ch, &mut bytes, chan_id, send_sha_in_eof, rev)
}

#[inline(never)]
fn recv_cp_to_bytes(
    ch: &mut TcpV2Channel,
    chan_id: u64,
    expect_sha_trailer: bool,
    rev: Option<&mut SessionRevocationGuard<'_>>,
) -> Result<(Vec<u8>, [u8; 32]), RtErr> {
    let mut out = Vec::new();
    let (_, sha) = recv_cp_writer(ch, &mut out, chan_id, expect_sha_trailer, rev)?;
    Ok((out, sha))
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
    keys: SessionKeysV2,
    peer_tag: u64,
    confirm_mac: [u8; 32],
    now: u64,
) -> Result<(ManagedPty, ServerSession), RtErr> {
    if let Some(d) = take_detached(detached, auth_store, session_name, &client_pub, granted_caps) {
        return Ok((
            d.proc,
            ServerSession::from_v2_with_sync(keys, d.sync, peer_tag, client_pub, confirm_mac, now),
        ));
    }
    let p = ManagedPty::spawn(shell, 24, 80, strict_worker_sandbox, exec_broker)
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
    server_id_seed: Zeroizing<[u8; 32]>,
    auth_store: SharedAuthStore,
    audit_log: Option<Arc<PersistentAuditLog>>,
    collab: SharedCollabHub,
    strict_worker_sandbox: bool,
    exec_broker: Option<ExecBrokerClient>,
    shell: String,
    detached: SharedDetached,
    stop: Arc<AtomicBool>,
) -> Result<(), RtErr> {
    let server_id = IdentityKey::from_seed(*server_id_seed);
    drop(server_id_seed);
    let (init_auth, init_sk, init_cas, mut hub_auth_epoch) =
        snapshot_auth_full_with_epoch(&auth_store);
    let mut last_detached_purge_epoch = hub_auth_epoch;
    let cookie_secret = Zeroizing::new(random_bytes::<32>()?);
    let mut hub = new_daemon_hub(server_id, *cookie_secret, true, init_auth, init_cas);
    hub.authorized_sk_clients = init_sk;
    let epoch = Instant::now();
    let mut active: Vec<ActiveUdpPty> = Vec::new();
    let mut rate = IpRateLimiter::new();
    let mut rx_buf = [0u8; 2048];
    let mut pty_buf = [0u8; 8192];
    let mut last_auth_sync = Instant::now();

    while !stop.load(Ordering::Relaxed) {
        let now = epoch.elapsed().as_micros() as u64;
        let now_s = wall_unix_seconds();
        hub.expire_provisional(now, now_s);
        if poll_and_log_sighup(&auth_store)
            || current_reload_epoch() != hub_auth_epoch
            || last_auth_sync.elapsed() >= Duration::from_millis(500)
        {
            let (na, nsk, nc, ep) = snapshot_auth_full_with_epoch(&auth_store);
            hub.authorized_clients = na;
            hub.authorized_sk_clients = nsk;
            hub.trusted_cas = nc;
            hub.provisional.retain(|p| {
                auth_slices_allow_identity(
                    &hub.authorized_clients,
                    &hub.authorized_sk_clients,
                    &hub.trusted_cas,
                    &p.auth_identity,
                )
            });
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
                        if !rate.allow(src.ip(), now / 1_000_000) {
                            continue;
                        }
                        if let Ok(Some((mtype, hs_id, body))) =
                            hub.reassembler.push(tag, pkt, now)
                        {
                            if mtype == HS2_MSG_CLIENT_HELLO {
                                if active.len() < MAX_UDP_SESSIONS {
                                    handle_udp_client_hello2(
                                        &sock, &mut hub, &body, hs_id, tag, src, now, now_s,
                                    );
                                }
                            } else if mtype == HS2_MSG_CLIENT_CONFIRM {
                                if let Ok((cc_cid, cc_mac)) = decode_client_confirm2(&body) {
                                    if let Some(st) = active.iter_mut().find(|s| s.cid == cc_cid) {
                                        let _ = st.sess.on_confirm_retransmit(cc_cid, &cc_mac, now);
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
                                    let cid = keys.cid;
                                    let mut checked_ep = hub_auth_epoch;
                                    if !is_session_still_authorized(
                                        &auth_store,
                                        &auth_identity,
                                        &mut checked_ep,
                                    ) {
                                        continue;
                                    }
                                    if strict_worker_sandbox && exec_broker.is_none() {
                                        eprintln!("mote-daemon: interactive UDP PTY denied under --privsep without Monitor broker");
                                        if let Some(ref alog) = audit_log {
                                            alog.record(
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
                                    let Ok((proc, sess)) = open_or_attach_pty(
                                        &detached,
                                        &auth_store,
                                        &sess_name,
                                        cli_pub,
                                        CAP_PTY,
                                        &shell,
                                        strict_worker_sandbox,
                                        exec_broker.as_ref(),
                                        keys,
                                        tag,
                                        confirm_mac,
                                        now,
                                    ) else {
                                        continue;
                                    };
                                    if let Some(ref alog) = audit_log {
                                        alog.record(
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
                !is_session_still_authorized(&auth_store, &st.auth_identity, &mut st.last_checked_epoch)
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

#[cold]
#[inline(never)]
fn require_cap(granted: u32, need: u32) -> Result<(), RtErr> {
    if (granted & need) == 0 {
        return Err(RtErr::V2(Mote2CryptoError::CapabilityDenied));
    }
    Ok(())
}

struct ClientAudit<'a> {
    log: &'a Option<Arc<PersistentAuditLog>>,
    id: &'a IdentityKey,
    cid: u64,
    actor: &'a str,
}

impl ClientAudit<'_> {
    #[cold]
    #[inline(never)]
    fn rec(&self, kind: &str, detail: &str) {
        audit_rec(self.log, Some(self.id), self.cid, self.actor, kind, detail);
    }
}

fn fmt_host_port_plain(host: &str, port: u16) -> String {
    let mut s = String::with_capacity(host.len() + 7);
    s.push_str(host);
    s.push(':');
    push_u64_str(&mut s, port as u64);
    s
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
    let _ = ch.conn.set_nonblocking(true);

    let wait_start = Instant::now();
    while !stop.load(Ordering::Relaxed) {
        if rev.is_revoked() {
            let _ = ch.conn.set_nonblocking(false);
            let _ = ch.send_frame(&Mote2Frame::ChanClose {
                chan_id,
                code: 0x1000_006F,
            });
            let _ = ch.conn.flush();
            let _ = ch.conn.shutdown(Shutdown::Both);
            return Ok(());
        }
        if wait_start.elapsed() >= FWD_IDLE_TIMEOUT {
            return Err(RtErr::Msg("reverse forward accept timeout"));
        }
        match ch.poll_read_nonblocking() {
            Ok(None) | Err(_) => return Ok(()),
            Ok(Some(_)) => {}
        }
        match listener.accept() {
            Ok((inbound, _)) => {
                let _ = inbound.set_nonblocking(false);
                return relay_encrypted_peer(ch, RelayPeer::Tcp(inbound), chan_id, stop, Some(rev));
            }
            Err(e) if is_would_block(&e) => {
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(e) => return Err(RtErr::Io("reverse accept", e)),
        }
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
    rev: &mut SessionRevocationGuard<'_>,
) -> Result<(), RtErr> {
    if rev.is_revoked() {
        return Err(RtErr::Msg("session revoked"));
    }
    let res: Result<(), RtErr> = if mode == CP_MODE_UPLOAD {
        recv_cp_to_file(&mut ch, path, chan_id, false, Some(rev)).and_then(|(total, digest)| {
            ch.send_frame(&Mote2Frame::ChanData {
                chan_id,
                offset: total,
                eof: true,
                data: digest.to_vec(),
            })?;
            let _ = ch.conn.flush();
            Ok(())
        })
    } else if mode == CP_MODE_DOWNLOAD {
        send_cp_from_file(&mut ch, path, chan_id, true, Some(rev)).map(|_| ())
    } else if mode == CP_MODE_UPLOAD_DIR {
        check_unpack_dst_dir(path).and_then(|()| {
            let (archive, digest) = recv_cp_to_bytes(&mut ch, chan_id, false, Some(rev))?;
            unpack_dir_archive(&archive, path).map_err(RtErr::Owned)?;
            ch.send_frame(&Mote2Frame::ChanData {
                chan_id,
                offset: archive.len() as u64,
                eof: true,
                data: digest.to_vec(),
            })?;
            let _ = ch.conn.flush();
            Ok(())
        })
    } else if mode == CP_MODE_DOWNLOAD_DIR {
        pack_dir_archive(path)
            .map_err(RtErr::Owned)
            .and_then(|archive| {
                send_cp_from_bytes(&mut ch, &archive, chan_id, true, Some(rev)).map(|_| ())
            })
    } else {
        Err(RtErr::Msg("invalid cp mode"))
    };
    if let Err(e) = res {
        if let Some(code) = cp_err_to_code(&e) {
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
        return Err(e);
    }
    Ok(())
}

#[cold]
#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn handle_tcp_client(
    conn: TcpStream,
    server_id_seed: Zeroizing<[u8; 32]>,
    auth_store: SharedAuthStore,
    authorized_clients: Vec<[u8; 32]>,
    authorized_sk_clients: Vec<SkAuthorizedKey>,
    trusted_cas: Vec<[u8; 32]>,
    auth_snapshot_epoch: u64,
    audit_log: Option<Arc<PersistentAuditLog>>,
    collab: SharedCollabHub,
    strict_worker_sandbox: bool,
    exec_broker: Option<ExecBrokerClient>,
    shell: String,
    detached: SharedDetached,
    stop: Arc<AtomicBool>,
) -> Result<(), RtErr> {
    let server_id = IdentityKey::from_seed(*server_id_seed);
    let audit_id = IdentityKey::from_seed(*server_id_seed);
    drop(server_id_seed);

    let Some((link, confirm_mac, mut ch)) = accept_pq_tcp_handshake(
        conn,
        server_id,
        authorized_clients,
        authorized_sk_clients,
        trusted_cas,
        Some(&stop),
    )?
    else {
        return Ok(());
    };
    let cid = ch.keys.cid;
    let actor = hex_encode(&link.client_pub[..8]);
    let aud = ClientAudit {
        log: &audit_log,
        id: &audit_id,
        cid,
        actor: &actor,
    };
    let mut rev = SessionRevocationGuard::new(
        &auth_store,
        &link.auth_identity,
        auth_snapshot_epoch,
        &audit_log,
        &audit_id,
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
        require_cap(link.granted_caps, CAP_PTY)?;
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
        if rev.is_revoked() {
            let _ = ch.conn.shutdown(Shutdown::Both);
            return Ok(());
        }
        aud.rec("tcp_pty_open", &link.session_name);
        return run_tcp_interactive_pty(
            ch,
            link.client_pub,
            *confirm_mac,
            link.granted_caps,
            link.session_name,
            shell,
            strict_worker_sandbox,
            exec_broker,
            detached,
            collab,
            (first_ep, first_num, first_pkt.len(), first_plain),
            &mut rev,
            stop,
        );
    }

    match decode_mote2_frame(&first_plain)? {
        Mote2Frame::ExecReq { req_id, command } => {
            if let Err(e) = authorize_capability(
                link.granted_caps,
                CAP_EXEC,
                &link.allowed_cmd_prefix,
                &command,
            ) {
                aud.rec("exec_denied", &command);
                return Err(e.into());
            }
            let mut rdet = String::with_capacity(5 + command.len());
            rdet.push_str("exec:");
            rdet.push_str(&command);
            rev.set_detail(rdet);
            if rev.is_revoked() {
                let _ = ch.conn.shutdown(Shutdown::Both);
                return Ok(());
            }
            aud.rec("exec", &command);
            let restricted = !link.allowed_cmd_prefix.is_empty();
            let stdout_b = serve_tcp_exec_req_with_broker(
                &mut ch,
                req_id,
                &command,
                restricted,
                exec_broker.as_ref(),
                Some(&mut rev),
            )?;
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
                &audit_id,
                audit_log.as_ref(),
                &collab,
                &mut rev,
                stop,
            )
        }
        Mote2Frame::ChanOpen {
            chan_id,
            kind: CHAN_KIND_TCP_FWD,
            target_host,
            target_port,
        } => {
            require_cap(link.granted_caps, CAP_PORT_FWD)?;
            if target_port == 0 {
                return Err(RtErr::Msg("invalid forward target port 0"));
            }
            validate_fwd_host(&target_host)?;
            let det = fmt_host_port_plain(&target_host, target_port);
            let mut rdet = String::with_capacity(8 + det.len());
            rdet.push_str("tcp_fwd:");
            rdet.push_str(&det);
            rev.set_detail(rdet);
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
            relay_encrypted_peer(ch, RelayPeer::Tcp(dst), chan_id, stop, Some(&mut rev))
        }
        Mote2Frame::ChanOpen {
            chan_id,
            kind: CHAN_KIND_UNIX_FWD,
            target_host,
            target_port: _,
        } => {
            require_cap(link.granted_caps, CAP_PORT_FWD)?;
            validate_unix_sock_path(&target_host)?;
            let mut rdet = String::with_capacity(9 + target_host.len());
            rdet.push_str("unix_fwd:");
            rdet.push_str(&target_host);
            rev.set_detail(rdet);
            if rev.is_revoked() {
                let _ = ch.send_frame(&Mote2Frame::ChanClose {
                    chan_id,
                    code: 0x1000_006F,
                });
                let _ = ch.conn.flush();
                let _ = ch.conn.shutdown(Shutdown::Both);
                return Ok(());
            }
            aud.rec("unix_fwd", &target_host);
            #[cfg(unix)]
            {
                let dst = std::os::unix::net::UnixStream::connect(target_host.as_str())
                    .map_err(|e| RtErr::Io("connect unix forward target", e))?;
                relay_encrypted_peer(ch, RelayPeer::Unix(dst), chan_id, stop, Some(&mut rev))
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
            require_cap(link.granted_caps, CAP_PTY)?;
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
            if rev.is_revoked() {
                let _ = ch.send_frame(&Mote2Frame::ChanClose {
                    chan_id,
                    code: 0x1000_006F,
                });
                let _ = ch.conn.flush();
                let _ = ch.conn.shutdown(Shutdown::Both);
                return Ok(());
            }
            aud.rec("raw_pty_open", &target_host);
            serve_raw_pty_channel(
                ch,
                chan_id,
                &target_host,
                &shell,
                strict_worker_sandbox,
                exec_broker.as_ref(),
                Some(&mut rev),
                stop,
            )
        }
        Mote2Frame::ChanOpen {
            chan_id,
            kind: CHAN_KIND_REV_FWD,
            target_host,
            target_port,
        } => {
            require_cap(link.granted_caps, CAP_PORT_FWD)?;
            validate_fwd_host(&target_host)?;
            let det = fmt_host_port_plain(&target_host, target_port);
            let mut rdet = String::with_capacity(8 + det.len());
            rdet.push_str("rev_fwd:");
            rdet.push_str(&det);
            rev.set_detail(rdet);
            aud.rec("rev_fwd", &det);
            serve_tcp_rev_fwd(ch, chan_id, &target_host, target_port, &mut rev, stop)
        }
        Mote2Frame::ChanOpen {
            chan_id,
            kind: CHAN_KIND_BULK_CP,
            target_host,
            target_port,
        } => {
            require_cap(link.granted_caps, CAP_BULK_CP)?;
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
            aud.rec("bulk_cp", &det);
            serve_tcp_bulk_cp(ch, chan_id, path, target_port, &mut rev)
        }
        _ => Err(RtErr::Msg("unsupported daemon TCP frame")),
    }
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
    shell: String,
    strict_worker_sandbox: bool,
    exec_broker: Option<ExecBrokerClient>,
    detached: SharedDetached,
    collab: SharedCollabHub,
    first_packet: (u32, u64, usize, Vec<u8>),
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
        ch.keys,
        1,
        confirm_mac,
        now,
    )?;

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
    let _ = ch.conn.set_write_timeout(Some(EXEC_IO_TIMEOUT));
    let _ = ch.conn.set_nonblocking(true);
    raw_peer.prepare();

    let mut peer_rx = [0u8; MAX_TCP_EXT_DATA];
    let mut peer_eof = false;
    let mut mote_eof = false;
    let mut last_activity = Instant::now();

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
        let mut did_work = false;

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
                        last_activity = Instant::now();
                    }
                    Err(_) => {
                        mote_eof = true;
                        peer_eof = true;
                    }
                }
            }
            while let Some(p) = ch.pending.pop_front() {
                did_work = true;
                last_activity = Instant::now();
                match ch.open_pkt(&p)? {
                    Mote2Frame::ChanData {
                        chan_id: cid,
                        eof,
                        data,
                        ..
                    } if cid == chan_id => {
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
    seed: Zeroizing<[u8; 32]>,
    auth_store: SharedAuthStore,
    audit_log: Option<Arc<PersistentAuditLog>>,
    collab: SharedCollabHub,
    strict_worker_sandbox: bool,
    exec_broker: Option<ExecBrokerClient>,
    sh: String,
    det: SharedDetached,
    st: Arc<AtomicBool>,
    has_udp: bool,
) {
    let audit_id = IdentityKey::from_seed(*seed);
    let active_tcp = Arc::new(AtomicUsize::new(0));
    let mut last_reap = Instant::now();
    let mut last_detached_purge_epoch = snapshot_auth_full_with_epoch(&auth_store).3;
    let mut drain_buf = [0u8; 4096];
    while !st.load(Ordering::Relaxed) {
        let _ = poll_and_log_sighup(&auth_store);
        purge_revoked_detached(
            &det,
            &auth_store,
            &audit_log,
            &audit_id,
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
                let s_seed = Zeroizing::new(*seed);
                let astore_c = auth_store.clone();
                let (a, sk, c, snap_ep) = snapshot_auth_full_with_epoch(&auth_store);
                let alog = audit_log.clone();
                let col_c = collab.clone();
                let brk_c = exec_broker.clone();
                let shell_c = sh.clone();
                let det_c = det.clone();
                let st_c = st.clone();
                std::thread::spawn(move || {
                    let _slot = slot;
                    if let Err(e) = handle_tcp_client(
                        conn,
                        s_seed,
                        astore_c,
                        a,
                        sk,
                        c,
                        snap_ep,
                        alog,
                        col_c,
                        strict_worker_sandbox,
                        brk_c,
                        shell_c,
                        det_c,
                        st_c,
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
    {
        return Err(RtErr::Msg("daemon requires at least one authorized key or CA"));
    }
    let server_pub = IdentityKey::from_seed(*cfg.server_id_seed).public;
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

    let audit_log = match opts.audit_log_path {
        Some(ref p) => Some(Arc::new(
            PersistentAuditLog::open_verified(p, &server_pub).map_err(RtErr::Owned)?,
        )),
        None => None,
    };

    if let Some(ref user) = opts.run_as_user {
        drop_privileges_to_user(user).map_err(RtErr::Owned)?;
    }
    if opts.strict_worker_sandbox {
        apply_process_hardening(!cfg!(windows)).map_err(RtErr::Owned)?;
        apply_strict_worker_sandbox().map_err(RtErr::Owned)?;
        eprintln!(
            "mote-daemon: privsep worker locked (no-exec/no-fork; exec + PTY via Monitor broker)"
        );
    } else if opts.sandbox {
        apply_process_hardening(true).map_err(RtErr::Owned)?;
        apply_daemon_seccomp().map_err(RtErr::Owned)?;
    } else {
        apply_process_hardening(false).map_err(RtErr::Owned)?;
    }

    let auth_store: SharedAuthStore = Arc::new(std::sync::RwLock::new(AuthStore {
        authorized_clients: cfg.authorized_clients,
        authorized_sk_clients: opts.authorized_sk_clients,
        trusted_cas: cfg.trusted_cas,
        auth_path: opts.auth_path,
        ca_path: opts.ca_path,
        reloaded_epoch: current_reload_epoch(),
    }));
    let collab = new_shared_collab_hub();
    let strict_worker = opts.strict_worker_sandbox;

    let has_udp = udp_sock.is_some();
    let udp_broker = opts.exec_broker.clone();
    let udp_handle = udp_sock.map(|sock| {
        let seed = Zeroizing::new(*cfg.server_id_seed);
        let astore = auth_store.clone();
        let alog = audit_log.clone();
        let col = collab.clone();
        let sh = cfg.shell.clone();
        let det = detached.clone();
        let st = cfg.stop.clone();
        std::thread::spawn(move || {
            let _ = run_udp_daemon_loop(
                sock,
                seed,
                astore,
                alog,
                col,
                strict_worker,
                udp_broker,
                sh,
                det,
                st,
            );
        })
    });

    if let Some(listener) = tcp_listener {
        run_tcp_accept_loop(
            listener,
            Zeroizing::new(*cfg.server_id_seed),
            auth_store,
            audit_log,
            collab,
            strict_worker,
            opts.exec_broker,
            cfg.shell,
            detached.clone(),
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
        Some(Mote2Frame::ChanData {
            chan_id: 1,
            eof: false,
            ..
        }) => {}
        Some(_) => return Err(RtErr::Msg("invalid reverse forward bind ack")),
    }
    let _ = ch.conn.set_read_timeout(Some(EXEC_IO_TIMEOUT));

    let local_addr = resolve_host_addr(local_dst_host, local_dst_port)?;
    let local_conn = TcpStream::connect_timeout(&local_addr, client_connect_timeout())
        .map_err(|e| RtErr::Io("connect local dst", e))?;
    relay_encrypted_peer(ch, RelayPeer::Tcp(local_conn), 1, stop, None)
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
    if meta.len() > MAX_CP_FILE_BYTES {
        return Err(RtErr::Msg("file exceeds 256 MiB cp limit"));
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
    let (total, local_sha) = match send_cp_from_file(&mut ch, src_path, 1, false, None) {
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
    recv_cp_to_file(&mut ch, dst_path, 1, true, None)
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
    let archive = pack_dir_archive(Path::new(local_dir)).map_err(RtErr::Owned)?;
    let mut ch = open_cp_channel(
        target_spec,
        key_or_agent,
        expected_server_pub,
        cert_bytes,
        "cpdir",
        remote_dir,
        CP_MODE_UPLOAD_DIR,
    )?;
    let (total, local_sha) = send_cp_from_bytes(&mut ch, &archive, 1, false, None)?;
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
    let (archive, sha) = recv_cp_to_bytes(&mut ch, 1, true, None)?;
    unpack_dir_archive(&archive, dst_path).map_err(RtErr::Owned)?;
    Ok((archive.len() as u64, sha))
}
