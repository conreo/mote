//! Live Human ↔ AI Agent Co-Pilot Engine (`v0.4`):
//! - Live multiplayer session state registry (`SharedCollabHub`) backing `mote attach --read-only`,
//!   `mote attach --json` (`AgentSync` structured stream), `mote handoff --to human|agent|shared`,
//!   and owner-isolated content-addressed lazy output blobs (`BlobStore` + `mote blob fetch`).
//! - Fail-closed RBAC:
//!   - Private `-s <name>` sessions are strictly owner-pinned (`ct_eq_32(&s.owner_pub, &owner_pub)`),
//!     preventing cross-user session squatting, state overwrite, or PTY input hijacking.
//!   - Non-owner AI agents (`CAP_AGENT_STREAM | CAP_COLLAB_WRITE` without `CAP_PTY`) can NEVER
//!     steal control from `OWNER_HUMAN` via `AgentHandoff` — they may only relinquish control back
//!     to `OWNER_HUMAN`.
//!   - Output blobs in `BlobStore` enforce owner / CA-cert authorization with uniform error replies
//!     to eliminate cross-user data leaks and hash-existence confirmation oracles.

use std::collections::VecDeque;
use std::io::Write;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc, Mutex,
};
use std::time::{Duration, Instant};

use crate::privsep::HostSigner;
use crate::mote2_crypto::{
    ct_eq_32, truncate_utf8, Mote2CryptoError, CAP_AGENT_STREAM, CAP_BULK_CP, CAP_COLLAB_WRITE,
    CAP_PTY, CAP_READ_ONLY,
};
use crate::mote2_features::{
    format_agent_record_json_full, owner_label, push_json_escaped, BlobStore, Mote2Frame,
    CHAN_KIND_COLLAB_ATTACH, MAX_BLOB_SIZE, MAX_BLOB_STORE_ITEMS, MAX_DAEMON_SESSIONS,
    MAX_TCP_EXT_DATA, MAX_V2_EXT_DATA, OWNER_AGENT, OWNER_HUMAN, OWNER_SHARED,
};
use crate::mote2_runtime::{
    connect_pq_tcp_with_cert, fmt_rt_err, wall_unix_seconds, RtErr, TcpV2Channel,
};
use crate::v03_ops::{push_u64_str, PersistentAuditLog, SessionRevocationGuard};
use crate::varint::{hex_encode, hex_encode_into};

pub const COLLAB_MODE_WATCH_TEXT: u16 = 1;
pub const COLLAB_MODE_AGENT_JSON: u16 = 2;
pub const COLLAB_MODE_HANDOFF: u16 = 3;
pub const COLLAB_MODE_BLOB_FETCH: u16 = 4;

/// Output bursts exceeding 4 KiB are automatically stored in the daemon's bounded `BlobStore`
/// and announced via compact `BlobNotice` frames to attached AI agent streams.
pub const BLOB_AUTO_THRESHOLD: usize = 4_096;
const MAX_PENDING_COLLAB_INPUT: usize = 64;
const MAX_BLOB_NOTICES_PER_SESSION: usize = 32;
const MAX_AGENT_CLEAN_TEXT_BYTES: usize = 8_192;
const MAX_BLOB_FETCH_REQS_PER_CHAN: usize = (MAX_BLOB_SIZE / MAX_V2_EXT_DATA) + 16;

#[derive(Clone)]
pub struct BlobNoticeRec {
    pub seq: u64,
    pub hash: [u8; 32],
    pub total_len: u64,
    pub summary: String,
}

pub struct LiveCollabSession {
    pub name: String,
    pub owner_pub: [u8; 32],
    pub control_owner: u8,
    pub gen: u64,
    pub clean_text: String,
    pub exit_code: Option<u32>,
    pub active: bool,
    pub pending_input: VecDeque<Vec<u8>>,
    pub notices: VecDeque<BlobNoticeRec>,
}

pub struct CollabHubState {
    pub sessions: Vec<LiveCollabSession>,
    pub blobs: BlobStore,
    blob_owners: Vec<([u8; 32], [u8; 32])>,
    next_notice_seq: u64,
}

impl Default for CollabHubState {
    fn default() -> Self {
        Self {
            sessions: Vec::new(),
            blobs: BlobStore::new(),
            blob_owners: Vec::new(),
            next_notice_seq: 1,
        }
    }
}

pub type SharedCollabHub = Arc<Mutex<CollabHubState>>;

pub fn new_shared_collab_hub() -> SharedCollabHub {
    Arc::new(Mutex::new(CollabHubState::default()))
}

#[cold]
#[inline(never)]
pub fn parse_control_owner(s: &str) -> Result<u8, String> {
    match s.trim().to_ascii_lowercase().as_str() {
        "human" => Ok(OWNER_HUMAN),
        "agent" => Ok(OWNER_AGENT),
        "shared" => Ok(OWNER_SHARED),
        _ => Err("invalid owner (expected human|agent|shared)".to_owned()),
    }
}

pub fn owner_name(owner: u8) -> &'static str {
    if owner <= OWNER_SHARED {
        owner_label(owner)
    } else {
        "unknown"
    }
}

/// Format a `BlobNotice` JSONL record with strict RFC 8259 string escaping (prevents JSONL
/// injection via `\n`, `\r`, `\t`, or `< 0x20` control characters in command summaries).
#[cold]
#[inline(never)]
pub fn format_blob_notice_json(hash: &[u8; 32], total_len: u64, summary: &str) -> String {
    let mut s = String::with_capacity(112 + summary.len());
    s.push_str("{\"type\":\"blob_notice\",\"sha256\":\"");
    hex_encode_into(hash, &mut s);
    s.push_str("\",\"total_len\":");
    push_u64_str(&mut s, total_len);
    s.push_str(",\"summary\":");
    push_json_escaped(&mut s, summary);
    s.push('}');
    s
}

/// Register or update a live named PTY session snapshot in `SharedCollabHub`.
/// Returns `false` and refuses mutation if another owner already holds `name` (anti-squatting).
#[cold]
#[inline(never)]
pub fn publish_session_snapshot(
    hub: &SharedCollabHub,
    name: &str,
    owner_pub: [u8; 32],
    clean_text: String,
    exit_code: Option<u32>,
    active: bool,
) -> bool {
    if name.is_empty() || name.len() > 32 || name.bytes().any(|b| b < 0x20 || b == 0x7F) {
        return false;
    }
    let clean_text = if clean_text.len() > MAX_AGENT_CLEAN_TEXT_BYTES {
        truncate_utf8(&clean_text, MAX_AGENT_CLEAN_TEXT_BYTES).to_owned()
    } else {
        clean_text
    };
    let Ok(mut st) = hub.lock() else {
        return false;
    };
    if let Some(s) = st.sessions.iter_mut().find(|s| s.name == name) {
        if !ct_eq_32(&s.owner_pub, &owner_pub) {
            // Fail closed: never allow a different user to squat/overwrite an existing session!
            return false;
        }
        let changed = s.clean_text != clean_text || s.exit_code != exit_code || s.active != active;
        if changed {
            s.clean_text = clean_text;
            s.exit_code = exit_code;
            s.active = active;
            s.gen = s.gen.saturating_add(1);
        }
        return true;
    }
    if st.sessions.len() >= MAX_DAEMON_SESSIONS {
        if let Some(pos) = st.sessions.iter().position(|s| !s.active) {
            st.sessions.remove(pos);
        } else {
            return false;
        }
    }
    st.sessions.push(LiveCollabSession {
        name: name.to_owned(),
        owner_pub,
        control_owner: OWNER_HUMAN,
        gen: 1,
        clean_text,
        exit_code,
        active,
        pending_input: VecDeque::new(),
        notices: VecDeque::new(),
    });
    true
}

/// Store a large output blob in the bounded `BlobStore` tagged with `owner_pub`, and attach a
/// `BlobNotice` to `session_name` strictly if owned by `owner_pub`.
#[cold]
#[inline(never)]
pub fn record_output_blob(
    hub: &SharedCollabHub,
    session_name: Option<&str>,
    owner_pub: [u8; 32],
    data: &[u8],
    summary: &str,
) -> Option<[u8; 32]> {
    if data.is_empty() {
        return None;
    }
    let Ok(mut st_guard) = hub.lock() else {
        return None;
    };
    let st = &mut *st_guard;
    let summary_trim = truncate_utf8(summary, 128).to_owned();
    let hash = st.blobs.put(&summary_trim, data.to_vec()).ok()?;
    let items_ref = &st.blobs.items;
    st.blob_owners
        .retain(|(h, _)| items_ref.iter().any(|e| ct_eq_32(&e.hash, h)));
    if !st
        .blob_owners
        .iter()
        .any(|(h, op)| ct_eq_32(h, &hash) && ct_eq_32(op, &owner_pub))
    {
        if st.blob_owners.len() >= MAX_BLOB_STORE_ITEMS * 4 {
            st.blob_owners.remove(0);
        }
        st.blob_owners.push((hash, owner_pub));
    }
    if let Some(name) = session_name {
        let seq = st.next_notice_seq;
        st.next_notice_seq = st.next_notice_seq.saturating_add(1);
        if let Some(s) = st
            .sessions
            .iter_mut()
            .find(|s| s.name == name && ct_eq_32(&s.owner_pub, &owner_pub))
        {
            if s.notices.len() >= MAX_BLOB_NOTICES_PER_SESSION {
                s.notices.pop_front();
            }
            s.notices.push_back(BlobNoticeRec {
                seq,
                hash,
                total_len: data.len() as u64,
                summary: summary_trim,
            });
        }
    }
    Some(hash)
}

/// Drain any authorized co-pilot input bytes queued for a live PTY session strictly owned by `owner_pub`.
#[inline(never)]
pub fn drain_collab_input(
    hub: &SharedCollabHub,
    name: &str,
    owner_pub: &[u8; 32],
) -> Vec<Vec<u8>> {
    let Ok(mut st) = hub.lock() else {
        return Vec::new();
    };
    let Some(s) = st
        .sessions
        .iter_mut()
        .find(|s| s.name == name && ct_eq_32(&s.owner_pub, owner_pub))
    else {
        return Vec::new();
    };
    if s.pending_input.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(s.pending_input.len());
    while let Some(chunk) = s.pending_input.pop_front() {
        out.push(chunk);
    }
    out
}

/// Mark a live/detached collab session inactive & exited when its owner is revoked.
#[cold]
#[inline(never)]
pub(crate) fn deactivate_collab_session(
    hub: &SharedCollabHub,
    name: &str,
    owner_pub: &[u8; 32],
) {
    let Ok(mut st) = hub.lock() else {
        return;
    };
    if let Some(s) = st
        .sessions
        .iter_mut()
        .find(|s| s.name == name && ct_eq_32(&s.owner_pub, owner_pub))
    {
        s.active = false;
        s.exit_code = Some(1);
        s.pending_input.clear();
        s.gen = s.gen.saturating_add(1);
    }
}

#[inline(never)]
fn authorize_session_access(
    sess_owner_pub: &[u8; 32],
    client_pub: &[u8; 32],
    granted_caps: u32,
    used_cert: bool,
    required_caps: u32,
) -> Result<(), RtErr> {
    if (granted_caps & required_caps) == 0 {
        return Err(RtErr::V2(Mote2CryptoError::CapabilityDenied));
    }
    if ct_eq_32(sess_owner_pub, client_pub) {
        return Ok(());
    }
    // Non-owner static keys cannot attach to another user's private session;
    // explicit CA-delegated capability certificates authorize co-pilot access.
    if used_cert {
        return Ok(());
    }
    Err(RtErr::V2(Mote2CryptoError::CapabilityDenied))
}

/// Fail-closed authorization for `AgentHandoff`:
/// - Session owner (`ct_eq_32(&owner, &client)`) or human controller with `CAP_PTY` may transition
///   control freely between `OWNER_HUMAN`, `OWNER_AGENT`, and `OWNER_SHARED`.
/// - Non-owner AI agents (`!is_human_owner`, holding `CAP_COLLAB_WRITE`) may ONLY relinquish
///   control back to `OWNER_HUMAN` — NEVER steal control into `OWNER_AGENT` or `OWNER_SHARED`!
#[inline(never)]
fn authorize_handoff(
    sess_owner_pub: &[u8; 32],
    client_pub: &[u8; 32],
    granted_caps: u32,
    used_cert: bool,
    new_owner: u8,
) -> Result<(), RtErr> {
    authorize_session_access(
        sess_owner_pub,
        client_pub,
        granted_caps,
        used_cert,
        CAP_COLLAB_WRITE | CAP_PTY,
    )?;
    let is_human_owner = ct_eq_32(sess_owner_pub, client_pub) || (granted_caps & CAP_PTY) != 0;
    if !is_human_owner && new_owner != OWNER_HUMAN {
        return Err(RtErr::V2(Mote2CryptoError::CapabilityDenied));
    }
    Ok(())
}

#[cold]
#[inline(never)]
fn audit_collab_event(
    audit_log: Option<&Arc<PersistentAuditLog>>,
    audit_signer: &HostSigner,
    cid: u64,
    actor: &str,
    event: &str,
    session_name: &str,
    owner_opt: Option<u8>,
) {
    let Some(alog) = audit_log else {
        return;
    };
    if let Some(ow) = owner_opt {
        let oname = owner_name(ow);
        let mut detail = String::with_capacity(session_name.len() + 1 + oname.len());
        detail.push_str(session_name);
        detail.push(':');
        detail.push_str(oname);
        alog.record_with_signer(audit_signer, wall_unix_seconds(), cid, actor, event, &detail);
    } else {
        alog.record_with_signer(
            audit_signer,
            wall_unix_seconds(),
            cid,
            actor,
            event,
            session_name,
        );
    }
}

#[cold]
#[inline(never)]
fn send_agent_sync_frame(
    ch: &mut TcpV2Channel,
    gen: u64,
    exit_code: Option<u32>,
    control_owner: u8,
    clean_text: String,
) -> Result<(), RtErr> {
    ch.send_frame(&Mote2Frame::AgentSync {
        gen,
        cwd: String::new(),
        has_exit: exit_code.is_some(),
        exit_code: exit_code.unwrap_or(0),
        control_owner,
        clean_text,
    })
}

struct CollabCtx<'a> {
    chan_id: u64,
    session_name: &'a str,
    client_pub: [u8; 32],
    granted_caps: u32,
    used_cert: bool,
    cert_valid_before_s: Option<u64>,
    cid: u64,
    actor: String,
    audit_signer: &'a HostSigner,
    audit_log: Option<&'a Arc<PersistentAuditLog>>,
    collab: &'a SharedCollabHub,
}

impl CollabCtx<'_> {
    #[cold]
    #[inline(never)]
    fn audit(&self, event: &str, owner_opt: Option<u8>) {
        audit_collab_event(
            self.audit_log,
            self.audit_signer,
            self.cid,
            &self.actor,
            event,
            self.session_name,
            owner_opt,
        );
    }
}

#[cold]
#[inline(never)]
fn serve_collab_blob_fetch(
    ch: &mut TcpV2Channel,
    ctx: &CollabCtx<'_>,
    rev: &mut SessionRevocationGuard<'_>,
) -> Result<(), RtErr> {
    if (ctx.granted_caps & (CAP_READ_ONLY | CAP_AGENT_STREAM | CAP_PTY | CAP_BULK_CP)) == 0 {
        return Err(RtErr::V2(Mote2CryptoError::CapabilityDenied));
    }
    for _ in 0..MAX_BLOB_FETCH_REQS_PER_CHAN {
        if rev.is_revoked() {
            send_collab_close_graceful(ch, ctx.chan_id, COLLAB_ERR_REVOKED);
            return Ok(());
        }
        let Some(frame) = ch.recv_frame()? else {
            return Ok(());
        };
        if rev.is_revoked() {
            send_collab_close_graceful(ch, ctx.chan_id, COLLAB_ERR_REVOKED);
            return Ok(());
        }
        match frame {
            Mote2Frame::ChanClose { chan_id: cid_f, .. } if cid_f == ctx.chan_id => {
                return Ok(());
            }
            Mote2Frame::BlobFetch {
                hash,
                offset,
                max_len,
            } => {
                if max_len == 0 || (max_len as usize) > MAX_BLOB_SIZE {
                    return Err(RtErr::Msg("invalid blob fetch length"));
                }
                let mut denied_probe = false;
                let fetched = {
                    let st = ctx.collab.lock().map_err(|_| "collab hub poisoned")?;
                    let cert_ok = ctx.used_cert
                        && (ctx.granted_caps & (CAP_AGENT_STREAM | CAP_READ_ONLY)) != 0;
                    let owner_ok = st
                        .blob_owners
                        .iter()
                        .any(|(h, op)| ct_eq_32(h, &hash) && ct_eq_32(op, &ctx.client_pub));
                    if let Some(item) = st.blobs.items.iter().find(|e| ct_eq_32(&e.hash, &hash)) {
                        if !(cert_ok || owner_ok) {
                            denied_probe = true;
                            None
                        } else {
                            let start = usize::try_from(offset).unwrap_or(item.data.len());
                            let slice = if start >= item.data.len() {
                                Vec::new()
                            } else {
                                let want = (max_len as usize)
                                    .min(MAX_BLOB_SIZE)
                                    .min(item.data.len() - start);
                                item.data[start..start + want].to_vec()
                            };
                            Some((slice, item.data.len() as u64))
                        }
                    } else {
                        None
                    }
                };
                if denied_probe {
                    audit_collab_event(
                        ctx.audit_log,
                        ctx.audit_signer,
                        ctx.cid,
                        &ctx.actor,
                        "blob_denied",
                        "blob",
                        None,
                    );
                }
                // Uniform error prevents non-owner static keys from confirming blob existence.
                let Some((slice, total_len)) = fetched else {
                    return Err(RtErr::Msg("blob not found"));
                };
                let mut sent = 0usize;
                loop {
                    let take = (slice.len() - sent).min(MAX_TCP_EXT_DATA);
                    let cur_off = offset.saturating_add(sent as u64);
                    let eof = cur_off.saturating_add(take as u64) >= total_len;
                    ch.send_frame(&Mote2Frame::BlobChunk {
                        hash,
                        offset: cur_off,
                        eof,
                        data: slice[sent..sent + take].to_vec(),
                    })?;
                    sent += take;
                    if sent >= slice.len() {
                        break;
                    }
                }
                let _ = ch.conn.flush();
            }
            _ => return Err(RtErr::Msg("expected BlobFetch frame")),
        }
    }
    Ok(())
}

#[cold]
#[inline(never)]
fn serve_collab_handoff(ch: &mut TcpV2Channel, ctx: &CollabCtx<'_>) -> Result<(), RtErr> {
    let Some(frame) = ch.recv_frame()? else {
        return Ok(());
    };
    let Mote2Frame::AgentHandoff { new_owner } = frame else {
        return Err(RtErr::Msg("expected AgentHandoff frame"));
    };
    if new_owner > OWNER_SHARED {
        return Err(RtErr::Msg("invalid control_owner"));
    }
    let snap_res = {
        let mut st = ctx.collab.lock().map_err(|_| "collab hub poisoned")?;
        let Some(s) = st.sessions.iter_mut().find(|s| s.name == ctx.session_name) else {
            return Err(RtErr::Msg("named session not found"));
        };
        match authorize_handoff(
            &s.owner_pub,
            &ctx.client_pub,
            ctx.granted_caps,
            ctx.used_cert,
            new_owner,
        ) {
            Ok(()) => {
                s.control_owner = new_owner;
                s.gen = s.gen.saturating_add(1);
                Ok((s.gen, s.control_owner, s.exit_code, s.clean_text.clone()))
            }
            Err(e) => Err(e),
        }
    };
    let snap = match snap_res {
        Ok(v) => v,
        Err(e) => {
            ctx.audit("handoff_denied", Some(new_owner));
            return Err(e);
        }
    };
    ctx.audit("handoff", Some(new_owner));
    send_agent_sync_frame(ch, snap.0, snap.2, snap.1, snap.3)?;
    let _ = ch.conn.flush();
    Ok(())
}

const COLLAB_ERR_NOT_FOUND: u32 = 2;
const COLLAB_ERR_DENIED: u32 = 13;
const COLLAB_ERR_EXPIRED: u32 = 110;
const COLLAB_ERR_REVOKED: u32 = 111;

#[cold]
#[inline(never)]
fn send_collab_close_graceful(ch: &mut TcpV2Channel, chan_id: u64, code: u32) {
    let _ = ch.conn.set_nonblocking(false);
    let _ = ch.send_frame(&Mote2Frame::ChanClose { chan_id, code });
    let _ = ch.conn.flush();
    let _ = ch.conn.shutdown(std::net::Shutdown::Write);
}

#[cold]
#[inline(never)]
fn serve_collab_stream(
    ch: &mut TcpV2Channel,
    ctx: &CollabCtx<'_>,
    mode: u16,
    rev: &mut SessionRevocationGuard<'_>,
    stop: Arc<AtomicBool>,
) -> Result<(), RtErr> {
    let req_cap = if mode == COLLAB_MODE_WATCH_TEXT {
        CAP_READ_ONLY | CAP_PTY | CAP_AGENT_STREAM
    } else {
        CAP_AGENT_STREAM | CAP_READ_ONLY | CAP_PTY | CAP_COLLAB_WRITE
    };
    let session_owner_pub = {
        let st = ctx.collab.lock().map_err(|_| "collab hub poisoned")?;
        let Some(s) = st.sessions.iter().find(|s| s.name == ctx.session_name) else {
            drop(st);
            send_collab_close_graceful(ch, ctx.chan_id, COLLAB_ERR_NOT_FOUND);
            return Err(RtErr::Msg("named session not found"));
        };
        if let Err(e) = authorize_session_access(
            &s.owner_pub,
            &ctx.client_pub,
            ctx.granted_caps,
            ctx.used_cert,
            req_cap,
        ) {
            drop(st);
            send_collab_close_graceful(ch, ctx.chan_id, COLLAB_ERR_DENIED);
            return Err(e);
        }
        s.owner_pub
    };
    ctx.audit(
        if mode == COLLAB_MODE_WATCH_TEXT {
            "attach_ro"
        } else {
            "attach_agent"
        },
        None,
    );

    let _ = ch.conn.set_nonblocking(true);
    let mut last_gen = 0u64;
    let mut last_notice_seq = 0u64;
    let is_agent_client = (ctx.granted_caps & CAP_PTY) == 0;

    while !stop.load(Ordering::Relaxed) {
        if rev.is_revoked() {
            send_collab_close_graceful(ch, ctx.chan_id, COLLAB_ERR_REVOKED);
            return Ok(());
        }
        if let Some(exp) = ctx.cert_valid_before_s {
            if wall_unix_seconds() >= exp {
                ctx.audit("cert_expired", None);
                send_collab_close_graceful(ch, ctx.chan_id, COLLAB_ERR_EXPIRED);
                return Ok(());
            }
        }
        if ch.pending.is_empty() {
            match ch.poll_read_nonblocking() {
                Ok(None) | Err(_) => break,
                Ok(Some(_)) => {}
            }
        }
        while let Some(p) = ch.pending.pop_front() {
            match ch.open_pkt(&p)? {
                Mote2Frame::ChanData {
                    chan_id: cid_f,
                    eof,
                    data,
                    ..
                } if cid_f == ctx.chan_id => {
                    if eof && data.is_empty() {
                        return Ok(());
                    }
                    if mode == COLLAB_MODE_WATCH_TEXT
                        || (ctx.granted_caps & (CAP_COLLAB_WRITE | CAP_PTY)) == 0
                    {
                        ctx.audit("write_denied", None);
                        return Err(RtErr::V2(Mote2CryptoError::CapabilityDenied));
                    }
                    let mut st = ctx.collab.lock().map_err(|_| "collab hub poisoned")?;
                    let Some(s) = st.sessions.iter_mut().find(|s| {
                        s.name == ctx.session_name && ct_eq_32(&s.owner_pub, &session_owner_pub)
                    }) else {
                        return Ok(());
                    };
                    let allowed = match s.control_owner {
                        OWNER_SHARED => true,
                        OWNER_AGENT => is_agent_client || ct_eq_32(&s.owner_pub, &ctx.client_pub),
                        OWNER_HUMAN => !is_agent_client && ct_eq_32(&s.owner_pub, &ctx.client_pub),
                        _ => false,
                    };
                    if !allowed {
                        drop(st);
                        ctx.audit("owner_write_denied", None);
                        return Err(RtErr::V2(Mote2CryptoError::CapabilityDenied));
                    }
                    if !data.is_empty() && s.pending_input.len() < MAX_PENDING_COLLAB_INPUT {
                        s.pending_input.push_back(data);
                    }
                }
                Mote2Frame::AgentHandoff { new_owner } => {
                    if mode == COLLAB_MODE_WATCH_TEXT || new_owner > OWNER_SHARED {
                        ctx.audit("handoff_denied", Some(new_owner));
                        return Err(RtErr::V2(Mote2CryptoError::CapabilityDenied));
                    }
                    let auth_res = {
                        let mut st = ctx.collab.lock().map_err(|_| "collab hub poisoned")?;
                        if let Some(s) = st.sessions.iter_mut().find(|s| {
                            s.name == ctx.session_name
                                && ct_eq_32(&s.owner_pub, &session_owner_pub)
                        }) {
                            match authorize_handoff(
                                &s.owner_pub,
                                &ctx.client_pub,
                                ctx.granted_caps,
                                ctx.used_cert,
                                new_owner,
                            ) {
                                Ok(()) => {
                                    s.control_owner = new_owner;
                                    s.gen = s.gen.saturating_add(1);
                                    Ok(())
                                }
                                Err(e) => Err(e),
                            }
                        } else {
                            Ok(())
                        }
                    };
                    if let Err(e) = auth_res {
                        ctx.audit("handoff_denied", Some(new_owner));
                        return Err(e);
                    }
                    ctx.audit("handoff", Some(new_owner));
                }
                Mote2Frame::ChanClose { chan_id: cid_f, .. } if cid_f == ctx.chan_id => {
                    return Ok(());
                }
                _ => return Err(RtErr::V2(Mote2CryptoError::CapabilityDenied)),
            }
        }

        let (sync_snap, new_notices, ended) = {
            let st = ctx.collab.lock().map_err(|_| "collab hub poisoned")?;
            let Some(s) = st.sessions.iter().find(|s| {
                s.name == ctx.session_name && ct_eq_32(&s.owner_pub, &session_owner_pub)
            }) else {
                break;
            };
            let sf = if s.gen > last_gen {
                last_gen = s.gen;
                Some((s.gen, s.exit_code, s.control_owner, s.clean_text.clone()))
            } else {
                None
            };
            let mut notices = Vec::new();
            if mode == COLLAB_MODE_AGENT_JSON {
                for n in &s.notices {
                    if n.seq > last_notice_seq {
                        last_notice_seq = n.seq;
                        notices.push(n.clone());
                    }
                }
            }
            (sf, notices, !s.active && s.exit_code.is_some())
        };

        if let Some(exp) = ctx.cert_valid_before_s {
            if wall_unix_seconds() >= exp {
                ctx.audit("cert_expired", None);
                send_collab_close_graceful(ch, ctx.chan_id, COLLAB_ERR_EXPIRED);
                return Ok(());
            }
        }

        if sync_snap.is_some() || !new_notices.is_empty() {
            let _ = ch.conn.set_nonblocking(false);
            if let Some((gen, exit_code, owner, clean_text)) = sync_snap {
                if send_agent_sync_frame(ch, gen, exit_code, owner, clean_text).is_err() {
                    break;
                }
            }
            for n in new_notices {
                if ch
                    .send_frame(&Mote2Frame::BlobNotice {
                        hash: n.hash,
                        total_len: n.total_len,
                        summary: n.summary,
                    })
                    .is_err()
                {
                    return Ok(());
                }
            }
            let _ = ch.conn.flush();
            let _ = ch.conn.set_nonblocking(true);
        }

        if ended {
            let _ = ch.conn.set_nonblocking(false);
            let _ = ch.send_frame(&Mote2Frame::ChanClose {
                chan_id: ctx.chan_id,
                code: 0,
            });
            let _ = ch.conn.flush();
            break;
        }
        std::thread::sleep(Duration::from_millis(15));
    }
    Ok(())
}

/// Handle `CHAN_KIND_COLLAB_ATTACH` on the daemon side:
/// - `COLLAB_MODE_WATCH_TEXT` (1): read-only live stream (rejects all writes & handoffs fail-closed)
/// - `COLLAB_MODE_AGENT_JSON` (2): live `AgentSync` + `BlobNotice` stream; optional gated agent input
/// - `COLLAB_MODE_HANDOFF` (3): atomic `AgentHandoff` ownership switch + signed audit event
/// - `COLLAB_MODE_BLOB_FETCH` (4): lazy owner-isolated `BlobFetch` -> `BlobChunk` streaming
#[cold]
#[inline(never)]
#[allow(clippy::too_many_arguments)]
pub(crate) fn serve_collab_channel(
    mut ch: TcpV2Channel,
    chan_id: u64,
    session_name: &str,
    mode: u16,
    client_pub: [u8; 32],
    granted_caps: u32,
    used_cert: bool,
    cert_valid_before_s: Option<u64>,
    audit_signer: &HostSigner,
    audit_log: Option<&Arc<PersistentAuditLog>>,
    collab: &SharedCollabHub,
    rev: &mut SessionRevocationGuard<'_>,
    stop: Arc<AtomicBool>,
) -> Result<(), RtErr> {
    if rev.is_revoked() {
        send_collab_close_graceful(&mut ch, chan_id, COLLAB_ERR_REVOKED);
        return Ok(());
    }
    let ctx = CollabCtx {
        chan_id,
        session_name,
        client_pub,
        granted_caps,
        used_cert,
        cert_valid_before_s,
        cid: ch.keys.cid,
        actor: hex_encode(&client_pub[..8]),
        audit_signer,
        audit_log,
        collab,
    };
    match mode {
        COLLAB_MODE_BLOB_FETCH => serve_collab_blob_fetch(&mut ch, &ctx, rev),
        COLLAB_MODE_HANDOFF => serve_collab_handoff(&mut ch, &ctx),
        COLLAB_MODE_WATCH_TEXT | COLLAB_MODE_AGENT_JSON => {
            serve_collab_stream(&mut ch, &ctx, mode, rev, stop)
        }
        _ => Err(RtErr::Msg("invalid collab attach mode")),
    }
}

// ============================================================================
// Client Helpers for `mote attach`, `mote handoff`, and `mote blob fetch`
// ============================================================================

/// Execute `mote handoff -s <name> --to human|agent|shared`.
#[inline(never)]
pub fn run_handoff_client(
    target_spec: &str,
    key_or_agent: &str,
    expected_server_pub: [u8; 32],
    cert_bytes: &[u8],
    session_name: &str,
    new_owner: u8,
) -> Result<(u64, u8), String> {
    run_handoff_client_inner(
        target_spec,
        key_or_agent,
        expected_server_pub,
        cert_bytes,
        session_name,
        new_owner,
    )
    .map_err(fmt_rt_err)
}

#[cold]
#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn open_collab_channel(
    target_spec: &str,
    key_or_agent: &str,
    expected_server_pub: [u8; 32],
    cert_bytes: &[u8],
    caps: u32,
    hs_session: &str,
    chan_target: &str,
    mode: u16,
) -> Result<TcpV2Channel, RtErr> {
    let (mut ch, _) = connect_pq_tcp_with_cert(
        target_spec,
        4443,
        key_or_agent,
        expected_server_pub,
        caps,
        hs_session,
        cert_bytes,
    )?;
    ch.send_frame(&Mote2Frame::ChanOpen {
        chan_id: 1,
        kind: CHAN_KIND_COLLAB_ATTACH,
        target_host: chan_target.to_owned(),
        target_port: mode,
    })?;
    Ok(ch)
}

#[cold]
#[inline(never)]
fn run_handoff_client_inner(
    target_spec: &str,
    key_or_agent: &str,
    expected_server_pub: [u8; 32],
    cert_bytes: &[u8],
    session_name: &str,
    new_owner: u8,
) -> Result<(u64, u8), RtErr> {
    let mut ch = open_collab_channel(
        target_spec,
        key_or_agent,
        expected_server_pub,
        cert_bytes,
        CAP_COLLAB_WRITE | CAP_PTY,
        session_name,
        session_name,
        COLLAB_MODE_HANDOFF,
    )?;
    ch.send_frame(&Mote2Frame::AgentHandoff { new_owner })?;
    let _ = ch.conn.flush();
    match ch.recv_frame()? {
        Some(Mote2Frame::AgentSync {
            gen,
            control_owner,
            ..
        }) => Ok((gen, control_owner)),
        _ => Err(RtErr::Msg("handoff rejected or unexpected response")),
    }
}

/// Execute `mote attach -s <name> [--read-only] [--json]` streaming to stdout (or bounded test).
#[inline(never)]
#[allow(clippy::too_many_arguments)]
pub fn run_attach_client(
    target_spec: &str,
    key_or_agent: &str,
    expected_server_pub: [u8; 32],
    cert_bytes: &[u8],
    session_name: &str,
    json_mode: bool,
    read_only: bool,
    max_events: Option<usize>,
    timeout: Option<Duration>,
) -> Result<Vec<String>, String> {
    run_attach_client_inner(
        target_spec,
        key_or_agent,
        expected_server_pub,
        cert_bytes,
        session_name,
        json_mode,
        read_only,
        max_events,
        timeout,
    )
    .map_err(fmt_rt_err)
}

#[cold]
#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn run_attach_client_inner(
    target_spec: &str,
    key_or_agent: &str,
    expected_server_pub: [u8; 32],
    cert_bytes: &[u8],
    session_name: &str,
    json_mode: bool,
    read_only: bool,
    max_events: Option<usize>,
    timeout: Option<Duration>,
) -> Result<Vec<String>, RtErr> {
    let caps = if read_only {
        CAP_READ_ONLY
    } else if json_mode {
        CAP_AGENT_STREAM | CAP_READ_ONLY
    } else {
        CAP_READ_ONLY
    };
    let mode = if json_mode {
        COLLAB_MODE_AGENT_JSON
    } else {
        COLLAB_MODE_WATCH_TEXT
    };
    let mut ch = open_collab_channel(
        target_spec,
        key_or_agent,
        expected_server_pub,
        cert_bytes,
        caps,
        session_name,
        session_name,
        mode,
    )?;
    let _ = ch.conn.flush();
    if let Some(t) = timeout {
        let _ = ch.conn.set_read_timeout(Some(t));
    } else {
        let _ = ch.conn.set_read_timeout(None);
    }

    let start = Instant::now();
    let mut records = Vec::new();
    let mut events_seen: usize = 0;
    let mut stdout = std::io::stdout();
    loop {
        if let Some(limit) = max_events {
            if records.len() >= limit {
                break;
            }
        }
        if let Some(t) = timeout {
            if start.elapsed() >= t {
                break;
            }
        }
        let frame = match ch.recv_frame() {
            Ok(Some(f)) => f,
            Ok(None) => {
                if max_events.is_none() && timeout.is_none() {
                    if events_seen == 0 {
                        return Err(RtErr::Msg(
                            "session closed before initial snapshot (session may not exist or access denied)",
                        ));
                    }
                    return Err(RtErr::Msg(
                        "observer disconnected unexpectedly before session close",
                    ));
                }
                break;
            }
            Err(RtErr::Io(_, ref e))
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut =>
            {
                break;
            }
            Err(e) => return Err(e),
        };
        let line_opt = match frame {
            Mote2Frame::AgentSync {
                gen,
                cwd,
                has_exit,
                exit_code,
                control_owner,
                clean_text,
            } => Some(if json_mode {
                format_agent_record_json_full(
                    session_name,
                    gen,
                    control_owner,
                    &cwd,
                    &clean_text,
                    if has_exit { Some(exit_code) } else { None },
                )
            } else {
                let mut s = String::with_capacity(64 + session_name.len() + clean_text.len());
                s.push_str("\x1b[2J\x1b[H[mote attach:");
                s.push_str(session_name);
                s.push_str(" owner=");
                s.push_str(owner_name(control_owner));
                s.push_str(" gen=");
                push_u64_str(&mut s, gen);
                s.push_str("]\r\n");
                s.push_str(&clean_text);
                s.push_str("\r\n");
                s
            }),
            Mote2Frame::BlobNotice {
                hash,
                total_len,
                summary,
            } => Some(format_blob_notice_json(&hash, total_len, &summary)),
            Mote2Frame::ChanClose { code, .. } => {
                if code == COLLAB_ERR_NOT_FOUND {
                    return Err(RtErr::Msg("named session not found"));
                } else if code == COLLAB_ERR_DENIED {
                    return Err(RtErr::V2(Mote2CryptoError::CapabilityDenied));
                } else if code == COLLAB_ERR_EXPIRED {
                    return Err(RtErr::Msg("observer disconnected: certificate or grant expired"));
                } else if code == COLLAB_ERR_REVOKED {
                    return Err(RtErr::Msg("observer disconnected: authorization revoked"));
                } else if code != 0 {
                    return Err(RtErr::Msg("observer closed with remote error"));
                }
                break;
            }
            _ => None,
        };
        if let Some(line) = line_opt {
            events_seen += 1;
            if max_events.is_none() {
                let _ = stdout.write_all(line.as_bytes());
                let _ = stdout.write_all(b"\n");
                let _ = stdout.flush();
            } else {
                records.push(line);
            }
        }
    }
    Ok(records)
}

/// Fetch a byte range from a content-addressed output blob (`mote blob fetch`), automatically
/// streaming in `<= MAX_V2_EXT_DATA` (1024 B) wire-compatible `BlobFetch` requests up to `MAX_BLOB_SIZE`.
#[inline(never)]
pub fn run_blob_fetch_client(
    target_spec: &str,
    key_or_agent: &str,
    expected_server_pub: [u8; 32],
    cert_bytes: &[u8],
    hash: [u8; 32],
    offset: u64,
    max_len: u32,
) -> Result<Vec<u8>, String> {
    run_blob_fetch_client_inner(
        target_spec,
        key_or_agent,
        expected_server_pub,
        cert_bytes,
        hash,
        offset,
        max_len,
    )
    .map_err(fmt_rt_err)
}

#[cold]
#[inline(never)]
fn run_blob_fetch_client_inner(
    target_spec: &str,
    key_or_agent: &str,
    expected_server_pub: [u8; 32],
    cert_bytes: &[u8],
    hash: [u8; 32],
    offset: u64,
    max_len: u32,
) -> Result<Vec<u8>, RtErr> {
    if max_len == 0 || (max_len as usize) > MAX_BLOB_SIZE {
        return Err(RtErr::Msg("invalid blob fetch length"));
    }
    let cap = max_len as usize;
    let mut ch = open_collab_channel(
        target_spec,
        key_or_agent,
        expected_server_pub,
        cert_bytes,
        CAP_READ_ONLY | CAP_AGENT_STREAM,
        "blob",
        "",
        COLLAB_MODE_BLOB_FETCH,
    )?;

    let mut out = Vec::with_capacity(cap.min(65_536));
    while out.len() < cap {
        let req_off = offset
            .checked_add(out.len() as u64)
            .ok_or("blob offset overflow")?;
        let req_len = (cap - out.len()).min(MAX_V2_EXT_DATA) as u32;
        ch.send_frame(&Mote2Frame::BlobFetch {
            hash,
            offset: req_off,
            max_len: req_len,
        })?;
        let _ = ch.conn.flush();

        let Some(frame) = ch.recv_frame()? else {
            return Err(RtErr::Msg("blob fetch rejected or closed"));
        };
        match frame {
            Mote2Frame::BlobChunk {
                hash: h,
                offset: chunk_off,
                eof,
                data,
            } if ct_eq_32(&h, &hash) && chunk_off == req_off => {
                if data.len() > req_len as usize || out.len().saturating_add(data.len()) > cap {
                    return Err(RtErr::Msg("blob fetch exceeded requested length"));
                }
                out.extend_from_slice(&data);
                if eof || data.is_empty() {
                    break;
                }
            }
            _ => return Err(RtErr::Msg("unexpected frame during blob fetch")),
        }
    }
    let _ = ch.send_frame(&Mote2Frame::ChanClose {
        chan_id: 1,
        code: 0,
    });
    let _ = ch.conn.flush();
    Ok(out)
}
