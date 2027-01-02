//! Unified MOTE Pure Protocol State Machines: `ServerSession` & `ClientSession`.
//! Runs over Post-Quantum `SessionKeysV2` (`ML-KEM-768 + X25519 + Ed25519 + ChaCha20-Poly1305`)
//! with automatic epoch rekeying, R6 previous-key retirement, and monotonic UDP roaming.
//! Zero OS I/O inside this module — 100% deterministic.

use zeroize::Zeroize;

use crate::crypto::{ct_eq_32, AEAD_TAG_LEN};
use crate::dict::{DictCodec, MAX_DECOMPRESSED_FRAME};
use crate::frame::{
    clamp_term_cols, clamp_term_rows, decode_frames_into, decode_state_diff_body,
    encode_frame_with_scratch, is_valid_signal_code, Frame, StateChunk, StateDiff,
    CLOSE_IDLE_TIMEOUT, CLOSE_PROTOCOL_ERROR, FRAME_STATE_DIFF, MAX_BULK_FRAME_BYTES,
    MAX_INPUT_FRAME_BYTES, MAX_SCROLLBACK_BATCH, MAX_STATE_CHUNKS,
};
use crate::mote2_crypto::{
    decode_client_confirm2, Mote2CryptoError, SealV2Flags, SessionKeysV2, HS2_MSG_CLIENT_CONFIRM,
    PKT_V2_HANDSHAKE_FRAG, V2_DATA_HEADER_LEN, V2_HANDSHAKE_FRAG_HDR, V2_MAX_WIRE_PAYLOAD,
};
use crate::sync::{
    apply_state_diff_owned, ChunkAssembler, PredictiveEcho, StateSyncServer, ViewportState,
};
use crate::varint::{encode_varint, CodecError};

pub const DEFAULT_COALESCE_US: u64 = 16_000;
pub const CONGESTED_COALESCE_US: u64 = 120_000;
pub const MIN_RETRANSMIT_US: u64 = 150_000;
pub const PING_INTERVAL_US: u64 = 1_000_000;
pub const IDLE_TIMEOUT_US: u64 = 30_000_000;
pub const DRAIN_TIMEOUT_US: u64 = 500_000;
pub const PROVISIONAL_TTL_US: u64 = 5_000_000;
pub const MAX_PROVISIONAL_SESSIONS: usize = 16;
pub const MAX_PROVISIONAL_RESPONSES: u64 = 3;
pub const MAX_REPLAY_CACHE: usize = 64;
pub const MAX_REORDER_INPUTS: usize = 64;
pub const MAX_REORDER_SIGNALS: usize = 32;
pub const MAX_PENDING_INPUTS: usize = 64;
pub const MAX_PENDING_INPUT_BYTES: usize = 65_536;
pub const MAX_PENDING_P2: usize = 32;
pub const MAX_PENDING_P3: usize = 64;
pub const STATE_CHUNK_SIZE: usize = 960;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SessionStats {
    pub packets_tx: u64,
    pub packets_rx: u64,
    pub wire_bytes_tx: u64,
    pub wire_bytes_rx: u64,
    pub payload_bytes_uncompressed: u64,
    pub payload_bytes_compressed: u64,
    pub diffs_sent: u64,
    pub chunks_sent: u64,
    pub coalesced_updates: u64,
    pub retransmits: u64,
    pub roam_migrations: u64,
    pub srtt_us: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lifecycle {
    Active,
    Closing {
        reason: u8,
        exit_code: u32,
        started_us: u64,
    },
    Closed {
        reason: u8,
        exit_code: u32,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProtocolError {
    Crypto(Mote2CryptoError),
    Codec(CodecError),
}

impl From<Mote2CryptoError> for ProtocolError {
    fn from(e: Mote2CryptoError) -> Self {
        Self::Crypto(e)
    }
}

impl From<CodecError> for ProtocolError {
    fn from(e: CodecError) -> Self {
        Self::Codec(e)
    }
}

impl core::fmt::Display for ProtocolError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Crypto(e) => core::fmt::Display::fmt(e, f),
            Self::Codec(e) => core::fmt::Display::fmt(e, f),
        }
    }
}

impl std::error::Error for ProtocolError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServerEvent {
    InputReady,
    SignalReady,
    ResizeReady { seq: u64, rows: u64, cols: u64 },
    Closed { reason: u8, exit_code: u32 },
    Roamed { old_peer: u64, new_peer: u64 },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClientEvent {
    ViewportUpdated(u64),
    ScrollbackReceived {
        req_id: u64,
        start_line: u64,
        total_scrollback: u64,
        lines: Vec<String>,
    },
    BulkReceived {
        channel_id: u64,
        offset: u64,
        data: Vec<u8>,
    },
    Closed {
        reason: u8,
        exit_code: u32,
    },
}

#[derive(Debug, Clone)]
struct PendingInput {
    seq: u64,
    bytes: Vec<u8>,
    last_sent_us: u64,
}

#[derive(Debug, Clone, Copy)]
struct PendingSignal {
    seq: u64,
    code: u8,
    last_sent_us: u64,
}

#[derive(Debug, Clone, Copy)]
struct PendingResize {
    seq: u64,
    rows: u64,
    cols: u64,
    last_sent_us: u64,
}

#[derive(Debug, Clone)]
struct ActiveTransfer {
    transfer_id: u64,
    base_gen: u64,
    target_gen: u64,
    compressed: bool,
    payload: Vec<u8>,
    chunk_count: usize,
}

/// Priority-1 queued item: either a standard `Frame` or a pre-encoded `FRAME_STATE_DIFF`
/// (tag + varint body_len + body) avoiding double-encoding.
enum P1Item {
    Frame(Frame),
    PreEncoded(Vec<u8>),
}

/// Reusable per-session scratch buffers eliminating steady-state heap allocations.
#[derive(Default)]
struct SessionScratch {
    rx_plain: Vec<u8>,
    rx_decomp: Vec<u8>,
    rx_frames: Vec<Frame>,
    tx_body: Vec<u8>,
    tx_batch: Vec<u8>,
    tx_cand: Vec<u8>,
    tx_comp: Vec<u8>,
    tx_best_comp: Vec<u8>,
    tx_encoded_slab: Vec<u8>,
    tx_encoded_ranges: Vec<(usize, usize)>,
}

#[inline]
fn update_srtt(current: u64, sample_us: u64) -> u64 {
    if sample_us == 0 {
        return current;
    }
    if current == 0 {
        return sample_us;
    }
    (current * 7 + sample_us) / 8
}

#[inline]
fn compute_rto_us(srtt_us: u64) -> u64 {
    (srtt_us * 2).max(MIN_RETRANSMIT_US)
}

#[inline]
pub fn adaptive_coalesce_us(srtt_us: u64, unacked_diff: bool) -> u64 {
    if unacked_diff {
        srtt_us.clamp(CONGESTED_COALESCE_US, 500_000)
    } else if srtt_us >= 100_000 {
        40_000
    } else {
        DEFAULT_COALESCE_US
    }
}

fn emit_active_transfer_chunks(tr: &ActiveTransfer, out_frames: &mut Vec<P1Item>) -> u64 {
    let total_len = tr.payload.len();
    for idx in 0..tr.chunk_count {
        let start = idx * STATE_CHUNK_SIZE;
        let end = (start + STATE_CHUNK_SIZE).min(total_len);
        out_frames.push(P1Item::Frame(Frame::StateChunk(StateChunk {
            transfer_id: tr.transfer_id,
            target_gen: tr.target_gen,
            chunk_idx: idx as u16,
            chunk_count: tr.chunk_count as u16,
            compressed: tr.compressed,
            data: tr.payload[start..end].to_vec(),
        })));
    }
    tr.chunk_count as u64
}

#[inline(never)]
fn seal_already_prepared(
    keys: &mut SessionKeysV2,
    is_server: bool,
    now_us: u64,
    stats: &mut SessionStats,
    raw_len: usize,
    wire_payload: &[u8],
    compressed: bool,
) -> Result<Vec<u8>, Mote2CryptoError> {
    stats.payload_bytes_uncompressed += raw_len as u64;
    stats.payload_bytes_compressed += wire_payload.len() as u64;
    let mut pkt = Vec::with_capacity(V2_DATA_HEADER_LEN + wire_payload.len() + AEAD_TAG_LEN);
    keys.seal_packet_policy_into(
        SealV2Flags {
            is_server,
            compressed,
        },
        wire_payload,
        now_us,
        &mut pkt,
    )?;
    stats.packets_tx += 1;
    stats.wire_bytes_tx += pkt.len() as u64;
    Ok(pkt)
}

#[inline(never)]
fn try_seal_wire_packet(
    keys: &mut SessionKeysV2,
    is_server: bool,
    now_us: u64,
    dict: &mut DictCodec,
    stats: &mut SessionStats,
    raw_payload: &[u8],
    comp_scratch: &mut Vec<u8>,
) -> Result<Option<Vec<u8>>, Mote2CryptoError> {
    if raw_payload.is_empty() {
        return Ok(None);
    }
    let compressed = dict.compress_into(raw_payload, comp_scratch);
    let wire_payload: &[u8] = if compressed { comp_scratch } else { raw_payload };
    if wire_payload.len() > V2_MAX_WIRE_PAYLOAD {
        return Ok(None);
    }
    Ok(Some(seal_already_prepared(
        keys,
        is_server,
        now_us,
        stats,
        raw_payload.len(),
        wire_payload,
        compressed,
    )?))
}

#[inline]
fn wrap_state_diff_frame(body: &[u8], out: &mut Vec<u8>) {
    out.clear();
    out.reserve(body.len() + 6);
    out.push(FRAME_STATE_DIFF);
    encode_varint(out, body.len() as u64);
    out.extend_from_slice(body);
}

enum WorkItem {
    Frame(u8, Frame),
    P1Raw(Vec<u8>),
}

#[allow(clippy::too_many_arguments)]
fn pack_mtu_packets(
    keys: &mut SessionKeysV2,
    is_server: bool,
    now_us: u64,
    dict: &mut DictCodec,
    stats: &mut SessionStats,
    scratch: &mut SessionScratch,
    p0: &mut Vec<Frame>,
    p1: &mut Vec<P1Item>,
    p2: &mut Vec<Frame>,
    p3: &mut Vec<Frame>,
    max_packets: usize,
) -> Result<Vec<Vec<u8>>, Mote2CryptoError> {
    let total = p0.len() + p1.len() + p2.len() + p3.len();
    if total == 0 {
        return Ok(Vec::new());
    }

    // Ultra-fast single-frame path (handles 99% of steady-state ACKs, Pings, Inputs, and Diffs!)
    if total == 1 && max_packets >= 1 {
        scratch.tx_batch.clear();
        if let Some(f) = p0.pop() {
            encode_frame_with_scratch(&f, &mut scratch.tx_batch, &mut scratch.tx_body);
        } else if let Some(item) = p1.pop() {
            match item {
                P1Item::Frame(f) => {
                    encode_frame_with_scratch(&f, &mut scratch.tx_batch, &mut scratch.tx_body);
                }
                P1Item::PreEncoded(raw) => {
                    if let Some(pkt) = try_seal_wire_packet(
                        keys,
                        is_server,
                        now_us,
                        dict,
                        stats,
                        &raw,
                        &mut scratch.tx_comp,
                    )? {
                        return Ok(vec![pkt]);
                    }
                    return Ok(Vec::new());
                }
            }
        } else if let Some(f) = p2.pop() {
            encode_frame_with_scratch(&f, &mut scratch.tx_batch, &mut scratch.tx_body);
        } else if let Some(f) = p3.pop() {
            encode_frame_with_scratch(&f, &mut scratch.tx_batch, &mut scratch.tx_body);
        }
        if let Some(pkt) = try_seal_wire_packet(
            keys,
            is_server,
            now_us,
            dict,
            stats,
            &scratch.tx_batch,
            &mut scratch.tx_comp,
        )? {
            return Ok(vec![pkt]);
        }
        return Ok(Vec::new());
    }

    let mut work: Vec<WorkItem> = Vec::with_capacity(total);
    for f in p0.drain(..) {
        work.push(WorkItem::Frame(0, f));
    }
    for item in p1.drain(..) {
        match item {
            P1Item::Frame(f) => work.push(WorkItem::Frame(1, f)),
            P1Item::PreEncoded(raw) => work.push(WorkItem::P1Raw(raw)),
        }
    }
    for f in p2.drain(..) {
        work.push(WorkItem::Frame(2, f));
    }
    for f in p3.drain(..) {
        work.push(WorkItem::Frame(3, f));
    }

    // Encode all frames contiguously into one reusable slab (zero per-frame Vec allocations!)
    scratch.tx_encoded_slab.clear();
    scratch.tx_encoded_ranges.clear();
    for item in &work {
        let start = scratch.tx_encoded_slab.len();
        match item {
            WorkItem::Frame(_, f) => {
                encode_frame_with_scratch(f, &mut scratch.tx_encoded_slab, &mut scratch.tx_body);
            }
            WorkItem::P1Raw(raw) => {
                scratch.tx_encoded_slab.extend_from_slice(raw);
            }
        }
        let end = scratch.tx_encoded_slab.len();
        scratch.tx_encoded_ranges.push((start, end));
    }

    let mut out = Vec::with_capacity(max_packets.min(work.len()));
    scratch.tx_batch.clear();
    let mut best_comp_valid = false;
    let mut best_comp_was_compressed = false;
    let mut idx = 0usize;

    while idx < work.len() && out.len() < max_packets {
        let (s, e) = scratch.tx_encoded_ranges[idx];
        let fb = &scratch.tx_encoded_slab[s..e];
        if scratch.tx_batch.len() + fb.len() <= V2_MAX_WIRE_PAYLOAD {
            // Guaranteed to fit even without compression — skip intermediate zstd call!
            scratch.tx_batch.extend_from_slice(fb);
            best_comp_valid = false;
            idx += 1;
        } else {
            scratch.tx_cand.clear();
            scratch.tx_cand.extend_from_slice(&scratch.tx_batch);
            scratch.tx_cand.extend_from_slice(fb);
            let was_comp = dict.compress_into(&scratch.tx_cand, &mut scratch.tx_comp);
            let wire_len = if was_comp {
                scratch.tx_comp.len()
            } else {
                scratch.tx_cand.len()
            };
            if wire_len <= V2_MAX_WIRE_PAYLOAD {
                scratch.tx_batch.extend_from_slice(fb);
                if was_comp {
                    core::mem::swap(&mut scratch.tx_best_comp, &mut scratch.tx_comp);
                    best_comp_valid = true;
                    best_comp_was_compressed = true;
                } else {
                    best_comp_valid = false;
                }
                idx += 1;
            } else if !scratch.tx_batch.is_empty() {
                if best_comp_valid && best_comp_was_compressed {
                    out.push(seal_already_prepared(
                        keys,
                        is_server,
                        now_us,
                        stats,
                        scratch.tx_batch.len(),
                        &scratch.tx_best_comp,
                        true,
                    )?);
                } else if let Some(pkt) = try_seal_wire_packet(
                    keys,
                    is_server,
                    now_us,
                    dict,
                    stats,
                    &scratch.tx_batch,
                    &mut scratch.tx_comp,
                )? {
                    out.push(pkt);
                }
                scratch.tx_batch.clear();
                best_comp_valid = false;
            } else {
                idx += 1;
            }
        }
    }

    if !scratch.tx_batch.is_empty() && out.len() < max_packets {
        if best_comp_valid && best_comp_was_compressed {
            out.push(seal_already_prepared(
                keys,
                is_server,
                now_us,
                stats,
                scratch.tx_batch.len(),
                &scratch.tx_best_comp,
                true,
            )?);
        } else if let Some(pkt) = try_seal_wire_packet(
            keys,
            is_server,
            now_us,
            dict,
            stats,
            &scratch.tx_batch,
            &mut scratch.tx_comp,
        )? {
            out.push(pkt);
        }
    }

    for item in work.into_iter().skip(idx) {
        match item {
            WorkItem::Frame(0, fr) => p0.push(fr),
            WorkItem::Frame(1, fr) => p1.push(P1Item::Frame(fr)),
            WorkItem::P1Raw(raw) => p1.push(P1Item::PreEncoded(raw)),
            WorkItem::Frame(2, fr) => p2.push(fr),
            WorkItem::Frame(_, fr) => p3.push(fr),
        }
    }
    Ok(out)
}

// ============================================================================
// ServerSession (Unified Post-Quantum State-Sync Session)
// ============================================================================

pub struct ServerSession {
    pub keys: SessionKeysV2,
    pub sync: StateSyncServer,
    pub peer_tag: u64,
    pub peer_identity: [u8; 32],
    confirm_mac: [u8; 32],
    pub dict: DictCodec,
    pub stats: SessionStats,
    pub lifecycle: Lifecycle,
    pub committed_input_seq: u64,
    pub committed_sig_seq: u64,
    pub committed_resize_seq: u64,
    pub last_rx_pkt_num: u64,
    pub highest_valid_order: u128,
    pub last_peer_activity_us: u64,
    pub last_diff_sent_us: u64,
    pub last_close_sent_us: u64,
    pub last_sent_gen: u64,
    pub next_transfer_id: u64,
    active_transfer: Option<ActiveTransfer>,
    pub last_sent_pkt_num: u64,
    pub last_sent_pkt_us: u64,
    pub unacked_streak: u64,
    need_ack_tx: bool,
    pending_echo_ts: u64,
    input_reorder: Vec<(u64, Vec<u8>)>,
    sig_reorder: Vec<(u64, u8)>,
    pending_resize: Option<PendingResize>,
    pending_p0: Vec<Frame>,
    pending_p1: Vec<P1Item>,
    pending_p2: Vec<Frame>,
    pending_p3: Vec<Frame>,
    scratch: SessionScratch,
}

impl Drop for ServerSession {
    fn drop(&mut self) {
        self.confirm_mac.zeroize();
    }
}

impl ServerSession {
    #[inline(never)]
    pub fn from_v2_with_sync(
        keys: SessionKeysV2,
        mut sync: StateSyncServer,
        peer_tag: u64,
        peer_identity: [u8; 32],
        confirm_mac: [u8; 32],
        now_us: u64,
    ) -> Self {
        // Force a full screen diff sync to the newly attached client
        sync.acked_gen = 0;
        sync.current_gen = sync.current_gen.max(1);
        Self {
            keys,
            sync,
            peer_tag,
            peer_identity,
            confirm_mac,
            dict: DictCodec::new(),
            stats: SessionStats::default(),
            lifecycle: Lifecycle::Active,
            committed_input_seq: 0,
            committed_sig_seq: 0,
            committed_resize_seq: 0,
            last_rx_pkt_num: 0,
            highest_valid_order: 0,
            last_peer_activity_us: now_us,
            last_diff_sent_us: 0,
            last_close_sent_us: 0,
            last_sent_gen: 0,
            next_transfer_id: 0,
            active_transfer: None,
            last_sent_pkt_num: 0,
            last_sent_pkt_us: 0,
            unacked_streak: 0,
            need_ack_tx: true,
            pending_echo_ts: 0,
            input_reorder: Vec::new(),
            sig_reorder: Vec::new(),
            pending_resize: None,
            pending_p0: Vec::new(),
            pending_p1: Vec::new(),
            pending_p2: Vec::new(),
            pending_p3: Vec::new(),
            scratch: SessionScratch::default(),
        }
    }

    #[inline(never)]
    pub fn from_v2(
        keys: SessionKeysV2,
        peer_tag: u64,
        peer_identity: [u8; 32],
        confirm_mac: [u8; 32],
        rows: u64,
        cols: u64,
        now_us: u64,
    ) -> Self {
        Self::from_v2_with_sync(
            keys,
            StateSyncServer::new(rows, cols),
            peer_tag,
            peer_identity,
            confirm_mac,
            now_us,
        )
    }

    #[inline]
    pub const fn is_closed(&self) -> bool {
        matches!(self.lifecycle, Lifecycle::Closed { .. })
    }

    #[inline(never)]
    pub fn take_sync(&mut self) -> StateSyncServer {
        core::mem::replace(&mut self.sync, StateSyncServer::new(1, 1))
    }

    pub fn begin_close(&mut self, reason: u8, exit_code: u32, now_us: u64) {
        if matches!(self.lifecycle, Lifecycle::Active) {
            self.lifecycle = Lifecycle::Closing {
                reason,
                exit_code,
                started_us: now_us,
            };
            self.last_close_sent_us = 0;
            if self.sync.current_gen > self.last_sent_gen {
                self.pending_p1.clear();
                self.active_transfer = None;
            }
        }
    }

    /// Immediately revoke and force-close an active session (`final_state_gen = 0`),
    /// sealing a P0 `Close` packet for immediate delivery without waiting for diff drain.
    #[cold]
    #[inline(never)]
    pub fn force_revoke_close(&mut self, now_us: u64) -> Result<Vec<Vec<u8>>, Mote2CryptoError> {
        self.begin_close(CLOSE_PROTOCOL_ERROR, 1, now_us);
        self.lifecycle = Lifecycle::Closed {
            reason: CLOSE_PROTOCOL_ERROR,
            exit_code: 1,
        };
        self.pending_p1.clear();
        self.pending_p2.clear();
        self.pending_p3.clear();
        self.active_transfer = None;
        self.pending_p0.push(Frame::Close {
            reason: CLOSE_PROTOCOL_ERROR,
            exit_code: 1,
            final_state_gen: 0,
        });
        self.poll_tx(now_us)
    }

    #[inline]
    pub fn feed_pty_output(&mut self, bytes: &[u8]) {
        let had_unsynced = self.sync.current_gen > self.last_sent_gen;
        self.sync.feed(bytes);
        if had_unsynced {
            self.stats.coalesced_updates += 1;
        }
    }

    pub fn set_echo_predict_allowed(&mut self, allow: bool) {
        self.sync.set_allow_predict(allow);
    }

    pub fn queue_bulk(&mut self, channel_id: u64, mut offset: u64, data: &[u8]) -> bool {
        if data.is_empty() {
            return true;
        }
        let chunks_needed = data.len().div_ceil(MAX_BULK_FRAME_BYTES);
        if self.pending_p3.len() + chunks_needed > MAX_PENDING_P3 {
            return false;
        }
        for chunk in data.chunks(MAX_BULK_FRAME_BYTES) {
            self.pending_p3.push(Frame::BulkChunk {
                channel_id,
                offset,
                data: chunk.to_vec(),
            });
            offset += chunk.len() as u64;
        }
        true
    }

    pub fn peek_next_input(&self) -> Option<(u64, &[u8])> {
        let want = self.committed_input_seq + 1;
        self.input_reorder
            .iter()
            .find(|(seq, _)| *seq == want)
            .map(|(seq, b)| (*seq, b.as_slice()))
    }

    pub fn commit_input_partial(&mut self, seq: u64, consumed: usize) -> bool {
        let want = self.committed_input_seq + 1;
        if seq != want {
            return false;
        }
        let Some(pos) = self.input_reorder.iter().position(|(s, _)| *s == want) else {
            return false;
        };
        if consumed < self.input_reorder[pos].1.len() {
            self.input_reorder[pos].1.drain(..consumed);
            return false;
        }
        self.input_reorder.swap_remove(pos);
        self.committed_input_seq = want;
        self.need_ack_tx = true;
        true
    }

    pub fn peek_next_signal(&self) -> Option<(u64, u8)> {
        let want = self.committed_sig_seq + 1;
        self.sig_reorder.iter().copied().find(|(s, _)| *s == want)
    }

    pub fn commit_signal(&mut self, seq: u64) -> bool {
        let want = self.committed_sig_seq + 1;
        if seq != want {
            return false;
        }
        if let Some(pos) = self.sig_reorder.iter().position(|(s, _)| *s == want) {
            self.sig_reorder.swap_remove(pos);
            self.committed_sig_seq = want;
            self.need_ack_tx = true;
            return true;
        }
        false
    }

    pub fn peek_pending_resize(&self) -> Option<(u64, u64, u64)> {
        self.pending_resize
            .filter(|r| r.seq > self.committed_resize_seq)
            .map(|r| (r.seq, r.rows, r.cols))
    }

    pub fn commit_resize(&mut self, seq: u64, rows: u64, cols: u64) {
        if seq > self.committed_resize_seq {
            self.sync.resize(rows, cols);
            self.committed_resize_seq = seq;
            self.pending_resize = None;
            self.need_ack_tx = true;
        }
    }

    pub fn on_confirm_retransmit(&mut self, cid: u64, mac: &[u8; 32], now_us: u64) -> bool {
        if cid == self.keys.cid && ct_eq_32(&self.confirm_mac, mac) {
            self.need_ack_tx = true;
            self.last_peer_activity_us = now_us;
            true
        } else {
            false
        }
    }

    pub fn on_decrypted_payload(
        &mut self,
        pkt_epoch: u32,
        pkt_num: u64,
        wire_len: usize,
        plain: &[u8],
        peer_tag: u64,
        now_us: u64,
    ) -> Result<Vec<ServerEvent>, ProtocolError> {
        if plain.len() > MAX_DECOMPRESSED_FRAME {
            return Err(CodecError::LimitExceeded.into());
        }
        decode_frames_into(plain, &mut self.scratch.rx_frames)?;
        self.process_rx_frames(pkt_epoch, pkt_num, wire_len, peer_tag, now_us)
    }

    pub fn on_packet(
        &mut self,
        pkt: &[u8],
        peer_tag: u64,
        now_us: u64,
    ) -> Result<Vec<ServerEvent>, ProtocolError> {
        // Handle retransmitted single-fragment ClientConfirm2 cleanly
        if pkt.len() > V2_HANDSHAKE_FRAG_HDR
            && pkt[0] == PKT_V2_HANDSHAKE_FRAG
            && pkt[1] == HS2_MSG_CLIENT_CONFIRM
            && pkt[10] == 0
            && pkt[11] == 1
        {
            let (cid, mac) = decode_client_confirm2(&pkt[V2_HANDSHAKE_FRAG_HDR..])?;
            if self.on_confirm_retransmit(cid, &mac, now_us) {
                return Ok(Vec::new());
            }
            return Err(Mote2CryptoError::InvalidConfirmation.into());
        }

        let (pkt_epoch, pkt_num, compressed) =
            self.keys
                .open_packet_into(true, pkt, now_us, &mut self.scratch.rx_plain)?;
        if compressed {
            self.dict
                .decompress_zstd_into(&self.scratch.rx_plain, &mut self.scratch.rx_decomp)?;
            decode_frames_into(&self.scratch.rx_decomp, &mut self.scratch.rx_frames)?;
        } else {
            if self.scratch.rx_plain.len() > MAX_DECOMPRESSED_FRAME {
                return Err(CodecError::LimitExceeded.into());
            }
            decode_frames_into(&self.scratch.rx_plain, &mut self.scratch.rx_frames)?;
        }

        self.process_rx_frames(pkt_epoch, pkt_num, pkt.len(), peer_tag, now_us)
    }

    fn process_rx_frames(
        &mut self,
        pkt_epoch: u32,
        pkt_num: u64,
        wire_len: usize,
        peer_tag: u64,
        now_us: u64,
    ) -> Result<Vec<ServerEvent>, ProtocolError> {
        self.stats.packets_rx += 1;
        self.stats.wire_bytes_rx += wire_len as u64;
        self.last_rx_pkt_num = pkt_num;
        self.last_peer_activity_us = now_us;

        let mut events = Vec::new();
        let pkt_order = ((pkt_epoch as u128) << 64) | (pkt_num as u128);
        if pkt_order > self.highest_valid_order {
            self.highest_valid_order = pkt_order;
            if peer_tag != self.peer_tag {
                let old = self.peer_tag;
                self.peer_tag = peer_tag;
                self.stats.roam_migrations += 1;
                events.push(ServerEvent::Roamed {
                    old_peer: old,
                    new_peer: peer_tag,
                });
            }
        }

        let mut frames = core::mem::take(&mut self.scratch.rx_frames);
        for f in frames.drain(..) {
            match f {
                Frame::Ack {
                    ack_pkt_num,
                    ack_state_gen,
                    rtt_echo_ts_us,
                    ..
                } => {
                    if self.sync.on_client_ack(ack_state_gen) {
                        self.unacked_streak = 0;
                    }
                    if rtt_echo_ts_us > 0 && now_us >= rtt_echo_ts_us {
                        self.stats.srtt_us =
                            update_srtt(self.stats.srtt_us, now_us - rtt_echo_ts_us);
                    } else if ack_pkt_num > 0
                        && ack_pkt_num == self.last_sent_pkt_num
                        && now_us >= self.last_sent_pkt_us
                    {
                        self.stats.srtt_us =
                            update_srtt(self.stats.srtt_us, now_us - self.last_sent_pkt_us);
                    }
                }
                Frame::Input { input_seq, bytes } => {
                    if input_seq <= self.committed_input_seq {
                        self.need_ack_tx = true;
                    } else if input_seq <= self.committed_input_seq + MAX_REORDER_INPUTS as u64
                        && self.input_reorder.len() < MAX_REORDER_INPUTS
                    {
                        if !self.input_reorder.iter().any(|(s, _)| *s == input_seq) {
                            self.input_reorder.push((input_seq, bytes));
                        }
                        if input_seq == self.committed_input_seq + 1 {
                            events.push(ServerEvent::InputReady);
                        } else {
                            self.need_ack_tx = true;
                        }
                    }
                }
                Frame::Signal { sig_seq, sig_code } => {
                    if sig_seq <= self.committed_sig_seq {
                        self.need_ack_tx = true;
                    } else if sig_seq <= self.committed_sig_seq + MAX_REORDER_SIGNALS as u64
                        && self.sig_reorder.len() < MAX_REORDER_SIGNALS
                    {
                        if !self.sig_reorder.iter().any(|(s, _)| *s == sig_seq) {
                            self.sig_reorder.push((sig_seq, sig_code));
                        }
                        if sig_seq == self.committed_sig_seq + 1 {
                            events.push(ServerEvent::SignalReady);
                        } else {
                            self.need_ack_tx = true;
                        }
                    }
                }
                Frame::Resize {
                    resize_seq,
                    rows,
                    cols,
                } => {
                    if resize_seq <= self.committed_resize_seq {
                        self.need_ack_tx = true;
                    } else if self.pending_resize.is_none_or(|p| resize_seq > p.seq) {
                        self.pending_resize = Some(PendingResize {
                            seq: resize_seq,
                            rows,
                            cols,
                            last_sent_us: now_us,
                        });
                        events.push(ServerEvent::ResizeReady {
                            seq: resize_seq,
                            rows,
                            cols,
                        });
                    }
                }
                Frame::Ping { ts_us } => {
                    self.pending_echo_ts = ts_us;
                    self.pending_p0.push(Frame::Pong { ts_us });
                }
                Frame::Pong { ts_us } => {
                    if ts_us > 0 && now_us >= ts_us {
                        self.stats.srtt_us = update_srtt(self.stats.srtt_us, now_us - ts_us);
                    }
                }
                Frame::ScrollbackReq {
                    req_id,
                    start_line,
                    count,
                } => {
                    let total_sb = self.sync.term.scrollback_len();
                    let lines = self.sync.fetch_scrollback(start_line, count);
                    if lines.is_empty() {
                        if self.pending_p2.len() < MAX_PENDING_P2 {
                            self.pending_p2.push(Frame::ScrollbackResp {
                                req_id,
                                start_line,
                                total_scrollback: total_sb,
                                lines: Vec::new(),
                            });
                        }
                    } else {
                        let mut batch_start = start_line;
                        let mut batch_lines = Vec::new();
                        let mut batch_bytes = 0usize;
                        for line in lines {
                            let cost = line.len() + 4;
                            if !batch_lines.is_empty()
                                && batch_bytes + cost > 800
                                && self.pending_p2.len() < MAX_PENDING_P2
                            {
                                let sent = batch_lines.len() as u64;
                                self.pending_p2.push(Frame::ScrollbackResp {
                                    req_id,
                                    start_line: batch_start,
                                    total_scrollback: total_sb,
                                    lines: core::mem::take(&mut batch_lines),
                                });
                                batch_start += sent;
                                batch_bytes = 0;
                            }
                            batch_bytes += cost;
                            batch_lines.push(line);
                        }
                        if !batch_lines.is_empty() && self.pending_p2.len() < MAX_PENDING_P2 {
                            self.pending_p2.push(Frame::ScrollbackResp {
                                req_id,
                                start_line: batch_start,
                                total_scrollback: total_sb,
                                lines: batch_lines,
                            });
                        }
                    }
                }
                Frame::Close {
                    reason, exit_code, ..
                } => {
                    self.lifecycle = Lifecycle::Closed { reason, exit_code };
                    self.pending_p0.push(Frame::Close {
                        reason,
                        exit_code,
                        final_state_gen: self.sync.current_gen,
                    });
                    events.push(ServerEvent::Closed { reason, exit_code });
                }
                _ => {}
            }
        }
        self.scratch.rx_frames = frames;
        Ok(events)
    }

    pub fn poll_tx(&mut self, now_us: u64) -> Result<Vec<Vec<u8>>, Mote2CryptoError> {
        let mut is_closing = matches!(self.lifecycle, Lifecycle::Closing { .. });
        match self.lifecycle {
            Lifecycle::Active => {
                if self.last_peer_activity_us > 0
                    && now_us >= self.last_peer_activity_us + IDLE_TIMEOUT_US
                {
                    self.begin_close(CLOSE_IDLE_TIMEOUT, 1, now_us);
                    is_closing = true;
                }
            }
            Lifecycle::Closing {
                reason,
                exit_code,
                started_us,
            } => {
                if now_us >= started_us + DRAIN_TIMEOUT_US {
                    self.lifecycle = Lifecycle::Closed { reason, exit_code };
                    is_closing = false;
                }
            }
            Lifecycle::Closed { .. } => {
                if self.pending_p0.is_empty() {
                    return Ok(Vec::new());
                }
            }
        }

        if self.need_ack_tx {
            self.need_ack_tx = false;
            self.pending_p0.push(Frame::Ack {
                ack_pkt_num: self.last_rx_pkt_num,
                ack_state_gen: self.sync.current_gen,
                ack_input_seq: self.committed_input_seq,
                ack_sig_seq: self.committed_sig_seq,
                ack_resize_seq: self.committed_resize_seq,
                rtt_echo_ts_us: self.pending_echo_ts,
            });
            self.pending_echo_ts = 0;
        }

        let mut fast_sealed_pkt: Option<Vec<u8>> = None;

        if self.pending_p1.is_empty() && !self.is_closed() {
            let unacked_diff = self.last_sent_gen > self.sync.acked_gen;
            let base_coalesce = adaptive_coalesce_us(self.stats.srtt_us, unacked_diff);
            let backoff_shift = self.unacked_streak.min(3);
            let coalesce_us = if unacked_diff {
                (base_coalesce << backoff_shift).min(1_000_000)
            } else {
                base_coalesce
            };
            let rto_us = compute_rto_us(self.stats.srtt_us) << backoff_shift;
            let has_new_state = self.sync.current_gen > self.last_sent_gen;
            let need_retransmit = self.sync.has_unsynced_changes()
                && self.last_diff_sent_us > 0
                && now_us >= self.last_diff_sent_us + rto_us;
            let force_closing = is_closing && has_new_state;
            let should_send = force_closing
                || (has_new_state
                    && (self.last_diff_sent_us == 0
                        || now_us >= self.last_diff_sent_us + coalesce_us))
                || need_retransmit;

            if should_send {
                let expected_base = self.sync.acked_gen;
                let reused = if let Some(tr) = &self.active_transfer {
                    if tr.target_gen == self.sync.current_gen && tr.base_gen == expected_base {
                        let chunks = emit_active_transfer_chunks(tr, &mut self.pending_p1);
                        self.last_diff_sent_us = now_us;
                        self.unacked_streak += 1;
                        self.stats.diffs_sent += 1;
                        self.stats.chunks_sent += chunks;
                        if need_retransmit && !has_new_state {
                            self.stats.retransmits += 1;
                        }
                        true
                    } else {
                        false
                    }
                } else {
                    false
                };

                if !reused {
                    let (base_gen, diff_target, cur_snap) = self
                        .sync
                        .prepare_diff_encoded(self.committed_input_seq, &mut self.scratch.tx_body);
                    self.next_transfer_id += 1;

                    let mut emitted = false;
                    let mut chunks = 0u64;
                    let mut cached_tr: Option<ActiveTransfer> = None;

                    let can_fast_seal =
                        !is_closing && self.pending_p2.is_empty() && self.pending_p3.is_empty();
                    let small_raw = self.scratch.tx_body.len() + 32 <= V2_MAX_WIRE_PAYLOAD;

                    if can_fast_seal {
                        self.scratch.tx_batch.clear();
                        for f in &self.pending_p0 {
                            encode_frame_with_scratch(
                                f,
                                &mut self.scratch.tx_batch,
                                &mut self.scratch.tx_cand,
                            );
                        }
                        self.scratch.tx_batch.push(FRAME_STATE_DIFF);
                        encode_varint(
                            &mut self.scratch.tx_batch,
                            self.scratch.tx_body.len() as u64,
                        );
                        self.scratch
                            .tx_batch
                            .extend_from_slice(&self.scratch.tx_body);
                        if small_raw {
                            if let Some(pkt) = try_seal_wire_packet(
                                &mut self.keys,
                                true,
                                now_us,
                                &mut self.dict,
                                &mut self.stats,
                                &self.scratch.tx_batch,
                                &mut self.scratch.tx_comp,
                            )? {
                                self.pending_p0.clear();
                                fast_sealed_pkt = Some(pkt);
                                emitted = true;
                            }
                        } else {
                            let was_comp = self
                                .dict
                                .compress_into(&self.scratch.tx_batch, &mut self.scratch.tx_comp);
                            if was_comp && self.scratch.tx_comp.len() + 32 <= V2_MAX_WIRE_PAYLOAD {
                                self.pending_p0.clear();
                                fast_sealed_pkt = Some(seal_already_prepared(
                                    &mut self.keys,
                                    true,
                                    now_us,
                                    &mut self.stats,
                                    self.scratch.tx_batch.len(),
                                    &self.scratch.tx_comp,
                                    true,
                                )?);
                                emitted = true;
                            }
                        }
                    }

                    if !emitted {
                        let mut fit_single = small_raw;
                        let mut was_comp = false;
                        if !fit_single {
                            was_comp = self
                                .dict
                                .compress_into(&self.scratch.tx_body, &mut self.scratch.tx_comp);
                            let comp_len = if was_comp {
                                self.scratch.tx_comp.len()
                            } else {
                                self.scratch.tx_body.len()
                            };
                            fit_single = comp_len + 32 <= V2_MAX_WIRE_PAYLOAD;
                        }
                        if fit_single {
                            let mut framed = Vec::with_capacity(self.scratch.tx_body.len() + 6);
                            wrap_state_diff_frame(&self.scratch.tx_body, &mut framed);
                            self.pending_p1.push(P1Item::PreEncoded(framed));
                            emitted = true;
                        } else {
                            let comp_slice: &[u8] = if was_comp {
                                &self.scratch.tx_comp
                            } else {
                                &self.scratch.tx_body
                            };
                            let chunk_count = comp_slice.len().div_ceil(STATE_CHUNK_SIZE);
                            if chunk_count > 0 && chunk_count <= MAX_STATE_CHUNKS {
                                let tr = ActiveTransfer {
                                    transfer_id: self.next_transfer_id,
                                    base_gen,
                                    target_gen: diff_target,
                                    compressed: was_comp,
                                    payload: comp_slice.to_vec(),
                                    chunk_count,
                                };
                                chunks = emit_active_transfer_chunks(&tr, &mut self.pending_p1);
                                cached_tr = Some(tr);
                                emitted = true;
                            }
                        }
                    }

                    if emitted {
                        self.sync.mark_emitted_compact(cur_snap);
                        self.active_transfer = cached_tr;
                        self.last_sent_gen = diff_target;
                        self.last_diff_sent_us = now_us;
                        self.unacked_streak += 1;
                        self.stats.diffs_sent += 1;
                        self.stats.chunks_sent += chunks;
                        if need_retransmit && !has_new_state {
                            self.stats.retransmits += 1;
                        }
                    }
                }
            }
        }

        if let Some(pkt) = fast_sealed_pkt {
            self.last_sent_pkt_num = self.keys.tx_pkt_num;
            self.last_sent_pkt_us = now_us;
            return Ok(vec![pkt]);
        }

        if let Lifecycle::Closing {
            reason, exit_code, ..
        } = self.lifecycle
        {
            let should_send_close = self.last_sent_gen == self.sync.current_gen
                && (self.last_close_sent_us == 0
                    || now_us >= self.last_close_sent_us + MIN_RETRANSMIT_US);
            if should_send_close {
                self.last_close_sent_us = now_us;
                self.pending_p1.push(P1Item::Frame(Frame::Close {
                    reason,
                    exit_code,
                    final_state_gen: self.sync.current_gen,
                }));
            }
        }

        if self.pending_p0.is_empty()
            && self.pending_p1.is_empty()
            && self.pending_p2.is_empty()
            && self.pending_p3.is_empty()
        {
            return Ok(Vec::new());
        }

        let pkts = pack_mtu_packets(
            &mut self.keys,
            true,
            now_us,
            &mut self.dict,
            &mut self.stats,
            &mut self.scratch,
            &mut self.pending_p0,
            &mut self.pending_p1,
            &mut self.pending_p2,
            &mut self.pending_p3,
            64,
        )?;
        if !pkts.is_empty() {
            self.last_sent_pkt_num = self.keys.tx_pkt_num;
            self.last_sent_pkt_us = now_us;
        }
        Ok(pkts)
    }
}

// ============================================================================
// ClientSession (Unified Post-Quantum State-Sync Client)
// ============================================================================

pub struct ClientSession {
    pub keys: SessionKeysV2,
    pub viewport: ViewportState,
    pub predict: PredictiveEcho,
    pub assembler: ChunkAssembler,
    pub server_identity: [u8; 32],
    pub dict: DictCodec,
    pub stats: SessionStats,
    pub lifecycle: Lifecycle,
    pending_close: Option<(u8, u32, u64)>,
    pub confirmed_by_server: bool,
    confirm_started_us: u64,
    cached_confirm_pkt: Vec<u8>,
    last_confirm_sent_us: u64,
    confirm_retries: u64,
    pub next_input_seq: u64,
    pub next_sig_seq: u64,
    pub next_resize_seq: u64,
    pub next_sb_req_id: u64,
    pub max_tx_input_seq: u64,
    pub max_tx_sig_seq: u64,
    pub max_tx_resize_seq: u64,
    pub acked_input_seq: u64,
    pub acked_sig_seq: u64,
    pub acked_resize_seq: u64,
    pub last_rx_pkt_num: u64,
    pub last_peer_activity_us: u64,
    pub last_ping_us: u64,
    pub last_tx_us: u64,
    pub pending_input_bytes: usize,
    unacked_inputs: Vec<PendingInput>,
    unacked_signals: Vec<PendingSignal>,
    pending_resize: Option<PendingResize>,
    pending_p0: Vec<Frame>,
    pending_p2: Vec<Frame>,
    scratch: SessionScratch,
}

impl ClientSession {
    #[inline(never)]
    pub fn from_v2(
        keys: SessionKeysV2,
        server_identity: [u8; 32],
        cached_confirm_pkt: Vec<u8>,
        rows: u64,
        cols: u64,
        now_us: u64,
    ) -> Self {
        Self {
            keys,
            viewport: ViewportState::empty(clamp_term_rows(rows), clamp_term_cols(cols)),
            predict: PredictiveEcho::new(),
            assembler: ChunkAssembler::new(),
            server_identity,
            dict: DictCodec::new(),
            stats: SessionStats::default(),
            lifecycle: Lifecycle::Active,
            pending_close: None,
            confirmed_by_server: false,
            confirm_started_us: now_us,
            cached_confirm_pkt,
            last_confirm_sent_us: now_us,
            confirm_retries: 0,
            next_input_seq: 0,
            next_sig_seq: 0,
            next_resize_seq: 0,
            next_sb_req_id: 0,
            max_tx_input_seq: 0,
            max_tx_sig_seq: 0,
            max_tx_resize_seq: 0,
            acked_input_seq: 0,
            acked_sig_seq: 0,
            acked_resize_seq: 0,
            last_rx_pkt_num: 0,
            last_peer_activity_us: now_us,
            last_ping_us: 0,
            last_tx_us: now_us,
            pending_input_bytes: 0,
            unacked_inputs: Vec::new(),
            unacked_signals: Vec::new(),
            pending_resize: None,
            pending_p0: Vec::new(),
            pending_p2: Vec::new(),
            scratch: SessionScratch::default(),
        }
    }
    #[inline]
    pub const fn is_closed(&self) -> bool {
        matches!(self.lifecycle, Lifecycle::Closed { .. })
    }

    pub fn send_input(&mut self, bytes: Vec<u8>, now_us: u64) -> bool {
        if bytes.is_empty()
            || bytes.len() > MAX_INPUT_FRAME_BYTES
            || !matches!(self.lifecycle, Lifecycle::Active)
        {
            return false;
        }
        if self.unacked_inputs.len() >= MAX_PENDING_INPUTS
            || self.pending_input_bytes + bytes.len() > MAX_PENDING_INPUT_BYTES
        {
            return false;
        }
        self.next_input_seq += 1;
        let seq = self.next_input_seq;
        self.predict.on_local_input(seq, &bytes, &self.viewport);
        self.pending_input_bytes += bytes.len();
        self.pending_p0.push(Frame::Input {
            input_seq: seq,
            bytes: bytes.clone(),
        });
        self.unacked_inputs.push(PendingInput {
            seq,
            bytes,
            last_sent_us: now_us,
        });
        true
    }

    pub fn send_signal(&mut self, sig_code: u8, now_us: u64) -> bool {
        if !matches!(self.lifecycle, Lifecycle::Active) || !is_valid_signal_code(sig_code) {
            return false;
        }
        if self.unacked_signals.len() >= MAX_REORDER_SIGNALS {
            return false;
        }
        self.next_sig_seq += 1;
        let seq = self.next_sig_seq;
        self.predict.clear_pending();
        self.pending_p0.push(Frame::Signal {
            sig_seq: seq,
            sig_code,
        });
        self.unacked_signals.push(PendingSignal {
            seq,
            code: sig_code,
            last_sent_us: now_us,
        });
        true
    }

    pub fn send_resize(&mut self, rows: u64, cols: u64, now_us: u64) {
        if !matches!(self.lifecycle, Lifecycle::Active) {
            return;
        }
        let r = clamp_term_rows(rows);
        let c = clamp_term_cols(cols);
        self.next_resize_seq += 1;
        let seq = self.next_resize_seq;
        self.predict.clear_pending();
        self.pending_resize = Some(PendingResize {
            seq,
            rows: r,
            cols: c,
            last_sent_us: now_us,
        });
        self.pending_p0.push(Frame::Resize {
            resize_seq: seq,
            rows: r,
            cols: c,
        });
    }

    pub fn request_scrollback(&mut self, start_line: u64, count: u64) -> u64 {
        self.next_sb_req_id += 1;
        let id = self.next_sb_req_id;
        let capped = count.clamp(1, MAX_SCROLLBACK_BATCH as u64);
        if self.pending_p2.len() < MAX_PENDING_P2 {
            self.pending_p2.push(Frame::ScrollbackReq {
                req_id: id,
                start_line,
                count: capped,
            });
        }
        id
    }

    pub fn begin_close(&mut self, reason: u8, now_us: u64) {
        if matches!(self.lifecycle, Lifecycle::Active) {
            self.lifecycle = Lifecycle::Closing {
                reason,
                exit_code: 0,
                started_us: now_us,
            };
            self.pending_p0.push(Frame::Close {
                reason,
                exit_code: 0,
                final_state_gen: 0,
            });
        }
    }

    fn retire_inputs(&mut self, acked: u64) {
        self.unacked_inputs.retain(|i| i.seq > acked);
        self.pending_input_bytes = self.unacked_inputs.iter().map(|i| i.bytes.len()).sum();
    }

    fn commit_state_diff_owned(&mut self, d: StateDiff, events: &mut Vec<ClientEvent>) {
        if d.echo_input_seq > self.acked_input_seq && d.echo_input_seq <= self.max_tx_input_seq {
            self.acked_input_seq = d.echo_input_seq;
            self.retire_inputs(d.echo_input_seq);
        }
        if apply_state_diff_owned(&mut self.viewport, d) {
            self.predict
                .on_server_state(self.acked_input_seq, &self.viewport, self.stats.srtt_us);
            events.push(ClientEvent::ViewportUpdated(self.viewport.gen));
        }
    }

    pub fn on_packet(
        &mut self,
        pkt: &[u8],
        now_us: u64,
    ) -> Result<Vec<ClientEvent>, ProtocolError> {
        let (_, pkt_num, compressed) =
            self.keys
                .open_packet_into(false, pkt, now_us, &mut self.scratch.rx_plain)?;
        if compressed {
            self.dict
                .decompress_zstd_into(&self.scratch.rx_plain, &mut self.scratch.rx_decomp)?;
            decode_frames_into(&self.scratch.rx_decomp, &mut self.scratch.rx_frames)?;
        } else {
            if self.scratch.rx_plain.len() > MAX_DECOMPRESSED_FRAME {
                return Err(CodecError::LimitExceeded.into());
            }
            decode_frames_into(&self.scratch.rx_plain, &mut self.scratch.rx_frames)?;
        }

        self.confirmed_by_server = true;
        self.stats.packets_rx += 1;
        self.stats.wire_bytes_rx += pkt.len() as u64;
        self.last_rx_pkt_num = pkt_num;
        self.last_peer_activity_us = now_us;

        let mut events = Vec::new();
        let mut need_ack = false;

        let mut frames = core::mem::take(&mut self.scratch.rx_frames);
        for f in frames.drain(..) {
            match f {
                Frame::Ack {
                    ack_input_seq,
                    ack_sig_seq,
                    ack_resize_seq,
                    rtt_echo_ts_us,
                    ..
                } => {
                    if ack_input_seq > self.acked_input_seq
                        && ack_input_seq <= self.max_tx_input_seq
                    {
                        self.acked_input_seq = ack_input_seq;
                        self.retire_inputs(ack_input_seq);
                    }
                    if ack_sig_seq > self.acked_sig_seq && ack_sig_seq <= self.max_tx_sig_seq {
                        self.acked_sig_seq = ack_sig_seq;
                        self.unacked_signals.retain(|s| s.seq > ack_sig_seq);
                    }
                    if ack_resize_seq > self.acked_resize_seq
                        && ack_resize_seq <= self.max_tx_resize_seq
                    {
                        self.acked_resize_seq = ack_resize_seq;
                        if self.pending_resize.is_some_and(|pr| pr.seq <= ack_resize_seq) {
                            self.pending_resize = None;
                        }
                    }
                    if rtt_echo_ts_us > 0 && now_us >= rtt_echo_ts_us {
                        self.stats.srtt_us =
                            update_srtt(self.stats.srtt_us, now_us - rtt_echo_ts_us);
                        self.predict.update_rtt(self.stats.srtt_us);
                    }
                }
                Frame::Ping { ts_us } => {
                    self.pending_p0.push(Frame::Pong { ts_us });
                }
                Frame::Pong { ts_us } => {
                    if ts_us > 0 && now_us >= ts_us {
                        self.stats.srtt_us = update_srtt(self.stats.srtt_us, now_us - ts_us);
                        self.predict.update_rtt(self.stats.srtt_us);
                    }
                }
                Frame::StateDiff(d) => {
                    need_ack = true;
                    self.commit_state_diff_owned(d, &mut events);
                }
                Frame::StateChunk(ch) => {
                    if ch.target_gen <= self.viewport.gen {
                        need_ack = true;
                    } else if let Some((outer_gen, raw, was_comp)) =
                        self.assembler.push(&ch, self.viewport.gen)
                    {
                        let body_ok = if was_comp {
                            self.dict
                                .decompress_zstd_into(&raw, &mut self.scratch.rx_decomp)
                                .is_ok()
                        } else if raw.len() <= MAX_DECOMPRESSED_FRAME {
                            self.scratch.rx_decomp.clear();
                            self.scratch.rx_decomp.extend_from_slice(&raw);
                            true
                        } else {
                            false
                        };
                        if body_ok {
                            if let Ok(d) = decode_state_diff_body(&self.scratch.rx_decomp) {
                                if d.target_gen == outer_gen {
                                    need_ack = true;
                                    self.commit_state_diff_owned(d, &mut events);
                                }
                            }
                        }
                    }
                }
                Frame::ScrollbackResp {
                    req_id,
                    start_line,
                    total_scrollback,
                    lines,
                } => {
                    need_ack = true;
                    if req_id == self.next_sb_req_id {
                        events.push(ClientEvent::ScrollbackReceived {
                            req_id,
                            start_line,
                            total_scrollback,
                            lines,
                        });
                    }
                }
                Frame::BulkChunk {
                    channel_id,
                    offset,
                    data,
                } => {
                    need_ack = true;
                    events.push(ClientEvent::BulkReceived {
                        channel_id,
                        offset,
                        data,
                    });
                }
                Frame::Close {
                    reason,
                    exit_code,
                    final_state_gen,
                } => {
                    need_ack = true;
                    self.pending_close = Some((reason, exit_code, final_state_gen));
                }
                _ => {}
            }
        }
        self.scratch.rx_frames = frames;

        if need_ack {
            self.pending_p0.push(Frame::Ack {
                ack_pkt_num: self.last_rx_pkt_num,
                ack_state_gen: self.viewport.gen,
                ack_input_seq: self.acked_input_seq,
                ack_sig_seq: self.acked_sig_seq,
                ack_resize_seq: self.acked_resize_seq,
                rtt_echo_ts_us: 0,
            });
        }
        if let Some((reason, exit_code, final_gen)) = self.pending_close {
            if self.viewport.gen >= final_gen {
                self.pending_close = None;
                self.lifecycle = Lifecycle::Closed { reason, exit_code };
                self.pending_p0.push(Frame::Close {
                    reason,
                    exit_code,
                    final_state_gen: self.viewport.gen,
                });
                events.push(ClientEvent::Closed { reason, exit_code });
            }
        }
        Ok(events)
    }

    pub fn poll_tx(&mut self, now_us: u64) -> Result<Vec<Vec<u8>>, Mote2CryptoError> {
        let mut out = Vec::new();
        if !self.confirmed_by_server {
            if now_us >= self.confirm_started_us + PROVISIONAL_TTL_US {
                self.lifecycle = Lifecycle::Closed {
                    reason: CLOSE_IDLE_TIMEOUT,
                    exit_code: 1,
                };
                return Ok(out);
            }
            if self.confirm_retries < 8 {
                let shift = self.confirm_retries.min(3);
                if now_us >= self.last_confirm_sent_us + (MIN_RETRANSMIT_US << shift) {
                    self.confirm_retries += 1;
                    self.last_confirm_sent_us = now_us;
                    self.stats.retransmits += 1;
                    out.push(self.cached_confirm_pkt.clone());
                }
            }
        }

        match self.lifecycle {
            Lifecycle::Active => {
                if self.last_peer_activity_us > 0
                    && now_us >= self.last_peer_activity_us + IDLE_TIMEOUT_US
                {
                    self.lifecycle = Lifecycle::Closed {
                        reason: CLOSE_IDLE_TIMEOUT,
                        exit_code: 1,
                    };
                    return Ok(out);
                }
            }
            Lifecycle::Closing {
                reason,
                exit_code,
                started_us,
            } => {
                if now_us >= started_us + DRAIN_TIMEOUT_US {
                    self.lifecycle = Lifecycle::Closed { reason, exit_code };
                } else if now_us >= self.last_tx_us + MIN_RETRANSMIT_US {
                    self.pending_p0.push(Frame::Close {
                        reason,
                        exit_code,
                        final_state_gen: 0,
                    });
                }
            }
            Lifecycle::Closed { .. } => {
                if self.pending_p0.is_empty() {
                    return Ok(out);
                }
            }
        }

        let rto_us = compute_rto_us(self.stats.srtt_us);
        for sig in &mut self.unacked_signals {
            if now_us >= sig.last_sent_us + rto_us {
                sig.last_sent_us = now_us;
                self.stats.retransmits += 1;
                self.pending_p0.push(Frame::Signal {
                    sig_seq: sig.seq,
                    sig_code: sig.code,
                });
            }
        }
        if let Some(pr) = &mut self.pending_resize {
            if now_us >= pr.last_sent_us + rto_us {
                pr.last_sent_us = now_us;
                self.stats.retransmits += 1;
                self.pending_p0.push(Frame::Resize {
                    resize_seq: pr.seq,
                    rows: pr.rows,
                    cols: pr.cols,
                });
            }
        }
        for inp in &mut self.unacked_inputs {
            if now_us >= inp.last_sent_us + rto_us {
                inp.last_sent_us = now_us;
                self.stats.retransmits += 1;
                self.pending_p0.push(Frame::Input {
                    input_seq: inp.seq,
                    bytes: inp.bytes.clone(),
                });
            }
        }
        if matches!(self.lifecycle, Lifecycle::Active)
            && (self.last_ping_us == 0 || now_us >= self.last_ping_us + PING_INTERVAL_US)
        {
            self.last_ping_us = now_us;
            self.pending_p0.push(Frame::Ping { ts_us: now_us });
        }

        if self.pending_p0.is_empty() && self.pending_p2.is_empty() {
            return Ok(out);
        }

        let mut cand_in = self.max_tx_input_seq;
        let mut cand_sig = self.max_tx_sig_seq;
        let mut cand_res = self.max_tx_resize_seq;
        for fr in &self.pending_p0 {
            match fr {
                Frame::Input { input_seq, .. } => cand_in = cand_in.max(*input_seq),
                Frame::Signal { sig_seq, .. } => cand_sig = cand_sig.max(*sig_seq),
                Frame::Resize { resize_seq, .. } => cand_res = cand_res.max(*resize_seq),
                _ => {}
            }
        }

        let mut empty_p1 = Vec::new();
        let mut empty_p3 = Vec::new();
        let pkts = pack_mtu_packets(
            &mut self.keys,
            false,
            now_us,
            &mut self.dict,
            &mut self.stats,
            &mut self.scratch,
            &mut self.pending_p0,
            &mut empty_p1,
            &mut self.pending_p2,
            &mut empty_p3,
            16,
        )?;
        if !pkts.is_empty() {
            self.last_tx_us = now_us;
            let min_rem_in = self
                .pending_p0
                .iter()
                .filter_map(|f| match f {
                    Frame::Input { input_seq, .. } => Some(*input_seq),
                    _ => None,
                })
                .min();
            let min_rem_sig = self
                .pending_p0
                .iter()
                .filter_map(|f| match f {
                    Frame::Signal { sig_seq, .. } => Some(*sig_seq),
                    _ => None,
                })
                .min();
            let min_rem_res = self
                .pending_p0
                .iter()
                .filter_map(|f| match f {
                    Frame::Resize { resize_seq, .. } => Some(*resize_seq),
                    _ => None,
                })
                .min();
            self.max_tx_input_seq = self
                .max_tx_input_seq
                .max(min_rem_in.map_or(cand_in, |m| m.saturating_sub(1)));
            self.max_tx_sig_seq = self
                .max_tx_sig_seq
                .max(min_rem_sig.map_or(cand_sig, |m| m.saturating_sub(1)));
            self.max_tx_resize_seq = self
                .max_tx_resize_seq
                .max(min_rem_res.map_or(cand_res, |m| m.saturating_sub(1)));
        }
        out.extend(pkts);
        Ok(out)
    }
}
