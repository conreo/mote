//! MOTE/2 Extension Frames, Lazy Content-Addressed `BlobStore`, TCP/443 Framing Fallback,
//! Structured Agent JSON Stream, and Multi-Session Persistent `Mote2DaemonHub`.
//! 100% wire-compatible with hardened Blood `src/mote2_features.blood`.

use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519Secret};
use zeroize::Zeroizing;

use crate::crypto::IdentityKey;
use crate::dict::DictCodec;
use crate::mote2_crypto::{
    authorize_capability, ct_eq_16, ct_eq_32, decode_and_verify_client_hello2,
    decode_client_confirm2, derive_v2_session_keys, encode_cookie_retry,
    encode_server_hello2_with_signer, fragment_handshake_msg, mlkem768_encaps_deterministic,
    AuditLog, CookieAuthority, HandshakeReassembler, Mote2CryptoError, MoteCert, SealV2Flags,
    SessionKeysV2, CAP_AGENT_STREAM, CAP_ALL_INTERACTIVE, CAP_BULK_CP, CAP_COLLAB_WRITE, CAP_EXEC,
    CAP_PORT_FWD, CAP_PTY, CAP_READ_ONLY, HS2_MSG_SERVER_HELLO, MAX_TCP_PACKET, PKT_V2_DATA,
    V2_DATA_HEADER_LEN,
};
use crate::privsep::HostSigner;
use crate::sync::StateSyncServer;
use crate::varint::{decode_varint, encode_varint, CodecError};

pub const V2_FRAME_EXEC_REQ: u8 = 0x20;
pub const V2_FRAME_EXEC_DATA: u8 = 0x21;
pub const V2_FRAME_EXEC_EXIT: u8 = 0x22;
pub const V2_FRAME_CHAN_OPEN: u8 = 0x23;
pub const V2_FRAME_CHAN_DATA: u8 = 0x24;
pub const V2_FRAME_CHAN_CLOSE: u8 = 0x25;
pub const V2_FRAME_BLOB_NOTICE: u8 = 0x26;
pub const V2_FRAME_BLOB_FETCH: u8 = 0x27;
pub const V2_FRAME_BLOB_CHUNK: u8 = 0x28;
pub const V2_FRAME_AGENT_SYNC: u8 = 0x29;
pub const V2_FRAME_AGENT_HANDOFF: u8 = 0x2A;
pub const V2_FRAME_REKEY: u8 = 0x2B;
pub const V2_FRAME_EXEC_SIGNAL: u8 = 0x2C;

pub const EXEC_SIG_INT: u8 = 1;
pub const EXEC_SIG_TERM: u8 = 2;
pub const EXEC_SIG_HUP: u8 = 3;
pub const EXEC_SIG_KILL: u8 = 4;

#[inline]
pub const fn is_valid_exec_signal(sig: u8) -> bool {
    matches!(sig, EXEC_SIG_INT | EXEC_SIG_TERM | EXEC_SIG_HUP | EXEC_SIG_KILL)
}

pub const STREAM_STDIN: u8 = 0;
pub const STREAM_STDOUT: u8 = 1;
pub const STREAM_STDERR: u8 = 2;

pub const CHAN_KIND_TCP_FWD: u8 = 1;
pub const CHAN_KIND_BULK_CP: u8 = 2;
pub const CHAN_KIND_REV_FWD: u8 = 3;
pub const CHAN_KIND_UNIX_FWD: u8 = 4;
pub const CHAN_KIND_RAW_PTY: u8 = 5;
pub const CHAN_KIND_COLLAB_ATTACH: u8 = 6;
pub const CHAN_KIND_AGENT_FWD: u8 = 7;
pub const CHAN_KIND_MUX_PING: u8 = 8;

pub const OWNER_HUMAN: u8 = 0;
pub const OWNER_AGENT: u8 = 1;
pub const OWNER_SHARED: u8 = 2;

pub const MAX_V2_EXT_DATA: usize = 1024;
pub const MAX_TCP_EXT_DATA: usize = 16_000;
pub const MAX_BLOB_STORE_ITEMS: usize = 64;
pub const MAX_BLOB_SIZE: usize = 4_194_304;
pub const MAX_BLOB_STORE_BYTES: usize = 16_777_216;
pub const MAX_DAEMON_PROVISIONAL: usize = 16;
pub const MAX_DAEMON_CLIENTS: usize = 64;
pub const MAX_DAEMON_SESSIONS: usize = 32;
pub const PROVISIONAL_V2_TTL_US: u64 = 5_000_000;
pub const PROVISIONAL_V2_MAX_RETRIES: u8 = 3;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Mote2Frame {
    ExecReq {
        req_id: u64,
        command: String,
    },
    ExecData {
        req_id: u64,
        stream: u8,
        eof: bool,
        data: Vec<u8>,
    },
    ExecExit {
        req_id: u64,
        exit_code: u32,
    },
    ChanOpen {
        chan_id: u64,
        kind: u8,
        target_host: String,
        target_port: u16,
    },
    ChanData {
        chan_id: u64,
        offset: u64,
        eof: bool,
        data: Vec<u8>,
    },
    ChanClose {
        chan_id: u64,
        code: u32,
    },
    BlobNotice {
        hash: [u8; 32],
        total_len: u64,
        summary: String,
    },
    BlobFetch {
        hash: [u8; 32],
        offset: u64,
        max_len: u32,
    },
    BlobChunk {
        hash: [u8; 32],
        offset: u64,
        eof: bool,
        data: Vec<u8>,
    },
    AgentSync {
        gen: u64,
        cwd: String,
        has_exit: bool,
        exit_code: u32,
        control_owner: u8,
        clean_text: String,
    },
    AgentHandoff {
        new_owner: u8,
    },
    Rekey {
        new_epoch: u32,
    },
    ExecSignal {
        req_id: u64,
        signal: u8,
    },
}

#[inline(never)]
fn push_len_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    encode_varint(out, bytes.len() as u64);
    out.extend_from_slice(bytes);
}

#[inline(never)]
pub fn encode_mote2_frame(f: &Mote2Frame, out: &mut Vec<u8>) {
    match f {
        Mote2Frame::ExecReq { req_id, command } => {
            out.push(V2_FRAME_EXEC_REQ);
            encode_varint(out, *req_id);
            push_len_bytes(out, command.as_bytes());
        }
        Mote2Frame::ExecData {
            req_id,
            stream,
            eof,
            data,
        } => {
            out.push(V2_FRAME_EXEC_DATA);
            encode_varint(out, *req_id);
            out.push(*stream);
            out.push(u8::from(*eof));
            push_len_bytes(out, data);
        }
        Mote2Frame::ExecExit { req_id, exit_code } => {
            out.push(V2_FRAME_EXEC_EXIT);
            encode_varint(out, *req_id);
            encode_varint(out, *exit_code as u64);
        }
        Mote2Frame::ChanOpen {
            chan_id,
            kind,
            target_host,
            target_port,
        } => {
            out.push(V2_FRAME_CHAN_OPEN);
            encode_varint(out, *chan_id);
            out.push(*kind);
            push_len_bytes(out, target_host.as_bytes());
            out.extend_from_slice(&target_port.to_le_bytes());
        }
        Mote2Frame::ChanData {
            chan_id,
            offset,
            eof,
            data,
        } => {
            out.push(V2_FRAME_CHAN_DATA);
            encode_varint(out, *chan_id);
            encode_varint(out, *offset);
            out.push(u8::from(*eof));
            push_len_bytes(out, data);
        }
        Mote2Frame::ChanClose { chan_id, code } => {
            out.push(V2_FRAME_CHAN_CLOSE);
            encode_varint(out, *chan_id);
            encode_varint(out, *code as u64);
        }
        Mote2Frame::BlobNotice {
            hash,
            total_len,
            summary,
        } => {
            out.push(V2_FRAME_BLOB_NOTICE);
            out.extend_from_slice(hash);
            encode_varint(out, *total_len);
            push_len_bytes(out, summary.as_bytes());
        }
        Mote2Frame::BlobFetch {
            hash,
            offset,
            max_len,
        } => {
            out.push(V2_FRAME_BLOB_FETCH);
            out.extend_from_slice(hash);
            encode_varint(out, *offset);
            encode_varint(out, *max_len as u64);
        }
        Mote2Frame::BlobChunk {
            hash,
            offset,
            eof,
            data,
        } => {
            out.push(V2_FRAME_BLOB_CHUNK);
            out.extend_from_slice(hash);
            encode_varint(out, *offset);
            out.push(u8::from(*eof));
            push_len_bytes(out, data);
        }
        Mote2Frame::AgentSync {
            gen,
            cwd,
            has_exit,
            exit_code,
            control_owner,
            clean_text,
        } => {
            out.push(V2_FRAME_AGENT_SYNC);
            encode_varint(out, *gen);
            push_len_bytes(out, cwd.as_bytes());
            out.push(u8::from(*has_exit));
            encode_varint(out, *exit_code as u64);
            out.push(*control_owner);
            push_len_bytes(out, clean_text.as_bytes());
        }
        Mote2Frame::AgentHandoff { new_owner } => {
            out.push(V2_FRAME_AGENT_HANDOFF);
            out.push(*new_owner);
        }
        Mote2Frame::Rekey { new_epoch } => {
            out.push(V2_FRAME_REKEY);
            encode_varint(out, *new_epoch as u64);
        }
        Mote2Frame::ExecSignal { req_id, signal } => {
            out.push(V2_FRAME_EXEC_SIGNAL);
            encode_varint(out, *req_id);
            out.push(*signal);
        }
    }
}

fn read_u8(buf: &[u8], pos: &mut usize) -> Result<u8, CodecError> {
    if *pos >= buf.len() {
        return Err(CodecError::UnexpectedEof);
    }
    let v = buf[*pos];
    *pos += 1;
    Ok(v)
}

fn read_bool_flag(buf: &[u8], pos: &mut usize, tag: u8) -> Result<bool, CodecError> {
    let b = read_u8(buf, pos)?;
    if b > 1 {
        return Err(CodecError::InvalidTag(tag));
    }
    Ok(b == 1)
}

fn read_u32_varint(buf: &[u8], pos: &mut usize) -> Result<u32, CodecError> {
    let v = decode_varint(buf, pos)?;
    if v > u32::MAX as u64 {
        return Err(CodecError::LimitExceeded);
    }
    Ok(v as u32)
}

#[inline(never)]
fn read_len_bytes<'a>(buf: &'a [u8], pos: &mut usize, max_len: usize) -> Result<&'a [u8], CodecError> {
    let n = decode_varint(buf, pos)? as usize;
    if n > max_len || *pos + n > buf.len() {
        return Err(CodecError::LimitExceeded);
    }
    let slice = &buf[*pos..*pos + n];
    *pos += n;
    Ok(slice)
}

#[inline(never)]
fn read_len_str(buf: &[u8], pos: &mut usize, max_len: usize) -> Result<String, CodecError> {
    let b = read_len_bytes(buf, pos, max_len)?;
    core::str::from_utf8(b)
        .map(str::to_owned)
        .map_err(|_| CodecError::MalformedUtf8)
}

#[inline(never)]
fn read_hash32(buf: &[u8], pos: &mut usize) -> Result<[u8; 32], CodecError> {
    if *pos + 32 > buf.len() {
        return Err(CodecError::UnexpectedEof);
    }
    let out: [u8; 32] = buf[*pos..*pos + 32].try_into().unwrap();
    *pos += 32;
    Ok(out)
}

#[inline(never)]
pub fn decode_mote2_frame(buf: &[u8]) -> Result<Mote2Frame, CodecError> {
    if buf.is_empty() {
        return Err(CodecError::UnexpectedEof);
    }
    let tag = buf[0];
    let mut pos = 1usize;
    let frame = match tag {
        V2_FRAME_EXEC_REQ => Mote2Frame::ExecReq {
            req_id: decode_varint(buf, &mut pos)?,
            command: read_len_str(buf, &mut pos, 4096)?,
        },
        V2_FRAME_EXEC_DATA => {
            let req_id = decode_varint(buf, &mut pos)?;
            let stream = read_u8(buf, &mut pos)?;
            let eof = read_bool_flag(buf, &mut pos, tag)?;
            if stream > STREAM_STDERR {
                return Err(CodecError::InvalidTag(tag));
            }
            let data = read_len_bytes(buf, &mut pos, MAX_TCP_EXT_DATA)?.to_vec();
            Mote2Frame::ExecData {
                req_id,
                stream,
                eof,
                data,
            }
        }
        V2_FRAME_EXEC_EXIT => Mote2Frame::ExecExit {
            req_id: decode_varint(buf, &mut pos)?,
            exit_code: read_u32_varint(buf, &mut pos)?,
        },
        V2_FRAME_CHAN_OPEN => {
            let chan_id = decode_varint(buf, &mut pos)?;
            let kind = read_u8(buf, &mut pos)?;
            if kind != CHAN_KIND_TCP_FWD
                && kind != CHAN_KIND_BULK_CP
                && kind != CHAN_KIND_REV_FWD
                && kind != CHAN_KIND_UNIX_FWD
                && kind != CHAN_KIND_RAW_PTY
                && kind != CHAN_KIND_COLLAB_ATTACH
                && kind != CHAN_KIND_AGENT_FWD
                && kind != CHAN_KIND_MUX_PING
            {
                return Err(CodecError::InvalidTag(kind));
            }
            let target_host = read_len_str(buf, &mut pos, 256)?;
            if pos + 2 > buf.len() {
                return Err(CodecError::UnexpectedEof);
            }
            let target_port = u16::from_le_bytes(buf[pos..pos + 2].try_into().unwrap());
            pos += 2;
            Mote2Frame::ChanOpen {
                chan_id,
                kind,
                target_host,
                target_port,
            }
        }
        V2_FRAME_CHAN_DATA => {
            let chan_id = decode_varint(buf, &mut pos)?;
            let offset = decode_varint(buf, &mut pos)?;
            let eof = read_bool_flag(buf, &mut pos, tag)?;
            let data = read_len_bytes(buf, &mut pos, MAX_TCP_EXT_DATA)?.to_vec();
            Mote2Frame::ChanData {
                chan_id,
                offset,
                eof,
                data,
            }
        }
        V2_FRAME_CHAN_CLOSE => Mote2Frame::ChanClose {
            chan_id: decode_varint(buf, &mut pos)?,
            code: read_u32_varint(buf, &mut pos)?,
        },
        V2_FRAME_BLOB_NOTICE => Mote2Frame::BlobNotice {
            hash: read_hash32(buf, &mut pos)?,
            total_len: decode_varint(buf, &mut pos)?,
            summary: read_len_str(buf, &mut pos, 512)?,
        },
        V2_FRAME_BLOB_FETCH => {
            let hash = read_hash32(buf, &mut pos)?;
            let offset = decode_varint(buf, &mut pos)?;
            let max_len = decode_varint(buf, &mut pos)?;
            if max_len > MAX_V2_EXT_DATA as u64 {
                return Err(CodecError::LimitExceeded);
            }
            Mote2Frame::BlobFetch {
                hash,
                offset,
                max_len: max_len as u32,
            }
        }
        V2_FRAME_BLOB_CHUNK => {
            let hash = read_hash32(buf, &mut pos)?;
            let offset = decode_varint(buf, &mut pos)?;
            let eof = read_bool_flag(buf, &mut pos, tag)?;
            let data = read_len_bytes(buf, &mut pos, MAX_TCP_EXT_DATA)?.to_vec();
            Mote2Frame::BlobChunk {
                hash,
                offset,
                eof,
                data,
            }
        }
        V2_FRAME_AGENT_SYNC => {
            let gen = decode_varint(buf, &mut pos)?;
            let cwd = read_len_str(buf, &mut pos, 512)?;
            let has_exit = read_bool_flag(buf, &mut pos, tag)?;
            let exit_code = read_u32_varint(buf, &mut pos)?;
            let control_owner = read_u8(buf, &mut pos)?;
            if control_owner > OWNER_SHARED {
                return Err(CodecError::InvalidTag(control_owner));
            }
            let clean_text = read_len_str(buf, &mut pos, 8192)?;
            Mote2Frame::AgentSync {
                gen,
                cwd,
                has_exit,
                exit_code,
                control_owner,
                clean_text,
            }
        }
        V2_FRAME_AGENT_HANDOFF => {
            let new_owner = read_u8(buf, &mut pos)?;
            if new_owner > OWNER_SHARED {
                return Err(CodecError::InvalidTag(new_owner));
            }
            Mote2Frame::AgentHandoff { new_owner }
        }
        V2_FRAME_REKEY => Mote2Frame::Rekey {
            new_epoch: read_u32_varint(buf, &mut pos)?,
        },
        V2_FRAME_EXEC_SIGNAL => {
            let req_id = decode_varint(buf, &mut pos)?;
            let signal = read_u8(buf, &mut pos)?;
            if !is_valid_exec_signal(signal) {
                return Err(CodecError::InvalidTag(signal));
            }
            Mote2Frame::ExecSignal { req_id, signal }
        }
        _ => return Err(CodecError::InvalidTag(tag)),
    };
    if pos != buf.len() {
        return Err(CodecError::TrailingBytes);
    }
    Ok(frame)
}

// ============================================================================
// Content-Addressed Server Blob Store
// ============================================================================

pub struct BlobEntry {
    pub hash: [u8; 32],
    pub summary: String,
    pub data: Vec<u8>,
}

#[derive(Default)]
pub struct BlobStore {
    pub items: Vec<BlobEntry>,
    pub total_bytes: usize,
}

impl BlobStore {
    pub const fn new() -> Self {
        Self {
            items: Vec::new(),
            total_bytes: 0,
        }
    }

    #[inline(never)]
    pub fn put(&mut self, summary: &str, data: Vec<u8>) -> Result<[u8; 32], CodecError> {
        if data.len() > MAX_BLOB_SIZE || summary.len() > 512 {
            return Err(CodecError::LimitExceeded);
        }
        let hash: [u8; 32] = Sha256::digest(&data).into();
        if self.items.iter().any(|e| ct_eq_32(&e.hash, &hash)) {
            return Ok(hash);
        }
        while !self.items.is_empty()
            && (self.items.len() >= MAX_BLOB_STORE_ITEMS
                || self.total_bytes.saturating_add(data.len()) > MAX_BLOB_STORE_BYTES)
        {
            let evicted = self.items.remove(0);
            self.total_bytes = self.total_bytes.saturating_sub(evicted.data.len());
        }
        self.total_bytes += data.len();
        self.items.push(BlobEntry {
            hash,
            summary: summary.to_owned(),
            data,
        });
        Ok(hash)
    }

    pub fn fetch_slice(&self, hash: &[u8; 32], offset: usize, max_len: usize) -> Option<(Vec<u8>, bool)> {
        let entry = self.items.iter().find(|e| ct_eq_32(&e.hash, hash))?;
        if offset >= entry.data.len() {
            return Some((Vec::new(), true));
        }
        let take = (entry.data.len() - offset).min(max_len).min(MAX_V2_EXT_DATA);
        let eof = offset + take >= entry.data.len();
        Some((entry.data[offset..offset + take].to_vec(), eof))
    }
}

// ============================================================================
// TCP/443 Length-Prefixed Fallback Framing
// ============================================================================

pub fn encode_tcp_frame(pkt: &[u8]) -> Result<Vec<u8>, Mote2CryptoError> {
    if pkt.is_empty() || pkt.len() > MAX_TCP_PACKET {
        return Err(Mote2CryptoError::PacketTooLarge);
    }
    let mut out = Vec::with_capacity(2 + pkt.len());
    out.extend_from_slice(&(pkt.len() as u16).to_be_bytes());
    out.extend_from_slice(pkt);
    Ok(out)
}

#[derive(Default)]
pub struct TcpFrameBuffer {
    pending: Vec<u8>,
}

impl TcpFrameBuffer {
    pub const fn new() -> Self {
        Self {
            pending: Vec::new(),
        }
    }

    #[inline(never)]
    pub fn push_and_drain(&mut self, chunk: &[u8]) -> Result<Vec<Vec<u8>>, Mote2CryptoError> {
        if self.pending.len().saturating_add(chunk.len()) > 65_536 {
            return Err(Mote2CryptoError::PacketTooLarge);
        }
        self.pending.extend_from_slice(chunk);
        let mut out = Vec::new();
        let mut pos = 0usize;
        while pos + 2 <= self.pending.len() {
            let flen = u16::from_be_bytes([self.pending[pos], self.pending[pos + 1]]) as usize;
            if flen == 0 || flen > MAX_TCP_PACKET {
                self.pending.clear();
                return Err(Mote2CryptoError::BadPacket);
            }
            if pos + 2 + flen > self.pending.len() {
                break;
            }
            out.push(self.pending[pos + 2..pos + 2 + flen].to_vec());
            pos += 2 + flen;
        }
        if pos > 0 {
            self.pending.drain(..pos);
        }
        Ok(out)
    }
}

// ============================================================================
// Structured Human + AI Agent JSON Stream (Zero serde bloat!)
// ============================================================================

pub const fn owner_label(owner: u8) -> &'static str {
    match owner {
        OWNER_AGENT => "agent",
        OWNER_SHARED => "shared",
        _ => "human",
    }
}

pub fn push_json_escaped(out: &mut String, s: &str) {
    out.push('"');
    let b = s.as_bytes();
    let mut start = 0usize;
    let mut i = 0usize;
    while i < b.len() {
        let c = b[i];
        if c >= 0x20 && c != b'"' && c != b'\\' {
            i += 1;
            continue;
        }
        if i > start {
            out.push_str(&s[start..i]);
        }
        match c {
            b'"' => out.push_str("\\\""),
            b'\\' => out.push_str("\\\\"),
            b'\n' => out.push_str("\\n"),
            b'\r' => out.push_str("\\r"),
            b'\t' => out.push_str("\\t"),
            _ => {
                const HEX: &[u8; 16] = b"0123456789abcdef";
                out.push_str("\\u00");
                out.push(HEX[(c >> 4) as usize] as char);
                out.push(HEX[(c & 0xF) as usize] as char);
            }
        }
        i += 1;
        start = i;
    }
    if start < b.len() {
        out.push_str(&s[start..]);
    }
    out.push('"');
}

#[inline(never)]
pub fn format_agent_record_json(
    session: &str,
    gen: u64,
    owner: u8,
    cwd: &str,
    screen_text: &str,
) -> String {
    format_agent_record_json_full(session, gen, owner, cwd, screen_text, None)
}

#[inline(never)]
pub fn format_agent_record_json_full(
    session: &str,
    gen: u64,
    owner: u8,
    cwd: &str,
    screen_text: &str,
    exit_code: Option<u32>,
) -> String {
    let mut s = String::with_capacity(112 + session.len() + cwd.len() + screen_text.len());
    s.push_str("{\"protocol\":\"mote/2\",\"session\":");
    push_json_escaped(&mut s, session);
    s.push_str(",\"gen\":");
    crate::v03_ops::push_u64_str(&mut s, gen);
    s.push_str(",\"owner\":");
    push_json_escaped(&mut s, owner_label(owner));
    s.push_str(",\"cwd\":");
    push_json_escaped(&mut s, cwd);
    if let Some(code) = exit_code {
        s.push_str(",\"exit_code\":");
        crate::v03_ops::push_u64_str(&mut s, code as u64);
    }
    s.push_str(",\"screen_text\":");
    push_json_escaped(&mut s, screen_text);
    s.push('}');
    s
}

// ============================================================================
// Multi-Session Persistent `Mote2DaemonHub`
// ============================================================================

pub struct ProvisionalV2 {
    pub cid: u64,
    pub hs_id: u64,
    pub peer_tag: u64,
    pub client_pub: [u8; 32],
    pub auth_identity: crate::v03_ops::SessionAuthIdentity,
    pub client_nonce: [u8; 16],
    pub ch_hash: [u8; 32],
    pub session_name: String,
    pub granted_caps: u32,
    pub allowed_cmd_prefix: String,
    pub target_user: Option<String>,
    pub key_policy: crate::openssh_compat::KeyPolicy,
    pub cert_valid_before_s: Option<u64>,
    pub confirm_mac: Zeroizing<[u8; 32]>,
    pub created_us: u64,
    pub retry_count: u8,
    pub cached_sh_frags: Vec<Vec<u8>>,
    pub keys: SessionKeysV2,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OpenChannelRec {
    pub chan_id: u64,
    pub kind: u8,
}

pub struct Mote2ClientLink {
    pub cid: u64,
    pub peer_tag: u64,
    pub highest_valid_pkt: u64,
    pub highest_valid_epoch: u32,
    pub client_pub: [u8; 32],
    pub session_name: String,
    pub granted_caps: u32,
    pub allowed_cmd_prefix: String,
    pub target_user: Option<String>,
    pub key_policy: crate::openssh_compat::KeyPolicy,
    pub used_cert: bool,
    pub is_agent: bool,
    pub last_seen_us: u64,
    pub open_channels: Vec<OpenChannelRec>,
    pub open_execs: Vec<u64>,
    pub keys: SessionKeysV2,
}

pub struct DurableSession {
    pub name: String,
    pub sync: StateSyncServer,
    pub control_owner: u8,
    pub cwd: String,
    pub attached_cids: Vec<u64>,
    pub blobs: BlobStore,
}

pub struct Mote2DaemonHub {
    pub server_id: HostSigner,
    pub cookie_auth: CookieAuthority,
    pub require_cookie: bool,
    pub authorized_clients: Vec<[u8; 32]>,
    pub authorized_sk_clients: Vec<crate::openssh_compat::SkAuthorizedKey>,
    pub key_users: Vec<crate::openssh_compat::KeyUserBinding>,
    pub key_policies: Vec<crate::openssh_compat::KeyPolicyBinding>,
    pub trusted_cas: Vec<[u8; 32]>,
    pub reassembler: HandshakeReassembler,
    pub provisional: Vec<ProvisionalV2>,
    pub seen_nonces: Vec<[u8; 16]>,
    pub clients: Vec<Mote2ClientLink>,
    pub sessions: Vec<DurableSession>,
    pub audit: AuditLog,
    pub codec: DictCodec,
    pub next_cid: u64,
    scratch_raw: Vec<u8>,
    scratch_wire: Vec<u8>,
    scratch_plain: Vec<u8>,
}

#[inline(never)]
fn fmt_tag_u64(prefix: &str, v: u64) -> String {
    let mut d = String::with_capacity(prefix.len() + 20);
    d.push_str(prefix);
    crate::v03_ops::push_u64_str(&mut d, v);
    d
}

#[inline(never)]
fn fmt_chan_target(prefix: &str, host: &str, port: u16) -> String {
    let mut d = String::with_capacity(prefix.len() + host.len() + 7);
    d.push_str(prefix);
    d.push_str(host);
    d.push(':');
    crate::v03_ops::push_u64_str(&mut d, port as u64);
    d
}

pub(crate) type DynamicAuthLookup<'a> =
    &'a dyn Fn(&[u8; 32]) -> Result<crate::openssh_compat::ParsedAuthorizedKeys, String>;

impl Mote2DaemonHub {
    pub fn new(
        server_id: IdentityKey,
        cookie_secret: [u8; 32],
        require_cookie: bool,
        authorized_clients: Vec<[u8; 32]>,
        trusted_cas: Vec<[u8; 32]>,
    ) -> Self {
        Self::new_with_signer(
            HostSigner::Local(server_id),
            cookie_secret,
            require_cookie,
            authorized_clients,
            trusted_cas,
        )
    }

    pub fn new_with_signer(
        server_id: HostSigner,
        cookie_secret: [u8; 32],
        require_cookie: bool,
        authorized_clients: Vec<[u8; 32]>,
        trusted_cas: Vec<[u8; 32]>,
    ) -> Self {
        Self {
            server_id,
            cookie_auth: CookieAuthority::new(cookie_secret),
            require_cookie,
            authorized_clients,
            authorized_sk_clients: Vec::new(),
            key_users: Vec::new(),
            key_policies: Vec::new(),
            trusted_cas,
            reassembler: HandshakeReassembler::new(),
            provisional: Vec::new(),
            seen_nonces: Vec::new(),
            clients: Vec::new(),
            sessions: Vec::new(),
            audit: AuditLog::new(),
            codec: DictCodec::new(),
            next_cid: 100,
            scratch_raw: Vec::new(),
            scratch_wire: Vec::new(),
            scratch_plain: Vec::new(),
        }
    }

    #[inline(never)]
    pub fn expire_provisional(&mut self, now_us: u64, now_s: u64) {
        self.provisional.retain(|p| {
            let ttl_ok = now_us < p.created_us.saturating_add(PROVISIONAL_V2_TTL_US);
            let cert_ok = p.cert_valid_before_s.is_none_or(|exp| now_s < exp);
            ttl_ok && cert_ok
        });
    }

    fn ensure_durable_session(&mut self, name: &str, cid: u64) {
        let eff = if name.is_empty() { "main" } else { name };
        if let Some(s) = self.sessions.iter_mut().find(|s| s.name == eff) {
            if !s.attached_cids.contains(&cid) {
                s.attached_cids.push(cid);
            }
            return;
        }
        self.sessions.push(DurableSession {
            name: eff.to_owned(),
            sync: StateSyncServer::new(24, 80),
            control_owner: OWNER_HUMAN,
            cwd: "/".to_owned(),
            attached_cids: vec![cid],
            blobs: BlobStore::new(),
        });
    }

    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    pub fn on_client_hello2(
        &mut self,
        ch_bytes: &[u8],
        hs_id: u64,
        peer_tag: u64,
        srv_x25519_seed: [u8; 32],
        mlkem_m: [u8; 32],
        srv_nonce: [u8; 16],
        now_us: u64,
        now_s: u64,
    ) -> Result<Vec<Vec<u8>>, Mote2CryptoError> {
        self.on_client_hello2_with_dynamic(
            ch_bytes,
            hs_id,
            peer_tag,
            srv_x25519_seed,
            mlkem_m,
            srv_nonce,
            now_us,
            now_s,
            None,
        )
    }

    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn on_client_hello2_with_dynamic(
        &mut self,
        ch_bytes: &[u8],
        hs_id: u64,
        peer_tag: u64,
        srv_x25519_seed: [u8; 32],
        mlkem_m: [u8; 32],
        srv_nonce: [u8; 16],
        now_us: u64,
        now_s: u64,
        dynamic_lookup: Option<DynamicAuthLookup<'_>>,
    ) -> Result<Vec<Vec<u8>>, Mote2CryptoError> {
        let srv_x25519_seed = Zeroizing::new(srv_x25519_seed);
        let mlkem_m = Zeroizing::new(mlkem_m);
        self.expire_provisional(now_us, now_s);
        let ch = decode_and_verify_client_hello2(ch_bytes)?;
        let srv_pub = self.server_id.public();
        if !ct_eq_32(&ch.expected_server_pub, &srv_pub) {
            return Err(Mote2CryptoError::ServerIdentityMismatch);
        }
        if self.require_cookie
            && !self
                .cookie_auth
                .verify(peer_tag, &ch.client_nonce, &ch.cookie, now_us)
        {
            let fresh = self.cookie_auth.issue(peer_tag, &ch.client_nonce, now_us);
            return Ok(vec![encode_cookie_retry(&ch.client_nonce, &fresh)]);
        }

        let ch_hash: [u8; 32] = Sha256::digest(ch_bytes).into();
        for p in &mut self.provisional {
            if ct_eq_16(&p.client_nonce, &ch.client_nonce) {
                if ct_eq_32(&p.ch_hash, &ch_hash)
                    && ct_eq_32(&p.client_pub, &ch.client_pub)
                    && p.peer_tag == peer_tag
                    && p.retry_count < PROVISIONAL_V2_MAX_RETRIES
                {
                    p.retry_count += 1;
                    return Ok(p.cached_sh_frags.clone());
                }
                return Err(Mote2CryptoError::HandshakeReplay);
            }
        }
        if self.seen_nonces.iter().any(|n| ct_eq_16(n, &ch.client_nonce)) {
            return Err(Mote2CryptoError::HandshakeReplay);
        }

        let (granted_caps, allowed_prefix, cert_exp_opt, auth_identity, target_user, key_policy) =
            if !ch.cert_bytes.is_empty()
        {
            let cert = MoteCert::decode(&ch.cert_bytes)?;
            if !ct_eq_32(&cert.subject_pub, &ch.client_pub) {
                return Err(Mote2CryptoError::UnauthorizedPeer);
            }
            // Hardware-backed FIDO2 certs always require physical user presence (UP flag).
            if let Some(ref sk) = ch.sk_auth {
                if (sk.flags & crate::openssh_compat::SK_FLAG_USER_PRESENCE) == 0 {
                    return Err(Mote2CryptoError::UnauthorizedPeer);
                }
            }
            cert.verify(&self.trusted_cas, now_s)?;
            (
                cert.caps_mask & ch.requested_caps,
                cert.allowed_cmd_prefix,
                Some(cert.valid_before_s),
                crate::v03_ops::SessionAuthIdentity::CaCert {
                    issuer_pub: cert.issuer_pub,
                },
                None,
                crate::openssh_compat::KeyPolicy::default(),
            )
        } else if let Some(ref sk) = ch.sk_auth {
            // Strict domain separation: hardware FIDO2 suite=3 ONLY matches authorized_sk_clients
            // with exact pubkey + application + required UP/UV flags (never plain ssh-ed25519).
            let sk_matches = |entries: &[crate::openssh_compat::SkAuthorizedKey]| {
                entries.iter().any(|entry| {
                    ct_eq_32(&entry.pub_key, &ch.client_pub)
                        && entry.application == sk.application
                        && (!entry.require_up
                            || (sk.flags & crate::openssh_compat::SK_FLAG_USER_PRESENCE) != 0)
                        && (!entry.require_uv
                            || (sk.flags & crate::openssh_compat::SK_FLAG_USER_VERIFIED) != 0)
                })
            };
            let matched = if sk_matches(&self.authorized_sk_clients) {
                let bound_user = self
                    .key_users
                    .iter()
                    .find(|b| {
                        ct_eq_32(&b.pub_key, &ch.client_pub)
                            && b.sk_application.as_deref() == Some(sk.application.as_str())
                    })
                    .map(|b| b.target_user.clone());
                let policy = self
                    .key_policies
                    .iter()
                    .find(|b| {
                        ct_eq_32(&b.pub_key, &ch.client_pub)
                            && b.sk_application.as_deref() == Some(sk.application.as_str())
                    })
                    .map(|b| b.policy.clone())
                    .unwrap_or_default();
                Some((bound_user, policy))
            } else if let Some(lookup) = dynamic_lookup {
                match lookup(&ch.client_pub) {
                    Ok(dyn_parsed) if sk_matches(&dyn_parsed.sk_keys) => {
                        let bound_user = dyn_parsed
                            .key_users
                            .iter()
                            .find(|b| {
                                ct_eq_32(&b.pub_key, &ch.client_pub)
                                    && b.sk_application.as_deref() == Some(sk.application.as_str())
                            })
                            .map(|b| b.target_user.clone());
                        let policy = dyn_parsed
                            .key_policies
                            .iter()
                            .find(|b| {
                                ct_eq_32(&b.pub_key, &ch.client_pub)
                                    && b.sk_application.as_deref() == Some(sk.application.as_str())
                            })
                            .map(|b| b.policy.clone())
                            .unwrap_or_default();
                        Some((bound_user, policy))
                    }
                    _ => None,
                }
            } else {
                None
            };
            if let Some((bound_user, policy)) = matched {
                let eff_caps =
                    (ch.requested_caps & (CAP_ALL_INTERACTIVE | CAP_READ_ONLY)) & !policy.cap_deny_mask();
                let cmd_prefix = policy.command.clone().unwrap_or_default();
                (
                    eff_caps,
                    cmd_prefix,
                    None,
                    crate::v03_ops::SessionAuthIdentity::SkEd25519 {
                        pub_key: ch.client_pub,
                        application: sk.application.clone(),
                        flags: sk.flags,
                    },
                    bound_user,
                    policy,
                )
            } else {
                self.audit.append_with_signer(
                    &self.server_id,
                    now_us,
                    0,
                    "system",
                    "auth_denied",
                    "unauthorized fido2 sk key or missing UP/UV/app match",
                );
                return Err(Mote2CryptoError::UnauthorizedPeer);
            }
        } else {
            let matched = if self
                .authorized_clients
                .iter()
                .any(|k| ct_eq_32(k, &ch.client_pub))
            {
                let bound_user = self
                    .key_users
                    .iter()
                    .find(|b| ct_eq_32(&b.pub_key, &ch.client_pub) && b.sk_application.is_none())
                    .map(|b| b.target_user.clone());
                let policy = self
                    .key_policies
                    .iter()
                    .find(|b| ct_eq_32(&b.pub_key, &ch.client_pub) && b.sk_application.is_none())
                    .map(|b| b.policy.clone())
                    .unwrap_or_default();
                Some((bound_user, policy))
            } else if let Some(lookup) = dynamic_lookup {
                match lookup(&ch.client_pub) {
                    Ok(dyn_parsed)
                        if dyn_parsed
                            .ed_keys
                            .iter()
                            .any(|k| ct_eq_32(k, &ch.client_pub)) =>
                    {
                        let bound_user = dyn_parsed
                            .key_users
                            .iter()
                            .find(|b| {
                                ct_eq_32(&b.pub_key, &ch.client_pub) && b.sk_application.is_none()
                            })
                            .map(|b| b.target_user.clone());
                        let policy = dyn_parsed
                            .key_policies
                            .iter()
                            .find(|b| {
                                ct_eq_32(&b.pub_key, &ch.client_pub) && b.sk_application.is_none()
                            })
                            .map(|b| b.policy.clone())
                            .unwrap_or_default();
                        Some((bound_user, policy))
                    }
                    _ => None,
                }
            } else {
                None
            };
            if let Some((bound_user, policy)) = matched {
                let eff_caps =
                    (ch.requested_caps & (CAP_ALL_INTERACTIVE | CAP_READ_ONLY)) & !policy.cap_deny_mask();
                let cmd_prefix = policy.command.clone().unwrap_or_default();
                (
                    eff_caps,
                    cmd_prefix,
                    None,
                    crate::v03_ops::SessionAuthIdentity::Ed25519(ch.client_pub),
                    bound_user,
                    policy,
                )
            } else {
                self.audit.append_with_signer(
                    &self.server_id,
                    now_us,
                    0,
                    "system",
                    "auth_denied",
                    "unauthorized client key",
                );
                return Err(Mote2CryptoError::UnauthorizedPeer);
            }
        };

        let srv_x = X25519Secret::from(*srv_x25519_seed);
        drop(srv_x25519_seed);
        let srv_x_pub = *X25519PublicKey::from(&srv_x).as_bytes();
        let x_shared = srv_x.diffie_hellman(&X25519PublicKey::from(ch.client_x25519_pub));
        if !x_shared.was_contributory() {
            return Err(Mote2CryptoError::KeyExchangeFailed);
        }
        let x_ss = Zeroizing::new(*x_shared.as_bytes());
        let (kem_ss_raw, kem_ct) = mlkem768_encaps_deterministic(&ch.mlkem_ek, &mlkem_m)?;
        let kem_ss = Zeroizing::new(kem_ss_raw);
        drop(mlkem_m);

        let cid = self.next_cid;
        self.next_cid += 1;
        let sh_bytes = encode_server_hello2_with_signer(
            &self.server_id,
            ch_bytes,
            cid,
            &srv_x_pub,
            &kem_ct,
            &srv_nonce,
            granted_caps,
        )?;
        let (keys, confirm_mac) =
            derive_v2_session_keys(&x_ss, &kem_ss, ch_bytes, &sh_bytes, cid, now_us)?;
        drop(x_ss);
        drop(kem_ss);
        let frags = fragment_handshake_msg(HS2_MSG_SERVER_HELLO, hs_id, &sh_bytes)?;

        if self.provisional.len() >= MAX_DAEMON_PROVISIONAL {
            self.provisional.remove(0);
        }
        self.provisional.push(ProvisionalV2 {
            cid,
            hs_id,
            peer_tag,
            client_pub: ch.client_pub,
            auth_identity,
            client_nonce: ch.client_nonce,
            ch_hash,
            session_name: if ch.session_name.is_empty() {
                "main".to_owned()
            } else {
                ch.session_name
            },
            granted_caps,
            allowed_cmd_prefix: allowed_prefix,
            target_user,
            key_policy,
            cert_valid_before_s: cert_exp_opt,
            confirm_mac: Zeroizing::new(confirm_mac),
            created_us: now_us,
            retry_count: 0,
            cached_sh_frags: frags.clone(),
            keys,
        });
        Ok(frags)
    }

    #[inline(never)]
    pub(crate) fn take_confirmed_provisional(
        &mut self,
        cc_bytes: &[u8],
        peer_tag: u64,
        now_us: u64,
        now_s: u64,
        require_pty: bool,
    ) -> Result<ProvisionalV2, Mote2CryptoError> {
        self.expire_provisional(now_us, now_s);
        let (cid, mac) = decode_client_confirm2(cc_bytes)?;
        let pos = self
            .provisional
            .iter()
            .position(|p| {
                p.cid == cid
                    && p.peer_tag == peer_tag
                    && (!require_pty || (p.granted_caps & CAP_PTY) != 0)
                    && ct_eq_32(&p.confirm_mac, &mac)
            })
            .ok_or(Mote2CryptoError::InvalidConfirmation)?;
        let p = self.provisional.remove(pos);
        if self.seen_nonces.len() >= 128 {
            self.seen_nonces.remove(0);
        }
        self.seen_nonces.push(p.client_nonce);
        Ok(p)
    }

    #[inline(never)]
    /// Confirm a provisional handshake and extract PQ `SessionKeysV2` + requested session name.
    pub fn take_confirmed_interactive_named(
        &mut self,
        cc_bytes: &[u8],
        peer_tag: u64,
        now_us: u64,
        now_s: u64,
    ) -> Result<(SessionKeysV2, [u8; 32], [u8; 32], String), Mote2CryptoError> {
        let p = self.take_confirmed_provisional(cc_bytes, peer_tag, now_us, now_s, true)?;
        let confirm_mac = *p.confirm_mac;
        Ok((p.keys, p.client_pub, confirm_mac, p.session_name))
    }

    /// Confirm a provisional handshake and extract its PQ `SessionKeysV2` for a live interactive PTY session.
    pub fn take_confirmed_interactive(
        &mut self,
        cc_bytes: &[u8],
        peer_tag: u64,
        now_us: u64,
        now_s: u64,
    ) -> Result<(SessionKeysV2, [u8; 32], [u8; 32]), Mote2CryptoError> {
        let (k, pk, mac, _) =
            self.take_confirmed_interactive_named(cc_bytes, peer_tag, now_us, now_s)?;
        Ok((k, pk, mac))
    }

    #[inline(never)]
    pub fn on_client_confirm2(
        &mut self,
        cc_bytes: &[u8],
        peer_tag: u64,
        now_us: u64,
        now_s: u64,
    ) -> Result<u64, Mote2CryptoError> {
        self.expire_provisional(now_us, now_s);
        let (cid, mac) = decode_client_confirm2(cc_bytes)?;
        let pos = self
            .provisional
            .iter()
            .position(|p| p.cid == cid && p.peer_tag == peer_tag && ct_eq_32(&p.confirm_mac, &mac))
            .ok_or(Mote2CryptoError::InvalidConfirmation)?;
        if self.clients.len() >= MAX_DAEMON_CLIENTS {
            return Err(Mote2CryptoError::PacketTooLarge);
        }
        let target_sess = if self.provisional[pos].session_name.is_empty() {
            "main"
        } else {
            self.provisional[pos].session_name.as_str()
        };
        if !self.sessions.iter().any(|s| s.name == target_sess)
            && self.sessions.len() >= MAX_DAEMON_SESSIONS
        {
            return Err(Mote2CryptoError::PacketTooLarge);
        }
        let p = self.provisional.remove(pos);
        let is_agent = (p.granted_caps & CAP_AGENT_STREAM) != 0 && (p.granted_caps & CAP_PTY) == 0;
        let sess_name = p.session_name.clone();
        let granted = p.granted_caps;
        let consumed_nonce = p.client_nonce;

        self.clients.push(Mote2ClientLink {
            cid: p.cid,
            peer_tag,
            highest_valid_pkt: 0,
            highest_valid_epoch: 0,
            client_pub: p.client_pub,
            session_name: p.session_name,
            granted_caps: p.granted_caps,
            allowed_cmd_prefix: p.allowed_cmd_prefix,
            target_user: p.target_user,
            key_policy: p.key_policy,
            used_cert: p.cert_valid_before_s.is_some(),
            is_agent,
            last_seen_us: now_us,
            open_channels: Vec::new(),
            open_execs: Vec::new(),
            keys: p.keys,
        });
        if self.seen_nonces.len() >= 128 {
            self.seen_nonces.remove(0);
        }
        self.seen_nonces.push(consumed_nonce);
        self.ensure_durable_session(&sess_name, cid);
        let actor = if is_agent { "agent" } else { "human" };
        let mut detail = String::with_capacity(16 + sess_name.len());
        detail.push_str("session=");
        detail.push_str(&sess_name);
        detail.push_str(" caps=");
        crate::v03_ops::push_u64_str(&mut detail, granted as u64);
        self.audit
            .append_with_signer(&self.server_id, now_us, cid, actor, "auth_ok", &detail);
        Ok(cid)
    }

    pub fn detach_client(&mut self, cid: u64, now_us: u64) {
        self.clients.retain(|c| c.cid != cid);
        for s in &mut self.sessions {
            s.attached_cids.retain(|&id| id != cid);
        }
        self.audit.append_with_signer(
            &self.server_id,
            now_us,
            cid,
            "system",
            "detach",
            "session preserved",
        );
    }

    pub fn on_data_packet(
        &mut self,
        pkt: &[u8],
        peer_tag: u64,
        now_us: u64,
    ) -> Result<(u64, Mote2Frame), Mote2CryptoError> {
        self.on_data_packet_inner(pkt, peer_tag, now_us, false)
    }

    pub fn on_tcp_data_packet(
        &mut self,
        pkt: &[u8],
        peer_tag: u64,
        now_us: u64,
    ) -> Result<(u64, Mote2Frame), Mote2CryptoError> {
        self.on_data_packet_inner(pkt, peer_tag, now_us, true)
    }

    #[inline(never)]
    fn on_data_packet_inner(
        &mut self,
        pkt: &[u8],
        peer_tag: u64,
        now_us: u64,
        is_tcp: bool,
    ) -> Result<(u64, Mote2Frame), Mote2CryptoError> {
        if pkt.len() < V2_DATA_HEADER_LEN + 16 || pkt[0] != PKT_V2_DATA {
            return Err(Mote2CryptoError::BadPacket);
        }
        let cid = u64::from_le_bytes(pkt[2..10].try_into().unwrap());
        let idx = self
            .clients
            .iter()
            .position(|c| c.cid == cid)
            .ok_or(Mote2CryptoError::CidMismatch)?;
        let (opened_epoch, opened_pkt_num, compressed) = if is_tcp {
            self.clients[idx].keys.open_tcp_packet_into(
                true,
                pkt,
                now_us,
                &mut self.scratch_wire,
            )?
        } else {
            self.clients[idx].keys.open_packet_into(
                true,
                pkt,
                now_us,
                &mut self.scratch_wire,
            )?
        };
        let is_newer = opened_epoch > self.clients[idx].highest_valid_epoch
            || (opened_epoch == self.clients[idx].highest_valid_epoch
                && opened_pkt_num > self.clients[idx].highest_valid_pkt);
        if is_newer {
            self.clients[idx].highest_valid_epoch = opened_epoch;
            self.clients[idx].highest_valid_pkt = opened_pkt_num;
            self.clients[idx].peer_tag = peer_tag;
        }
        self.clients[idx].last_seen_us = now_us;

        let plain_slice: &[u8] = if compressed {
            self.codec
                .decompress_zstd_into(&self.scratch_wire, &mut self.scratch_plain)
                .map_err(|_| Mote2CryptoError::BadPacket)?;
            &self.scratch_plain
        } else {
            &self.scratch_wire
        };
        let frame = decode_mote2_frame(plain_slice).map_err(|_| Mote2CryptoError::BadPacket)?;

        let caps = self.clients[idx].granted_caps;
        let actor = if self.clients[idx].is_agent {
            "agent"
        } else {
            "human"
        };

        match &frame {
            Mote2Frame::ExecReq { req_id, command } => {
                if let Err(e) = authorize_capability(
                    caps,
                    CAP_EXEC,
                    &self.clients[idx].allowed_cmd_prefix,
                    command,
                ) {
                    let mut d = String::with_capacity(5 + command.len());
                    d.push_str("exec:");
                    d.push_str(command);
                    self.audit
                        .append_with_signer(&self.server_id, now_us, cid, actor, "cap_denied", &d);
                    return Err(e);
                }
                if !self.clients[idx].open_execs.contains(req_id) {
                    if self.clients[idx].open_execs.len() >= 64 {
                        return Err(Mote2CryptoError::BadPacket);
                    }
                    self.clients[idx].open_execs.push(*req_id);
                }
                self.audit
                    .append_with_signer(&self.server_id, now_us, cid, actor, "exec", command);
            }
            Mote2Frame::ExecData { req_id, stream, .. } => {
                if *stream != STREAM_STDIN
                    || (caps & CAP_EXEC) == 0
                    || !self.clients[idx].open_execs.contains(req_id)
                {
                    let d = fmt_tag_u64("exec_data:", *req_id);
                    self.audit
                        .append_with_signer(&self.server_id, now_us, cid, actor, "cap_denied", &d);
                    return Err(Mote2CryptoError::CapabilityDenied);
                }
            }
            Mote2Frame::ExecSignal { req_id, .. } => {
                if (caps & CAP_EXEC) == 0 || !self.clients[idx].open_execs.contains(req_id) {
                    let d = fmt_tag_u64("exec_signal:", *req_id);
                    self.audit
                        .append_with_signer(&self.server_id, now_us, cid, actor, "cap_denied", &d);
                    return Err(Mote2CryptoError::CapabilityDenied);
                }
            }
            Mote2Frame::ChanOpen {
                chan_id,
                kind,
                target_host,
                target_port,
            } => {
                let req_cap = if *kind == CHAN_KIND_TCP_FWD
                    || *kind == CHAN_KIND_REV_FWD
                    || *kind == CHAN_KIND_UNIX_FWD
                {
                    CAP_PORT_FWD
                } else if *kind == CHAN_KIND_BULK_CP {
                    CAP_BULK_CP
                } else if *kind == CHAN_KIND_RAW_PTY {
                    CAP_PTY
                } else if *kind == CHAN_KIND_COLLAB_ATTACH {
                    CAP_READ_ONLY | CAP_AGENT_STREAM | CAP_COLLAB_WRITE | CAP_PTY
                } else if *kind == CHAN_KIND_AGENT_FWD {
                    CAP_PTY | CAP_EXEC
                } else if *kind == CHAN_KIND_MUX_PING {
                    CAP_ALL_INTERACTIVE | CAP_READ_ONLY
                } else {
                    return Err(Mote2CryptoError::BadPacket);
                };
                if *kind == CHAN_KIND_AGENT_FWD
                    && self.clients[idx].key_policy.no_agent_forwarding
                {
                    self.audit.append_with_signer(
                        &self.server_id,
                        now_us,
                        cid,
                        actor,
                        "policy_denied",
                        "no-agent-forwarding",
                    );
                    return Err(Mote2CryptoError::CapabilityDenied);
                }
                if *kind == CHAN_KIND_AGENT_FWD && (caps & CAP_READ_ONLY) != 0 {
                    let d = fmt_chan_target("chan:", target_host, *target_port);
                    self.audit
                        .append_with_signer(&self.server_id, now_us, cid, actor, "cap_denied", &d);
                    return Err(Mote2CryptoError::CapabilityDenied);
                }
                if let Err(e) = authorize_capability(caps, req_cap, "", "") {
                    let policy_reason = if *kind == CHAN_KIND_RAW_PTY {
                        if self.clients[idx].key_policy.no_pty {
                            Some("no-pty")
                        } else if self.clients[idx].key_policy.command.is_some() {
                            Some("command-restricted")
                        } else {
                            None
                        }
                    } else if *kind == CHAN_KIND_BULK_CP {
                        if self.clients[idx].key_policy.no_bulk_cp {
                            Some("no-bulk-cp")
                        } else if self.clients[idx].key_policy.command.is_some() {
                            Some("command-restricted")
                        } else {
                            None
                        }
                    } else if (*kind == CHAN_KIND_TCP_FWD
                        || *kind == CHAN_KIND_REV_FWD
                        || *kind == CHAN_KIND_UNIX_FWD)
                        && self.clients[idx].key_policy.no_port_forwarding
                    {
                        Some("no-port-forwarding")
                    } else {
                        None
                    };
                    if let Some(reason) = policy_reason {
                        self.audit.append_with_signer(
                            &self.server_id,
                            now_us,
                            cid,
                            actor,
                            "policy_denied",
                            reason,
                        );
                    } else {
                        let d = fmt_chan_target("chan:", target_host, *target_port);
                        self.audit.append_with_signer(
                            &self.server_id,
                            now_us,
                            cid,
                            actor,
                            "cap_denied",
                            &d,
                        );
                    }
                    return Err(e);
                }
                if (*kind == CHAN_KIND_TCP_FWD || *kind == CHAN_KIND_REV_FWD)
                    && !self.clients[idx]
                        .key_policy
                        .allows_forward_target(target_host, *target_port)
                {
                    let d = fmt_chan_target("permitopen:", target_host, *target_port);
                    self.audit
                        .append_with_signer(&self.server_id, now_us, cid, actor, "policy_denied", &d);
                    return Err(Mote2CryptoError::CapabilityDenied);
                }
                if *kind == CHAN_KIND_UNIX_FWD
                    && !self.clients[idx].key_policy.permit_open.is_empty()
                {
                    let d = fmt_chan_target("permitopen:", target_host, *target_port);
                    self.audit
                        .append_with_signer(&self.server_id, now_us, cid, actor, "policy_denied", &d);
                    return Err(Mote2CryptoError::CapabilityDenied);
                }
                if self.clients[idx]
                    .open_channels
                    .iter()
                    .any(|c| c.chan_id == *chan_id)
                    || self.clients[idx].open_channels.len() >= 64
                {
                    return Err(Mote2CryptoError::BadPacket);
                }
                self.clients[idx].open_channels.push(OpenChannelRec {
                    chan_id: *chan_id,
                    kind: *kind,
                });
                let d = fmt_chan_target("", target_host, *target_port);
                self.audit
                    .append_with_signer(&self.server_id, now_us, cid, actor, "chan_open", &d);
            }
            Mote2Frame::ChanData { chan_id, .. } => {
                let Some(rec) = self.clients[idx]
                    .open_channels
                    .iter()
                    .find(|c| c.chan_id == *chan_id)
                else {
                    let d = fmt_tag_u64("chan_data_unopened:", *chan_id);
                    self.audit
                        .append_with_signer(&self.server_id, now_us, cid, actor, "cap_denied", &d);
                    return Err(Mote2CryptoError::CapabilityDenied);
                };
                let req_cap = if rec.kind == CHAN_KIND_TCP_FWD
                    || rec.kind == CHAN_KIND_REV_FWD
                    || rec.kind == CHAN_KIND_UNIX_FWD
                {
                    CAP_PORT_FWD
                } else if rec.kind == CHAN_KIND_RAW_PTY {
                    CAP_PTY
                } else if rec.kind == CHAN_KIND_COLLAB_ATTACH {
                    CAP_READ_ONLY | CAP_AGENT_STREAM | CAP_COLLAB_WRITE | CAP_PTY
                } else if rec.kind == CHAN_KIND_AGENT_FWD {
                    CAP_PTY | CAP_EXEC
                } else if rec.kind == CHAN_KIND_MUX_PING {
                    CAP_ALL_INTERACTIVE | CAP_READ_ONLY
                } else {
                    CAP_BULK_CP
                };
                if (caps & req_cap) == 0
                    || (rec.kind == CHAN_KIND_AGENT_FWD
                        && (self.clients[idx].key_policy.no_agent_forwarding
                            || (caps & CAP_READ_ONLY) != 0))
                {
                    return Err(Mote2CryptoError::CapabilityDenied);
                }
            }
            Mote2Frame::ChanClose { chan_id, .. } => {
                let Some(pos) = self.clients[idx]
                    .open_channels
                    .iter()
                    .position(|c| c.chan_id == *chan_id)
                else {
                    let d = fmt_tag_u64("chan_close_unopened:", *chan_id);
                    self.audit
                        .append_with_signer(&self.server_id, now_us, cid, actor, "cap_denied", &d);
                    return Err(Mote2CryptoError::CapabilityDenied);
                };
                self.clients[idx].open_channels.remove(pos);
            }
            Mote2Frame::BlobFetch { .. } => {
                if (caps & (CAP_READ_ONLY | CAP_PTY | CAP_AGENT_STREAM | CAP_BULK_CP)) == 0 {
                    return Err(Mote2CryptoError::CapabilityDenied);
                }
            }
            Mote2Frame::AgentHandoff { new_owner } => {
                if (caps & (CAP_COLLAB_WRITE | CAP_PTY)) == 0
                    || ((caps & CAP_PTY) == 0 && *new_owner != OWNER_HUMAN)
                {
                    self.audit.append_with_signer(
                        &self.server_id,
                        now_us,
                        cid,
                        actor,
                        "cap_denied",
                        "handoff",
                    );
                    return Err(Mote2CryptoError::CapabilityDenied);
                }
                let sess_name = self.clients[idx].session_name.as_str();
                if let Some(s) = self.sessions.iter_mut().find(|s| s.name == sess_name) {
                    s.control_owner = *new_owner;
                }
                self.audit.append_with_signer(
                    &self.server_id,
                    now_us,
                    cid,
                    actor,
                    "handoff",
                    owner_label(*new_owner),
                );
            }
            Mote2Frame::Rekey { new_epoch } => {
                if *new_epoch != self.clients[idx].keys.epoch {
                    return Err(Mote2CryptoError::BadPacket);
                }
            }
            Mote2Frame::ExecExit { .. }
            | Mote2Frame::BlobNotice { .. }
            | Mote2Frame::BlobChunk { .. }
            | Mote2Frame::AgentSync { .. } => {
                self.audit.append_with_signer(
                    &self.server_id,
                    now_us,
                    cid,
                    actor,
                    "cap_denied",
                    "unexpected_server_frame",
                );
                return Err(Mote2CryptoError::CapabilityDenied);
            }
        }
        Ok((cid, frame))
    }

    pub fn seal_tcp_to_client_into(
        &mut self,
        cid: u64,
        frame: &Mote2Frame,
        now_us: u64,
        out: &mut Vec<u8>,
    ) -> Result<(), Mote2CryptoError> {
        self.seal_to_client_inner(cid, frame, now_us, true, out)
    }

    pub fn seal_to_client_into(
        &mut self,
        cid: u64,
        frame: &Mote2Frame,
        now_us: u64,
        out: &mut Vec<u8>,
    ) -> Result<(), Mote2CryptoError> {
        self.seal_to_client_inner(cid, frame, now_us, false, out)
    }

    #[inline(never)]
    fn seal_to_client_inner(
        &mut self,
        cid: u64,
        frame: &Mote2Frame,
        now_us: u64,
        is_tcp: bool,
        out: &mut Vec<u8>,
    ) -> Result<(), Mote2CryptoError> {
        let idx = self
            .clients
            .iter()
            .position(|c| c.cid == cid)
            .ok_or(Mote2CryptoError::CidMismatch)?;
        if let Mote2Frame::ExecExit { req_id, .. } = frame {
            self.clients[idx].open_execs.retain(|&id| id != *req_id);
        }
        self.scratch_raw.clear();
        encode_mote2_frame(frame, &mut self.scratch_raw);
        let compressed = self
            .codec
            .compress_into(&self.scratch_raw, &mut self.scratch_wire);
        let wire: &[u8] = if compressed {
            &self.scratch_wire
        } else {
            &self.scratch_raw
        };
        let sf = SealV2Flags {
            is_server: true,
            compressed,
        };
        if is_tcp {
            self.clients[idx]
                .keys
                .seal_tcp_packet_policy_into(sf, wire, now_us, out)?;
        } else {
            self.clients[idx]
                .keys
                .seal_packet_policy_into(sf, wire, now_us, out)?;
        }
        Ok(())
    }

    pub fn seal_to_client(
        &mut self,
        cid: u64,
        frame: &Mote2Frame,
        now_us: u64,
    ) -> Result<Vec<u8>, Mote2CryptoError> {
        let mut pkt = Vec::with_capacity(256);
        self.seal_to_client_into(cid, frame, now_us, &mut pkt)?;
        Ok(pkt)
    }
}
