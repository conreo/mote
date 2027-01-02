//! MOTE/2 Post-Quantum Hybrid Cryptography (FIPS 203 ML-KEM-768 + X25519 + Ed25519),
//! Stateless Anti-DoS Cookies, Forward-Secret Rekey Epochs, Capability Certificates,
//! and Tamper-Evident Signed Audit Log.
//! 100% byte-for-byte wire-compatible with hardened Blood `src/mote2_crypto.blood`.

use chacha20poly1305::aead::{AeadInPlace, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Nonce, Tag};
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use ml_kem::kem::{Decapsulate, KeyExport, TryKeyInit};
use ml_kem::{DecapsulationKey, EncapsulationKey, MlKem768};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519Secret};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::crypto::{
    IdentityKey, ReplayWindow, AEAD_TAG_LEN, ALLOWED_DATA_FLAGS, FLAG_COMPRESSED, FLAG_DIR_S2C,
    MAX_UDP_PACKET,
};

type HmacSha256 = Hmac<Sha256>;

pub const PROTO_V2: u8 = 2;
pub const CIPHER_SUITE_MLKEM768_X25519_ED25519: u8 = 2;
pub const CIPHER_SUITE_MLKEM768_X25519_SK_ED25519: u8 = 3;

pub const MLKEM768_EK_LEN: usize = 1184;
pub const MLKEM768_CT_LEN: usize = 1088;

pub const PKT_V2_COOKIE_RETRY: u8 = 0x10;
pub const PKT_V2_HANDSHAKE_FRAG: u8 = 0x11;
pub const PKT_V2_DATA: u8 = 0x12;
pub const PKT_V2_PUBKEY_PROBE: u8 = 0x13;

pub const HS2_MSG_CLIENT_HELLO: u8 = 1;
pub const HS2_MSG_SERVER_HELLO: u8 = 2;
pub const HS2_MSG_CLIENT_CONFIRM: u8 = 3;

pub const V2_DATA_HEADER_LEN: usize = 22;
pub const V2_MAX_WIRE_PAYLOAD: usize = MAX_UDP_PACKET - V2_DATA_HEADER_LEN - AEAD_TAG_LEN;
pub const MAX_TCP_PACKET: usize = 16_384;
pub const V2_MAX_TCP_PAYLOAD: usize = MAX_TCP_PACKET - V2_DATA_HEADER_LEN - AEAD_TAG_LEN;
pub const V2_HANDSHAKE_FRAG_HDR: usize = 12;
pub const V2_HANDSHAKE_MAX_CHUNK: usize = MAX_UDP_PACKET - V2_HANDSHAKE_FRAG_HDR;
pub const V2_REKEY_PKT_THRESHOLD: u64 = 1_000_000;
pub const V2_REKEY_TIME_US: u64 = 900_000_000;

pub const CAP_PTY: u32 = 1;
pub const CAP_EXEC: u32 = 2;
pub const CAP_PORT_FWD: u32 = 4;
pub const CAP_BULK_CP: u32 = 8;
pub const CAP_AGENT_STREAM: u32 = 16;
pub const CAP_COLLAB_WRITE: u32 = 32;
pub const CAP_READ_ONLY: u32 = 64;
pub const CAP_ALL_INTERACTIVE: u32 =
    CAP_PTY | CAP_EXEC | CAP_PORT_FWD | CAP_BULK_CP | CAP_AGENT_STREAM | CAP_COLLAB_WRITE;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mote2CryptoError {
    BadPacket,
    CookieRequired,
    InvalidCookie,
    InvalidMlKemKey,
    InvalidSignature,
    UnauthorizedPeer,
    ServerIdentityMismatch,
    InvalidConfirmation,
    HandshakeReplay,
    CertExpired,
    CertNotYetValid,
    CertInvalidIssuer,
    CapabilityDenied,
    CommandNotAllowed,
    EpochRollback,
    EpochTooFarAhead,
    ReplayDetected,
    NonceExhausted,
    AuthFailed,
    CidMismatch,
    DirectionMismatch,
    PacketTooLarge,
    KeyDerivationFailed,
    KeyExchangeFailed,
}

impl core::fmt::Display for Mote2CryptoError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::BadPacket => "bad v2 packet",
            Self::CookieRequired => "cookie required",
            Self::InvalidCookie => "invalid cookie",
            Self::InvalidMlKemKey => "invalid ML-KEM-768 key",
            Self::InvalidSignature => "invalid signature",
            Self::UnauthorizedPeer => "unauthorized peer",
            Self::ServerIdentityMismatch => "server identity mismatch",
            Self::InvalidConfirmation => "invalid confirmation",
            Self::HandshakeReplay => "handshake replay",
            Self::CertExpired => "certificate expired",
            Self::CertNotYetValid => "certificate not yet valid",
            Self::CertInvalidIssuer => "untrusted certificate issuer",
            Self::CapabilityDenied => "capability denied",
            Self::CommandNotAllowed => "command not allowed by certificate",
            Self::EpochRollback => "epoch rollback rejected",
            Self::EpochTooFarAhead => "epoch jump too far ahead",
            Self::ReplayDetected => "replay detected",
            Self::NonceExhausted => "nonce space exhausted",
            Self::AuthFailed => "AEAD authentication failed",
            Self::CidMismatch => "connection ID mismatch",
            Self::DirectionMismatch => "direction mismatch",
            Self::PacketTooLarge => "packet too large",
            Self::KeyDerivationFailed => "key derivation failed",
            Self::KeyExchangeFailed => "key exchange failed",
        })
    }
}

#[inline]
pub fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    bool::from(a.ct_eq(b))
}

#[inline]
pub fn ct_eq_16(a: &[u8; 16], b: &[u8; 16]) -> bool {
    bool::from(a.ct_eq(b))
}

#[inline(never)]
pub(crate) fn verify_ed25519(pub_key: &[u8; 32], msg: &[u8], sig: &[u8; 64]) -> bool {
    let Ok(vk) = VerifyingKey::from_bytes(pub_key) else {
        return false;
    };
    let signature = Signature::from_bytes(sig);
    vk.verify(msg, &signature).is_ok()
}

// ============================================================================
// 1. Stateless UDP Anti-DoS Cookie Authority
// ============================================================================

#[derive(ZeroizeOnDrop)]
pub struct CookieAuthority {
    secret: [u8; 32],
    #[zeroize(skip)]
    pub bucket_us: u64,
}

impl CookieAuthority {
    pub const fn new(secret: [u8; 32]) -> Self {
        Self {
            secret,
            bucket_us: 120_000_000,
        }
    }

    fn compute_mac(&self, peer_tag: u64, client_nonce: &[u8; 16], bucket: u64) -> [u8; 16] {
        let mut mac = <HmacSha256 as Mac>::new_from_slice(&self.secret).expect("hmac key");
        mac.update(b"MOTE2-COOKIE");
        mac.update(&peer_tag.to_le_bytes());
        mac.update(client_nonce);
        mac.update(&bucket.to_le_bytes());
        let full = mac.finalize().into_bytes();
        let mut out = [0u8; 16];
        out.copy_from_slice(&full[..16]);
        out
    }

    pub fn issue(&self, peer_tag: u64, client_nonce: &[u8; 16], now_us: u64) -> [u8; 16] {
        self.compute_mac(peer_tag, client_nonce, now_us / self.bucket_us.max(1))
    }

    pub fn verify(
        &self,
        peer_tag: u64,
        client_nonce: &[u8; 16],
        cookie: &[u8; 16],
        now_us: u64,
    ) -> bool {
        let bucket = now_us / self.bucket_us.max(1);
        if ct_eq_16(&self.compute_mac(peer_tag, client_nonce, bucket), cookie) {
            return true;
        }
        if bucket > 0 {
            return ct_eq_16(
                &self.compute_mac(peer_tag, client_nonce, bucket - 1),
                cookie,
            );
        }
        false
    }
}

pub fn encode_cookie_retry(client_nonce: &[u8; 16], cookie: &[u8; 16]) -> Vec<u8> {
    let mut out = Vec::with_capacity(34);
    out.push(PKT_V2_COOKIE_RETRY);
    out.push(PROTO_V2);
    out.extend_from_slice(client_nonce);
    out.extend_from_slice(cookie);
    out
}

pub fn decode_cookie_retry(pkt: &[u8]) -> Result<([u8; 16], [u8; 16]), Mote2CryptoError> {
    if pkt.len() != 34 || pkt[0] != PKT_V2_COOKIE_RETRY || pkt[1] != PROTO_V2 {
        return Err(Mote2CryptoError::BadPacket);
    }
    let mut n = [0u8; 16];
    let mut c = [0u8; 16];
    n.copy_from_slice(&pkt[2..18]);
    c.copy_from_slice(&pkt[18..34]);
    Ok((n, c))
}

// ============================================================================
// 2. Short-Lived Capability-Scoped Certificates (`MoteCert`) & Safe Argv Policy
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MoteCert {
    pub version: u8,
    pub subject_pub: [u8; 32],
    pub issuer_pub: [u8; 32],
    pub serial: u64,
    pub valid_after_s: u64,
    pub valid_before_s: u64,
    pub caps_mask: u32,
    pub allowed_cmd_prefix: String,
    pub signature: [u8; 64],
}

const MAX_CERT_SIGNING_LEN: usize = 10 + 1 + 32 + 32 + 8 + 8 + 8 + 4 + 2 + 256;

#[allow(clippy::too_many_arguments)]
fn write_cert_signing_bytes<'a>(
    out: &'a mut [u8; MAX_CERT_SIGNING_LEN],
    version: u8,
    subject_pub: &[u8; 32],
    issuer_pub: &[u8; 32],
    serial: u64,
    valid_after_s: u64,
    valid_before_s: u64,
    caps_mask: u32,
    allowed_cmd_prefix: &str,
) -> Result<&'a [u8], Mote2CryptoError> {
    let pb = allowed_cmd_prefix.as_bytes();
    if pb.len() > 256 {
        return Err(Mote2CryptoError::PacketTooLarge);
    }
    out[0..10].copy_from_slice(b"MOTE2-CERT");
    out[10] = version;
    out[11..43].copy_from_slice(subject_pub);
    out[43..75].copy_from_slice(issuer_pub);
    out[75..83].copy_from_slice(&serial.to_le_bytes());
    out[83..91].copy_from_slice(&valid_after_s.to_le_bytes());
    out[91..99].copy_from_slice(&valid_before_s.to_le_bytes());
    out[99..103].copy_from_slice(&caps_mask.to_le_bytes());
    out[103..105].copy_from_slice(&(pb.len() as u16).to_le_bytes());
    out[105..105 + pb.len()].copy_from_slice(pb);
    Ok(&out[..105 + pb.len()])
}

impl MoteCert {
    #[cold]
    #[inline(never)]
    pub fn issue(
        ca_key: &IdentityKey,
        subject_pub: [u8; 32],
        serial: u64,
        valid_after_s: u64,
        valid_before_s: u64,
        caps_mask: u32,
        allowed_cmd_prefix: &str,
    ) -> Result<Self, Mote2CryptoError> {
        if valid_after_s >= valid_before_s {
            return Err(Mote2CryptoError::CertExpired);
        }
        let mut buf = [0u8; MAX_CERT_SIGNING_LEN];
        let msg = write_cert_signing_bytes(
            &mut buf,
            1,
            &subject_pub,
            &ca_key.public,
            serial,
            valid_after_s,
            valid_before_s,
            caps_mask,
            allowed_cmd_prefix,
        )?;
        let signature = ca_key.sign(msg);
        Ok(Self {
            version: 1,
            subject_pub,
            issuer_pub: ca_key.public,
            serial,
            valid_after_s,
            valid_before_s,
            caps_mask,
            allowed_cmd_prefix: allowed_cmd_prefix.to_owned(),
            signature,
        })
    }

    #[cold]
    #[inline(never)]
    pub fn encode(&self) -> Result<Vec<u8>, Mote2CryptoError> {
        let pb = self.allowed_cmd_prefix.as_bytes();
        if self.version != 1 || self.valid_after_s >= self.valid_before_s {
            return Err(Mote2CryptoError::BadPacket);
        }
        if pb.len() > 256 {
            return Err(Mote2CryptoError::PacketTooLarge);
        }
        let mut b = Vec::with_capacity(160 + pb.len());
        b.push(self.version);
        b.extend_from_slice(&self.subject_pub);
        b.extend_from_slice(&self.issuer_pub);
        b.extend_from_slice(&self.serial.to_le_bytes());
        b.extend_from_slice(&self.valid_after_s.to_le_bytes());
        b.extend_from_slice(&self.valid_before_s.to_le_bytes());
        b.extend_from_slice(&self.caps_mask.to_le_bytes());
        b.extend_from_slice(&(pb.len() as u16).to_le_bytes());
        b.extend_from_slice(pb);
        b.extend_from_slice(&self.signature);
        Ok(b)
    }

    #[cold]
    #[inline(never)]
    pub fn decode(src: &[u8]) -> Result<Self, Mote2CryptoError> {
        if src.len() < 159 || src[0] != 1 {
            return Err(Mote2CryptoError::BadPacket);
        }
        let subject_pub: [u8; 32] = src[1..33].try_into().unwrap();
        let issuer_pub: [u8; 32] = src[33..65].try_into().unwrap();
        let serial = u64::from_le_bytes(src[65..73].try_into().unwrap());
        let valid_after_s = u64::from_le_bytes(src[73..81].try_into().unwrap());
        let valid_before_s = u64::from_le_bytes(src[81..89].try_into().unwrap());
        if valid_after_s >= valid_before_s {
            return Err(Mote2CryptoError::BadPacket);
        }
        let caps_mask = u32::from_le_bytes(src[89..93].try_into().unwrap());
        let plen = u16::from_le_bytes(src[93..95].try_into().unwrap()) as usize;
        if plen > 256 || src.len() != 95 + plen + 64 {
            return Err(Mote2CryptoError::BadPacket);
        }
        let allowed_cmd_prefix = core::str::from_utf8(&src[95..95 + plen])
            .map_err(|_| Mote2CryptoError::BadPacket)?
            .to_owned();
        let signature: [u8; 64] = src[95 + plen..95 + plen + 64].try_into().unwrap();
        Ok(Self {
            version: 1,
            subject_pub,
            issuer_pub,
            serial,
            valid_after_s,
            valid_before_s,
            caps_mask,
            allowed_cmd_prefix,
            signature,
        })
    }

    #[cold]
    #[inline(never)]
    pub fn verify(&self, trusted_cas: &[[u8; 32]], now_s: u64) -> Result<(), Mote2CryptoError> {
        if self.version != 1 {
            return Err(Mote2CryptoError::BadPacket);
        }
        if !trusted_cas.iter().any(|ca| ct_eq_32(ca, &self.issuer_pub)) {
            return Err(Mote2CryptoError::CertInvalidIssuer);
        }
        if self.valid_after_s >= self.valid_before_s {
            return Err(Mote2CryptoError::CertExpired);
        }
        if now_s < self.valid_after_s {
            return Err(Mote2CryptoError::CertNotYetValid);
        }
        if now_s >= self.valid_before_s {
            return Err(Mote2CryptoError::CertExpired);
        }
        let mut buf = [0u8; MAX_CERT_SIGNING_LEN];
        let msg = write_cert_signing_bytes(
            &mut buf,
            self.version,
            &self.subject_pub,
            &self.issuer_pub,
            self.serial,
            self.valid_after_s,
            self.valid_before_s,
            self.caps_mask,
            &self.allowed_cmd_prefix,
        )?;
        if !verify_ed25519(&self.issuer_pub, msg, &self.signature) {
            return Err(Mote2CryptoError::InvalidSignature);
        }
        Ok(())
    }
}

/// R1: Splits a restricted command into safe direct-exec argv tokens, rejecting all shell metacharacters.
#[cold]
#[inline(never)]
pub fn split_safe_argv(cmd: &str) -> Result<Vec<&str>, Mote2CryptoError> {
    if cmd.is_empty() {
        return Err(Mote2CryptoError::CommandNotAllowed);
    }
    for &b in cmd.as_bytes() {
        if b < 0x20
            || b == 0x7F
            || matches!(
                b,
                b';' | b'&'
                    | b'|'
                    | b'$'
                    | b'`'
                    | b'<'
                    | b'>'
                    | b'('
                    | b')'
                    | b'\\'
                    | b'\''
                    | b'"'
                    | b'*'
                    | b'?'
            )
        {
            return Err(Mote2CryptoError::CommandNotAllowed);
        }
    }
    let parts: Vec<&str> = cmd.split(' ').filter(|t| !t.is_empty()).collect();
    if parts.is_empty() {
        return Err(Mote2CryptoError::CommandNotAllowed);
    }
    Ok(parts)
}

#[cold]
#[inline(never)]
pub fn authorize_capability(
    granted_caps: u32,
    required_cap: u32,
    allowed_prefix: &str,
    cmd: &str,
) -> Result<(), Mote2CryptoError> {
    if (granted_caps & required_cap) == 0 {
        return Err(Mote2CryptoError::CapabilityDenied);
    }
    if required_cap == CAP_EXEC && !allowed_prefix.is_empty() {
        let policy_toks = split_safe_argv(allowed_prefix)?;
        let cmd_toks = split_safe_argv(cmd)?;
        if cmd_toks.len() < policy_toks.len() {
            return Err(Mote2CryptoError::CommandNotAllowed);
        }
        for (p, c) in policy_toks.iter().zip(cmd_toks.iter()) {
            if p != c {
                return Err(Mote2CryptoError::CommandNotAllowed);
            }
        }
    }
    Ok(())
}

// ============================================================================
// 3. MTU-Safe Handshake Fragmentation & Peer-Scoped Reassembler (R13)
// ============================================================================

#[inline(never)]
pub fn fragment_handshake_msg(
    msg_type: u8,
    hs_id: u64,
    payload: &[u8],
) -> Result<Vec<Vec<u8>>, Mote2CryptoError> {
    if payload.is_empty() || payload.len() > 8192 {
        return Err(Mote2CryptoError::PacketTooLarge);
    }
    let count = payload.len().div_ceil(V2_HANDSHAKE_MAX_CHUNK);
    if count > 8 {
        return Err(Mote2CryptoError::PacketTooLarge);
    }
    let mut out = Vec::with_capacity(count);
    for idx in 0..count {
        let start = idx * V2_HANDSHAKE_MAX_CHUNK;
        let end = (start + V2_HANDSHAKE_MAX_CHUNK).min(payload.len());
        let mut pkt = Vec::with_capacity(V2_HANDSHAKE_FRAG_HDR + (end - start));
        pkt.push(PKT_V2_HANDSHAKE_FRAG);
        pkt.push(msg_type);
        pkt.extend_from_slice(&hs_id.to_le_bytes());
        pkt.push(idx as u8);
        pkt.push(count as u8);
        pkt.extend_from_slice(&payload[start..end]);
        out.push(pkt);
    }
    Ok(out)
}

struct HandshakeFragSlot {
    peer_tag: u64,
    hs_id: u64,
    msg_type: u8,
    frag_cnt: u8,
    got_mask: u8,
    total_bytes: usize,
    last_ts_us: u64,
    chunks: Vec<Vec<u8>>,
}

#[derive(Default)]
pub struct HandshakeReassembler {
    slots: Vec<HandshakeFragSlot>,
}

impl HandshakeReassembler {
    pub const fn new() -> Self {
        Self { slots: Vec::new() }
    }

    pub fn push(
        &mut self,
        peer_tag: u64,
        pkt: &[u8],
        now_us: u64,
    ) -> Result<Option<(u8, u64, Vec<u8>)>, Mote2CryptoError> {
        if pkt.len() <= V2_HANDSHAKE_FRAG_HDR
            || pkt.len() > MAX_UDP_PACKET
            || pkt[0] != PKT_V2_HANDSHAKE_FRAG
        {
            return Err(Mote2CryptoError::BadPacket);
        }
        let msg_type = pkt[1];
        if !matches!(
            msg_type,
            HS2_MSG_CLIENT_HELLO | HS2_MSG_SERVER_HELLO | HS2_MSG_CLIENT_CONFIRM
        ) {
            return Err(Mote2CryptoError::BadPacket);
        }
        let hs_id = u64::from_le_bytes(pkt[2..10].try_into().unwrap());
        let frag_idx = pkt[10];
        let frag_cnt = pkt[11];
        if frag_cnt == 0 || frag_cnt > 8 || frag_idx >= frag_cnt {
            return Err(Mote2CryptoError::BadPacket);
        }
        let body = &pkt[V2_HANDSHAKE_FRAG_HDR..];
        if body.is_empty() || body.len() > 8192 {
            return Err(Mote2CryptoError::BadPacket);
        }
        if frag_cnt == 1 {
            return Ok(Some((msg_type, hs_id, body.to_vec())));
        }

        self.slots.retain(|s| now_us < s.last_ts_us.saturating_add(5_000_000));

        let slot_i = if let Some(idx) = self
            .slots
            .iter()
            .position(|s| s.peer_tag == peer_tag && s.hs_id == hs_id && s.msg_type == msg_type)
        {
            if self.slots[idx].frag_cnt != frag_cnt {
                self.slots.remove(idx);
                return Err(Mote2CryptoError::BadPacket);
            }
            idx
        } else {
            if self.slots.len() >= 16 {
                self.slots.remove(0);
            }
            self.slots.push(HandshakeFragSlot {
                peer_tag,
                hs_id,
                msg_type,
                frag_cnt,
                got_mask: 0,
                total_bytes: 0,
                last_ts_us: now_us,
                chunks: vec![Vec::new(); frag_cnt as usize],
            });
            self.slots.len() - 1
        };

        let bit = 1u8 << frag_idx;
        if (self.slots[slot_i].got_mask & bit) != 0 {
            let existing = &self.slots[slot_i].chunks[frag_idx as usize];
            if existing.len() == body.len() && bool::from(existing.as_slice().ct_eq(body)) {
                return Ok(None);
            }
            self.slots.remove(slot_i);
            return Err(Mote2CryptoError::BadPacket);
        }
        if self.slots[slot_i].total_bytes + body.len() > 8192 {
            self.slots.remove(slot_i);
            return Err(Mote2CryptoError::PacketTooLarge);
        }

        let slot = &mut self.slots[slot_i];
        slot.chunks[frag_idx as usize] = body.to_vec();
        slot.got_mask |= bit;
        slot.total_bytes += body.len();
        slot.last_ts_us = now_us;

        let full_mask = if frag_cnt == 8 {
            0xFFu8
        } else {
            (1u8 << frag_cnt) - 1
        };
        if slot.got_mask == full_mask {
            let done = self.slots.remove(slot_i);
            let mut merged = Vec::with_capacity(done.total_bytes);
            for c in done.chunks {
                merged.extend_from_slice(&c);
            }
            return Ok(Some((msg_type, hs_id, merged)));
        }
        Ok(None)
    }
}

// ============================================================================
// 4. Forward-Secret Rekeying `SessionKeysV2` (Cached AEAD Ciphers + R6 + R14)
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SealV2Flags {
    pub is_server: bool,
    pub compressed: bool,
}

#[derive(Debug, Clone)]
pub struct OpenedV2Packet {
    pub epoch: u32,
    pub pkt_num: u64,
    pub compressed: bool,
    pub payload: Vec<u8>,
}

pub struct SessionKeysV2 {
    pub cid: u64,
    pub epoch: u32,
    c2s_key: [u8; 32],
    s2c_key: [u8; 32],
    rekey_chain: [u8; 32],
    prev_rx_key: [u8; 32],
    c2s_cipher: ChaCha20Poly1305,
    s2c_cipher: ChaCha20Poly1305,
    prev_rx_cipher: Option<ChaCha20Poly1305>,
    pub has_prev_rx: bool,
    pub tx_pkt_num: u64,
    pub epoch_start_us: u64,
    pub rx_window: ReplayWindow,
    pub prev_rx_window: ReplayWindow,
}

impl Drop for SessionKeysV2 {
    fn drop(&mut self) {
        self.c2s_key.zeroize();
        self.s2c_key.zeroize();
        self.rekey_chain.zeroize();
        self.prev_rx_key.zeroize();
        self.prev_rx_cipher = None;
    }
}

impl ZeroizeOnDrop for SessionKeysV2 {}

#[allow(clippy::type_complexity)]
fn derive_epoch_material(
    chain_key: &[u8; 32],
    cid: u64,
    epoch: u32,
) -> Result<(Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>), Mote2CryptoError> {
    let hk =
        Hkdf::<Sha256>::from_prk(chain_key).map_err(|_| Mote2CryptoError::KeyDerivationFailed)?;
    let mut c2s = Zeroizing::new([0u8; 32]);
    let mut s2c = Zeroizing::new([0u8; 32]);
    let mut rk = Zeroizing::new([0u8; 32]);
    let mut info = [0u8; 23];

    info[..9].copy_from_slice(b"MOTE2-C2S");
    info[9..17].copy_from_slice(&cid.to_le_bytes());
    info[17..21].copy_from_slice(&epoch.to_le_bytes());
    hk.expand(&info[..21], c2s.as_mut())
        .map_err(|_| Mote2CryptoError::KeyDerivationFailed)?;

    info[..9].copy_from_slice(b"MOTE2-S2C");
    hk.expand(&info[..21], s2c.as_mut())
        .map_err(|_| Mote2CryptoError::KeyDerivationFailed)?;

    info[..11].copy_from_slice(b"MOTE2-REKEY");
    info[11..19].copy_from_slice(&cid.to_le_bytes());
    info[19..23].copy_from_slice(&epoch.to_le_bytes());
    hk.expand(&info[..23], rk.as_mut())
        .map_err(|_| Mote2CryptoError::KeyDerivationFailed)?;

    Ok((c2s, s2c, rk))
}

#[inline(never)]
pub fn derive_v2_session_keys(
    x25519_ss: &[u8; 32],
    mlkem_ss: &[u8; 32],
    ch_bytes: &[u8],
    sh_bytes: &[u8],
    cid: u64,
    now_us: u64,
) -> Result<(SessionKeysV2, [u8; 32]), Mote2CryptoError> {
    let mut hasher = Sha256::new();
    hasher.update(b"MOTE2-TH");
    hasher.update(ch_bytes);
    hasher.update(sh_bytes);
    let th: [u8; 32] = hasher.finalize().into();

    let mut ikm = Zeroizing::new([0u8; 64]);
    ikm[..32].copy_from_slice(x25519_ss);
    ikm[32..].copy_from_slice(mlkem_ss);
    let (mut prk, _) = Hkdf::<Sha256>::extract(Some(&th), ikm.as_ref());
    drop(ikm);
    let mut master = Zeroizing::new([0u8; 32]);
    master.copy_from_slice(&prk);
    prk.zeroize();

    let (c2s_key, s2c_key, rekey_chain) = derive_epoch_material(&master, cid, 0)?;

    let mut cm = <HmacSha256 as Mac>::new_from_slice(master.as_ref()).expect("hmac");
    cm.update(b"MOTE2-CONFIRM");
    cm.update(&th);
    let confirm_mac: [u8; 32] = cm.finalize().into_bytes().into();
    drop(master);

    let c2s_cipher = ChaCha20Poly1305::new(c2s_key.as_ref().into());
    let s2c_cipher = ChaCha20Poly1305::new(s2c_key.as_ref().into());
    Ok((
        SessionKeysV2 {
            cid,
            epoch: 0,
            c2s_key: *c2s_key,
            s2c_key: *s2c_key,
            rekey_chain: *rekey_chain,
            prev_rx_key: [0u8; 32],
            c2s_cipher,
            s2c_cipher,
            prev_rx_cipher: None,
            has_prev_rx: false,
            tx_pkt_num: 0,
            epoch_start_us: now_us,
            rx_window: ReplayWindow::new(),
            prev_rx_window: ReplayWindow::new(),
        },
        confirm_mac,
    ))
}

#[inline]
fn make_v2_nonce(is_server: bool, epoch: u32, pkt_num: u64) -> [u8; 12] {
    let mut n = [0u8; 12];
    let e = epoch.to_le_bytes();
    n[0] = (if is_server { 0x80 } else { 0x00 }) ^ e[0];
    n[1] = e[1];
    n[2] = e[2];
    n[3] = e[3];
    n[4..12].copy_from_slice(&pkt_num.to_le_bytes());
    n
}

impl SessionKeysV2 {
    pub fn needs_rekey(&self, now_us: u64) -> bool {
        self.tx_pkt_num >= V2_REKEY_PKT_THRESHOLD
            || now_us >= self.epoch_start_us.saturating_add(V2_REKEY_TIME_US)
    }

    #[allow(clippy::too_many_arguments)]
    fn commit_epoch_advance(
        &mut self,
        is_server: bool,
        next_epoch: u32,
        new_c2s: &[u8; 32],
        new_s2c: &[u8; 32],
        new_rk: &[u8; 32],
        c2s_cipher: ChaCha20Poly1305,
        s2c_cipher: ChaCha20Poly1305,
        now_us: u64,
    ) {
        let old_rx = Zeroizing::new(if is_server {
            self.c2s_key
        } else {
            self.s2c_key
        });
        self.c2s_key.zeroize();
        self.s2c_key.zeroize();
        self.rekey_chain.zeroize();
        self.prev_rx_key.zeroize();

        self.c2s_key = *new_c2s;
        self.s2c_key = *new_s2c;
        self.rekey_chain = *new_rk;
        self.prev_rx_key = *old_rx;
        self.c2s_cipher = c2s_cipher;
        self.s2c_cipher = s2c_cipher;
        self.prev_rx_cipher = Some(ChaCha20Poly1305::new((&self.prev_rx_key).into()));

        self.prev_rx_window = self.rx_window;
        self.rx_window = ReplayWindow::new();
        self.has_prev_rx = true;
        self.epoch = next_epoch;
        self.tx_pkt_num = 0;
        self.epoch_start_us = now_us;
    }

    #[inline(never)]
    pub fn rekey_advance(&mut self, is_server: bool, now_us: u64) -> Result<(), Mote2CryptoError> {
        if self.epoch == u32::MAX {
            return Err(Mote2CryptoError::NonceExhausted);
        }
        let next_epoch = self.epoch + 1;
        let (new_c2s, new_s2c, new_rk) =
            derive_epoch_material(&self.rekey_chain, self.cid, next_epoch)?;
        let c2s_cipher = ChaCha20Poly1305::new(new_c2s.as_ref().into());
        let s2c_cipher = ChaCha20Poly1305::new(new_s2c.as_ref().into());
        self.commit_epoch_advance(
            is_server,
            next_epoch,
            &new_c2s,
            &new_s2c,
            &new_rk,
            c2s_cipher,
            s2c_cipher,
            now_us,
        );
        Ok(())
    }

    pub fn retire_prev_epoch(&mut self) {
        if self.has_prev_rx {
            self.prev_rx_key.zeroize();
            self.prev_rx_cipher = None;
            self.prev_rx_window = ReplayWindow::new();
            self.has_prev_rx = false;
        }
    }

    pub fn seal_packet_policy_into(
        &mut self,
        sf: SealV2Flags,
        payload: &[u8],
        now_us: u64,
        out: &mut Vec<u8>,
    ) -> Result<(u32, u64), Mote2CryptoError> {
        if self.needs_rekey(now_us) && !self.has_prev_rx && self.epoch < u32::MAX {
            self.rekey_advance(sf.is_server, now_us)?;
        }
        self.seal_packet_into(sf, payload, out)
    }

    pub fn seal_packet_policy(
        &mut self,
        sf: SealV2Flags,
        payload: &[u8],
        now_us: u64,
    ) -> Result<(u32, u64, Vec<u8>), Mote2CryptoError> {
        let mut out = Vec::with_capacity(V2_DATA_HEADER_LEN + payload.len() + AEAD_TAG_LEN);
        let (ep, num) = self.seal_packet_policy_into(sf, payload, now_us, &mut out)?;
        Ok((ep, num, out))
    }

    pub fn seal_tcp_packet_policy_into(
        &mut self,
        sf: SealV2Flags,
        payload: &[u8],
        now_us: u64,
        out: &mut Vec<u8>,
    ) -> Result<(u32, u64), Mote2CryptoError> {
        if self.needs_rekey(now_us) && !self.has_prev_rx && self.epoch < u32::MAX {
            self.rekey_advance(sf.is_server, now_us)?;
        }
        self.seal_packet_with_limit_into(sf, payload, V2_MAX_TCP_PAYLOAD, out)
    }

    pub fn seal_packet_into(
        &mut self,
        sf: SealV2Flags,
        payload: &[u8],
        out: &mut Vec<u8>,
    ) -> Result<(u32, u64), Mote2CryptoError> {
        self.seal_packet_with_limit_into(sf, payload, V2_MAX_WIRE_PAYLOAD, out)
    }

    #[inline(never)]
    fn seal_packet_with_limit_into(
        &mut self,
        sf: SealV2Flags,
        payload: &[u8],
        max_payload: usize,
        out: &mut Vec<u8>,
    ) -> Result<(u32, u64), Mote2CryptoError> {
        if payload.len() > max_payload {
            return Err(Mote2CryptoError::PacketTooLarge);
        }
        if self.tx_pkt_num == u64::MAX {
            return Err(Mote2CryptoError::NonceExhausted);
        }
        self.tx_pkt_num += 1;
        let pkt_num = self.tx_pkt_num;
        let epoch = self.epoch;
        let flags = (if sf.is_server { FLAG_DIR_S2C } else { 0 })
            | (if sf.compressed { FLAG_COMPRESSED } else { 0 });

        let mut hdr = [0u8; V2_DATA_HEADER_LEN];
        hdr[0] = PKT_V2_DATA;
        hdr[1] = flags;
        hdr[2..10].copy_from_slice(&self.cid.to_le_bytes());
        hdr[10..14].copy_from_slice(&epoch.to_le_bytes());
        hdr[14..22].copy_from_slice(&pkt_num.to_le_bytes());

        let nonce_b = make_v2_nonce(sf.is_server, epoch, pkt_num);
        let nonce = Nonce::from_slice(&nonce_b);
        out.clear();
        out.reserve(V2_DATA_HEADER_LEN + payload.len() + AEAD_TAG_LEN);
        out.extend_from_slice(&hdr);
        out.extend_from_slice(payload);

        let cipher = if sf.is_server {
            &self.s2c_cipher
        } else {
            &self.c2s_cipher
        };
        let tag = cipher
            .encrypt_in_place_detached(nonce, &hdr, &mut out[V2_DATA_HEADER_LEN..])
            .map_err(|_| Mote2CryptoError::AuthFailed)?;
        out.extend_from_slice(&tag);
        Ok((epoch, pkt_num))
    }

    pub fn seal_packet(
        &mut self,
        sf: SealV2Flags,
        payload: &[u8],
    ) -> Result<(u32, u64, Vec<u8>), Mote2CryptoError> {
        let mut out = Vec::with_capacity(V2_DATA_HEADER_LEN + payload.len() + AEAD_TAG_LEN);
        let (ep, num) = self.seal_packet_into(sf, payload, &mut out)?;
        Ok((ep, num, out))
    }

    /// Zero-allocation UDP packet authentication & decryption (`<= MAX_UDP_PACKET`).
    pub fn open_packet_into(
        &mut self,
        is_server: bool,
        pkt: &[u8],
        now_us: u64,
        plain_out: &mut Vec<u8>,
    ) -> Result<(u32, u64, bool), Mote2CryptoError> {
        self.open_packet_with_limit_into(is_server, pkt, MAX_UDP_PACKET, now_us, plain_out)
    }

    /// Zero-allocation TCP packet authentication & decryption (`<= MAX_TCP_PACKET`).
    pub fn open_tcp_packet_into(
        &mut self,
        is_server: bool,
        pkt: &[u8],
        now_us: u64,
        plain_out: &mut Vec<u8>,
    ) -> Result<(u32, u64, bool), Mote2CryptoError> {
        self.open_packet_with_limit_into(is_server, pkt, MAX_TCP_PACKET, now_us, plain_out)
    }

    #[inline(never)]
    fn open_packet_with_limit_into(
        &mut self,
        is_server: bool,
        pkt: &[u8],
        max_pkt_len: usize,
        now_us: u64,
        plain_out: &mut Vec<u8>,
    ) -> Result<(u32, u64, bool), Mote2CryptoError> {
        if pkt.len() < V2_DATA_HEADER_LEN + AEAD_TAG_LEN
            || pkt.len() > max_pkt_len
            || pkt[0] != PKT_V2_DATA
        {
            return Err(Mote2CryptoError::BadPacket);
        }
        let flags = pkt[1];
        if (flags & !ALLOWED_DATA_FLAGS) != 0 {
            return Err(Mote2CryptoError::BadPacket);
        }
        let from_server = (flags & FLAG_DIR_S2C) != 0;
        if is_server == from_server {
            return Err(Mote2CryptoError::DirectionMismatch);
        }
        let cid = u64::from_le_bytes(pkt[2..10].try_into().unwrap());
        if cid != self.cid {
            return Err(Mote2CryptoError::CidMismatch);
        }
        let pkt_epoch = u32::from_le_bytes(pkt[10..14].try_into().unwrap());
        let pkt_num = u64::from_le_bytes(pkt[14..22].try_into().unwrap());
        let aad = &pkt[..V2_DATA_HEADER_LEN];
        let body_len = pkt.len() - V2_DATA_HEADER_LEN - AEAD_TAG_LEN;
        let ct = &pkt[V2_DATA_HEADER_LEN..V2_DATA_HEADER_LEN + body_len];
        let tag = Tag::from_slice(&pkt[pkt.len() - AEAD_TAG_LEN..]);
        let nonce_b = make_v2_nonce(from_server, pkt_epoch, pkt_num);
        let nonce = Nonce::from_slice(&nonce_b);
        let compressed = (flags & FLAG_COMPRESSED) != 0;

        if pkt_epoch == self.epoch {
            if !self.rx_window.would_accept(pkt_num) {
                return Err(Mote2CryptoError::ReplayDetected);
            }
            plain_out.clear();
            plain_out.extend_from_slice(ct);
            let cipher = if is_server {
                &self.c2s_cipher
            } else {
                &self.s2c_cipher
            };
            if cipher
                .decrypt_in_place_detached(nonce, aad, plain_out, tag)
                .is_err()
            {
                plain_out.clear();
                return Err(Mote2CryptoError::AuthFailed);
            }
            self.rx_window
                .accept(pkt_num)
                .map_err(|_| Mote2CryptoError::ReplayDetected)?;
            // R6: Unified retirement rule
            if self.rx_window.max_seen >= 2 {
                self.retire_prev_epoch();
            }
            return Ok((pkt_epoch, pkt_num, compressed));
        }

        if self.has_prev_rx && self.epoch > 0 && pkt_epoch == self.epoch - 1 {
            if !self.prev_rx_window.would_accept(pkt_num) {
                return Err(Mote2CryptoError::ReplayDetected);
            }
            let cipher = self
                .prev_rx_cipher
                .as_ref()
                .ok_or(Mote2CryptoError::AuthFailed)?;
            plain_out.clear();
            plain_out.extend_from_slice(ct);
            if cipher
                .decrypt_in_place_detached(nonce, aad, plain_out, tag)
                .is_err()
            {
                plain_out.clear();
                return Err(Mote2CryptoError::AuthFailed);
            }
            self.prev_rx_window
                .accept(pkt_num)
                .map_err(|_| Mote2CryptoError::ReplayDetected)?;
            return Ok((pkt_epoch, pkt_num, compressed));
        }

        if self.epoch < u32::MAX && pkt_epoch == self.epoch + 1 {
            if pkt_num == 0 {
                return Err(Mote2CryptoError::ReplayDetected);
            }
            let (cand_c2s, cand_s2c, cand_rk) =
                derive_epoch_material(&self.rekey_chain, self.cid, pkt_epoch)?;
            let cand_rx_cipher = ChaCha20Poly1305::new(
                if is_server {
                    cand_c2s.as_ref()
                } else {
                    cand_s2c.as_ref()
                }
                .into(),
            );
            plain_out.clear();
            plain_out.extend_from_slice(ct);
            if cand_rx_cipher
                .decrypt_in_place_detached(nonce, aad, plain_out, tag)
                .is_err()
            {
                plain_out.clear();
                return Err(Mote2CryptoError::AuthFailed);
            }
            let (c2s_cipher, s2c_cipher) = if is_server {
                (
                    cand_rx_cipher,
                    ChaCha20Poly1305::new(cand_s2c.as_ref().into()),
                )
            } else {
                (
                    ChaCha20Poly1305::new(cand_c2s.as_ref().into()),
                    cand_rx_cipher,
                )
            };
            self.commit_epoch_advance(
                is_server, pkt_epoch, &cand_c2s, &cand_s2c, &cand_rk, c2s_cipher, s2c_cipher,
                now_us,
            );
            self.rx_window
                .accept(pkt_num)
                .map_err(|_| Mote2CryptoError::ReplayDetected)?;
            if self.rx_window.max_seen >= 2 {
                self.retire_prev_epoch();
            }
            return Ok((pkt_epoch, pkt_num, compressed));
        }

        if pkt_epoch < self.epoch {
            Err(Mote2CryptoError::EpochRollback)
        } else {
            Err(Mote2CryptoError::EpochTooFarAhead)
        }
    }

    pub fn open_packet(
        &mut self,
        is_server: bool,
        pkt: &[u8],
        now_us: u64,
    ) -> Result<OpenedV2Packet, Mote2CryptoError> {
        let mut payload =
            Vec::with_capacity(pkt.len().saturating_sub(V2_DATA_HEADER_LEN + AEAD_TAG_LEN));
        let (epoch, pkt_num, compressed) =
            self.open_packet_into(is_server, pkt, now_us, &mut payload)?;
        Ok(OpenedV2Packet {
            epoch,
            pkt_num,
            compressed,
            payload,
        })
    }
}

// ============================================================================
// 5. Hybrid Post-Quantum 3-Message Handshake (`ClientHello2` / `ServerHello2` / `ClientConfirm2`)
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SkHelloMeta {
    pub application: String,
    pub flags: u8,
    pub counter: u32,
}

#[derive(Debug, Clone)]
pub struct ClientHello2 {
    pub cipher_suite: u8,
    pub client_pub: [u8; 32],
    pub expected_server_pub: [u8; 32],
    pub client_x25519_pub: [u8; 32],
    pub mlkem_ek: Vec<u8>,
    pub client_nonce: [u8; 16],
    pub cookie: [u8; 16],
    pub requested_caps: u32,
    pub session_name: String,
    pub cert_bytes: Vec<u8>,
    pub sk_auth: Option<SkHelloMeta>,
    pub signature: [u8; 64],
}

#[allow(clippy::too_many_arguments)]
fn build_ch2_unsigned(
    cipher_suite: u8,
    client_pub: &[u8; 32],
    expected_server_pub: &[u8; 32],
    client_x25519_pub: &[u8; 32],
    mlkem_ek: &[u8],
    client_nonce: &[u8; 16],
    cookie: &[u8; 16],
    requested_caps: u32,
    session_name: &str,
    cert_bytes: &[u8],
) -> Result<Vec<u8>, Mote2CryptoError> {
    let sn = session_name.as_bytes();
    if sn.len() > 64 || cert_bytes.len() > 2048 || mlkem_ek.len() != MLKEM768_EK_LEN {
        return Err(Mote2CryptoError::PacketTooLarge);
    }
    let mut b = Vec::with_capacity(1340 + sn.len() + cert_bytes.len());
    b.push(PROTO_V2);
    b.push(cipher_suite);
    b.extend_from_slice(client_pub);
    b.extend_from_slice(expected_server_pub);
    b.extend_from_slice(client_x25519_pub);
    b.extend_from_slice(mlkem_ek);
    b.extend_from_slice(client_nonce);
    b.extend_from_slice(cookie);
    b.extend_from_slice(&requested_caps.to_le_bytes());
    b.push(sn.len() as u8);
    b.extend_from_slice(sn);
    b.extend_from_slice(&(cert_bytes.len() as u16).to_le_bytes());
    b.extend_from_slice(cert_bytes);
    Ok(b)
}

pub fn client_hello2_signing_input(unsigned_body: &[u8]) -> Vec<u8> {
    let mut m = Vec::with_capacity(8 + unsigned_body.len());
    m.extend_from_slice(b"MOTE2-CH");
    m.extend_from_slice(unsigned_body);
    m
}

/// FIPS 203 Section 7.2 ML-KEM-768 encapsulation key check (type + modulus `< q = 3329`),
/// avoiding redundant `H(ek)` / `A_hat` matrix work before cookie & authorization checks.
#[inline]
fn check_mlkem768_ek_modulus(ek: &[u8]) -> bool {
    if ek.len() != MLKEM768_EK_LEN {
        return false;
    }
    for c in ek[..1152].as_chunks::<3>().0 {
        let d0 = (c[0] as u16) | (((c[1] & 0x0F) as u16) << 8);
        let d1 = ((c[1] >> 4) as u16) | ((c[2] as u16) << 4);
        if d0 >= 3329 || d1 >= 3329 {
            return false;
        }
    }
    true
}

#[inline(never)]
pub fn decode_and_verify_client_hello2(raw: &[u8]) -> Result<ClientHello2, Mote2CryptoError> {
    let min_len = 2 + 32 + 32 + 32 + MLKEM768_EK_LEN + 16 + 16 + 4 + 1 + 2 + 64;
    if raw.len() < min_len || raw.len() > 8192 {
        return Err(Mote2CryptoError::BadPacket);
    }
    let cipher_suite = raw[1];
    if raw[0] != PROTO_V2
        || (cipher_suite != CIPHER_SUITE_MLKEM768_X25519_ED25519
            && cipher_suite != CIPHER_SUITE_MLKEM768_X25519_SK_ED25519)
    {
        return Err(Mote2CryptoError::BadPacket);
    }
    let client_pub: [u8; 32] = raw[2..34].try_into().unwrap();
    let expected_server_pub: [u8; 32] = raw[34..66].try_into().unwrap();
    let client_x25519_pub: [u8; 32] = raw[66..98].try_into().unwrap();
    let ek_slice = &raw[98..98 + MLKEM768_EK_LEN];
    if !check_mlkem768_ek_modulus(ek_slice) {
        return Err(Mote2CryptoError::InvalidMlKemKey);
    }
    let off = 98 + MLKEM768_EK_LEN;
    let client_nonce: [u8; 16] = raw[off..off + 16].try_into().unwrap();
    let cookie: [u8; 16] = raw[off + 16..off + 32].try_into().unwrap();
    let requested_caps = u32::from_le_bytes(raw[off + 32..off + 36].try_into().unwrap());
    let sn_len = raw[off + 36] as usize;
    if sn_len > 64 || off + 37 + sn_len + 2 + 64 > raw.len() {
        return Err(Mote2CryptoError::BadPacket);
    }
    let session_name = core::str::from_utf8(&raw[off + 37..off + 37 + sn_len])
        .map_err(|_| Mote2CryptoError::BadPacket)?
        .to_owned();
    let c_off = off + 37 + sn_len;
    let cert_len = u16::from_le_bytes(raw[c_off..c_off + 2].try_into().unwrap()) as usize;
    let unsigned_end = c_off + 2 + cert_len;
    if cert_len > 2048 || unsigned_end > raw.len() {
        return Err(Mote2CryptoError::BadPacket);
    }

    let (signature, sk_auth) = if cipher_suite == CIPHER_SUITE_MLKEM768_X25519_ED25519 {
        if unsigned_end + 64 != raw.len() {
            return Err(Mote2CryptoError::BadPacket);
        }
        let signature: [u8; 64] = raw[unsigned_end..].try_into().unwrap();
        let sig_ok = if 8 + unsigned_end <= 1600 {
            let mut stack_in = [0u8; 1600];
            stack_in[..8].copy_from_slice(b"MOTE2-CH");
            stack_in[8..8 + unsigned_end].copy_from_slice(&raw[..unsigned_end]);
            verify_ed25519(&client_pub, &stack_in[..8 + unsigned_end], &signature)
        } else {
            let sign_in = client_hello2_signing_input(&raw[..unsigned_end]);
            verify_ed25519(&client_pub, &sign_in, &signature)
        };
        if !sig_ok {
            return Err(Mote2CryptoError::InvalidSignature);
        }
        (signature, None)
    } else {
        if unsigned_end + 1 > raw.len() {
            return Err(Mote2CryptoError::BadPacket);
        }
        let app_len = raw[unsigned_end] as usize;
        let meta_end = unsigned_end + 1 + app_len + 1 + 4;
        if app_len == 0 || meta_end + 64 != raw.len() {
            return Err(Mote2CryptoError::BadPacket);
        }
        let app = core::str::from_utf8(&raw[unsigned_end + 1..unsigned_end + 1 + app_len])
            .map_err(|_| Mote2CryptoError::BadPacket)?;
        if !crate::openssh_compat::is_valid_sk_application(app) {
            return Err(Mote2CryptoError::BadPacket);
        }
        let flags = raw[unsigned_end + 1 + app_len];
        let counter = u32::from_le_bytes(
            raw[unsigned_end + 2 + app_len..meta_end].try_into().unwrap(),
        );
        let signature: [u8; 64] = raw[meta_end..].try_into().unwrap();
        let sign_in = client_hello2_signing_input(&raw[..unsigned_end]);
        let sk_sig = crate::openssh_compat::SkSignature {
            signature,
            flags,
            counter,
        };
        if !crate::openssh_compat::verify_sk_ed25519_signature(
            &client_pub,
            app,
            &sign_in,
            &sk_sig,
            false,
            false,
        ) {
            return Err(Mote2CryptoError::InvalidSignature);
        }
        (
            signature,
            Some(SkHelloMeta {
                application: app.to_owned(),
                flags,
                counter,
            }),
        )
    };
    Ok(ClientHello2 {
        cipher_suite,
        client_pub,
        expected_server_pub,
        client_x25519_pub,
        mlkem_ek: ek_slice.to_vec(),
        client_nonce,
        cookie,
        requested_caps,
        session_name,
        cert_bytes: raw[c_off + 2..unsigned_end].to_vec(),
        sk_auth,
        signature,
    })
}

pub const SH2_UNSIGNED_LEN: usize = 2 + 8 + 32 + 32 + MLKEM768_CT_LEN + 16 + 4;
pub const SH2_SIGN_IN_LEN: usize = 8 + 32 + SH2_UNSIGNED_LEN;

#[derive(Debug, Clone)]
pub struct ServerHello2 {
    pub cid: u64,
    pub server_pub: [u8; 32],
    pub server_x25519_pub: [u8; 32],
    pub mlkem_ct: [u8; MLKEM768_CT_LEN],
    pub server_nonce: [u8; 16],
    pub granted_caps: u32,
    pub signature: [u8; 64],
}

fn build_server_hello2_unsigned(
    server_pub: &[u8; 32],
    ch_bytes: &[u8],
    cid: u64,
    server_x25519_pub: &[u8; 32],
    mlkem_ct: &[u8; MLKEM768_CT_LEN],
    server_nonce: &[u8; 16],
    granted_caps: u32,
) -> (Vec<u8>, [u8; SH2_SIGN_IN_LEN]) {
    let mut body = Vec::with_capacity(SH2_UNSIGNED_LEN + 64);
    body.push(PROTO_V2);
    body.push(CIPHER_SUITE_MLKEM768_X25519_ED25519);
    body.extend_from_slice(&cid.to_le_bytes());
    body.extend_from_slice(server_pub);
    body.extend_from_slice(server_x25519_pub);
    body.extend_from_slice(mlkem_ct);
    body.extend_from_slice(server_nonce);
    body.extend_from_slice(&granted_caps.to_le_bytes());

    let ch_hash: [u8; 32] = Sha256::digest(ch_bytes).into();
    let mut sign_in = [0u8; SH2_SIGN_IN_LEN];
    sign_in[..8].copy_from_slice(b"MOTE2-SH");
    sign_in[8..40].copy_from_slice(&ch_hash);
    sign_in[40..].copy_from_slice(&body);
    (body, sign_in)
}

#[inline(never)]
pub fn encode_server_hello2(
    server_id: &IdentityKey,
    ch_bytes: &[u8],
    cid: u64,
    server_x25519_pub: &[u8; 32],
    mlkem_ct: &[u8; MLKEM768_CT_LEN],
    server_nonce: &[u8; 16],
    granted_caps: u32,
) -> Vec<u8> {
    let (mut body, sign_in) = build_server_hello2_unsigned(
        &server_id.public,
        ch_bytes,
        cid,
        server_x25519_pub,
        mlkem_ct,
        server_nonce,
        granted_caps,
    );
    let sig = server_id.sign(&sign_in);
    body.extend_from_slice(&sig);
    body
}

#[inline(never)]
pub fn encode_server_hello2_with_signer(
    signer: &crate::privsep::HostSigner,
    ch_bytes: &[u8],
    cid: u64,
    server_x25519_pub: &[u8; 32],
    mlkem_ct: &[u8; MLKEM768_CT_LEN],
    server_nonce: &[u8; 16],
    granted_caps: u32,
) -> Result<Vec<u8>, Mote2CryptoError> {
    let server_pub = signer.public();
    let (mut body, sign_in) = build_server_hello2_unsigned(
        &server_pub,
        ch_bytes,
        cid,
        server_x25519_pub,
        mlkem_ct,
        server_nonce,
        granted_caps,
    );
    let sig = signer
        .sign_server_hello2(&sign_in)
        .map_err(|_| Mote2CryptoError::InvalidSignature)?;
    body.extend_from_slice(&sig);
    Ok(body)
}

#[inline(never)]
pub fn decode_and_verify_server_hello2(
    raw: &[u8],
    ch_bytes: &[u8],
    expected_server_pub: &[u8; 32],
) -> Result<ServerHello2, Mote2CryptoError> {
    let exact_len = SH2_UNSIGNED_LEN + 64;
    if raw.len() != exact_len
        || raw[0] != PROTO_V2
        || raw[1] != CIPHER_SUITE_MLKEM768_X25519_ED25519
    {
        return Err(Mote2CryptoError::BadPacket);
    }
    let cid = u64::from_le_bytes(raw[2..10].try_into().unwrap());
    let server_pub: [u8; 32] = raw[10..42].try_into().unwrap();
    if !ct_eq_32(&server_pub, expected_server_pub) {
        return Err(Mote2CryptoError::ServerIdentityMismatch);
    }
    let server_x25519_pub: [u8; 32] = raw[42..74].try_into().unwrap();
    let mlkem_ct: [u8; MLKEM768_CT_LEN] = raw[74..74 + MLKEM768_CT_LEN].try_into().unwrap();
    let off = 74 + MLKEM768_CT_LEN;
    let server_nonce: [u8; 16] = raw[off..off + 16].try_into().unwrap();
    let granted_caps = u32::from_le_bytes(raw[off + 16..off + 20].try_into().unwrap());
    let unsigned_end = off + 20;
    let signature: [u8; 64] = raw[unsigned_end..].try_into().unwrap();

    let ch_hash: [u8; 32] = Sha256::digest(ch_bytes).into();
    let mut sign_in = [0u8; SH2_SIGN_IN_LEN];
    sign_in[..8].copy_from_slice(b"MOTE2-SH");
    sign_in[8..40].copy_from_slice(&ch_hash);
    sign_in[40..].copy_from_slice(&raw[..unsigned_end]);
    if !verify_ed25519(&server_pub, &sign_in, &signature) {
        return Err(Mote2CryptoError::InvalidSignature);
    }
    Ok(ServerHello2 {
        cid,
        server_pub,
        server_x25519_pub,
        mlkem_ct,
        server_nonce,
        granted_caps,
        signature,
    })
}

fn encode_client_confirm2_arr(cid: u64, confirm_mac: &[u8; 32]) -> [u8; 42] {
    let mut b = [0u8; 42];
    b[0] = PROTO_V2;
    b[1] = HS2_MSG_CLIENT_CONFIRM;
    b[2..10].copy_from_slice(&cid.to_le_bytes());
    b[10..42].copy_from_slice(confirm_mac);
    b
}

pub fn encode_client_confirm2(cid: u64, confirm_mac: &[u8; 32]) -> Vec<u8> {
    encode_client_confirm2_arr(cid, confirm_mac).to_vec()
}

pub fn decode_client_confirm2(raw: &[u8]) -> Result<(u64, [u8; 32]), Mote2CryptoError> {
    if raw.len() != 42 || raw[0] != PROTO_V2 || raw[1] != HS2_MSG_CLIENT_CONFIRM {
        return Err(Mote2CryptoError::BadPacket);
    }
    let cid = u64::from_le_bytes(raw[2..10].try_into().unwrap());
    let mac: [u8; 32] = raw[10..42].try_into().unwrap();
    Ok((cid, mac))
}

#[inline(never)]
pub fn mlkem768_encaps_deterministic(
    ek_bytes: &[u8],
    m: &[u8; 32],
) -> Result<([u8; 32], [u8; MLKEM768_CT_LEN]), Mote2CryptoError> {
    let ek = EncapsulationKey::<MlKem768>::new_from_slice(ek_bytes)
        .map_err(|_| Mote2CryptoError::InvalidMlKemKey)?;
    let (ct, mut ss) = ek.encapsulate_deterministic(&(*m).into());
    let mut ss_arr = [0u8; 32];
    ss_arr.copy_from_slice(&ss);
    ss.zeroize();
    let mut ct_arr = [0u8; MLKEM768_CT_LEN];
    ct_arr.copy_from_slice(&ct);
    Ok((ss_arr, ct_arr))
}

pub struct ClientHandshakeV2 {
    x25519_priv: X25519Secret,
    mlkem_dk: DecapsulationKey<MlKem768>,
    pub expected_server_pub: [u8; 32],
    pub ch_bytes: Vec<u8>,
    pub hs_id: u64,
    pub client_nonce: [u8; 16],
    sig_attached: bool,
}

impl ZeroizeOnDrop for ClientHandshakeV2 {}

impl ClientHandshakeV2 {
    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    pub fn start(
        client_id: &IdentityKey,
        expected_server_pub: [u8; 32],
        x25519_seed: [u8; 32],
        mlkem_d: [u8; 32],
        mlkem_z: [u8; 32],
        client_nonce: [u8; 16],
        cookie: [u8; 16],
        requested_caps: u32,
        session_name: &str,
        cert_bytes: &[u8],
    ) -> Result<(Self, Vec<Vec<u8>>), Mote2CryptoError> {
        let (mut hs, sign_in) = Self::prepare_external(
            client_id.public,
            expected_server_pub,
            x25519_seed,
            mlkem_d,
            mlkem_z,
            client_nonce,
            cookie,
            requested_caps,
            session_name,
            cert_bytes,
        )?;
        let sig = client_id.sign(&sign_in);
        let frags = hs.attach_external_sig(&sig)?;
        Ok((hs, frags))
    }

    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    pub fn prepare_external(
        client_pub: [u8; 32],
        expected_server_pub: [u8; 32],
        x25519_seed: [u8; 32],
        mlkem_d: [u8; 32],
        mlkem_z: [u8; 32],
        client_nonce: [u8; 16],
        cookie: [u8; 16],
        requested_caps: u32,
        session_name: &str,
        cert_bytes: &[u8],
    ) -> Result<(Self, Vec<u8>), Mote2CryptoError> {
        Self::prepare_external_with_suite(
            CIPHER_SUITE_MLKEM768_X25519_ED25519,
            client_pub,
            expected_server_pub,
            x25519_seed,
            mlkem_d,
            mlkem_z,
            client_nonce,
            cookie,
            requested_caps,
            session_name,
            cert_bytes,
        )
    }

    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    pub fn prepare_external_sk(
        client_pub: [u8; 32],
        expected_server_pub: [u8; 32],
        x25519_seed: [u8; 32],
        mlkem_d: [u8; 32],
        mlkem_z: [u8; 32],
        client_nonce: [u8; 16],
        cookie: [u8; 16],
        requested_caps: u32,
        session_name: &str,
        cert_bytes: &[u8],
    ) -> Result<(Self, Vec<u8>), Mote2CryptoError> {
        Self::prepare_external_with_suite(
            CIPHER_SUITE_MLKEM768_X25519_SK_ED25519,
            client_pub,
            expected_server_pub,
            x25519_seed,
            mlkem_d,
            mlkem_z,
            client_nonce,
            cookie,
            requested_caps,
            session_name,
            cert_bytes,
        )
    }

    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    fn prepare_external_with_suite(
        cipher_suite: u8,
        client_pub: [u8; 32],
        expected_server_pub: [u8; 32],
        mut x25519_seed: [u8; 32],
        mut mlkem_d: [u8; 32],
        mut mlkem_z: [u8; 32],
        client_nonce: [u8; 16],
        cookie: [u8; 16],
        requested_caps: u32,
        session_name: &str,
        cert_bytes: &[u8],
    ) -> Result<(Self, Vec<u8>), Mote2CryptoError> {
        let x25519_priv = X25519Secret::from(x25519_seed);
        x25519_seed.zeroize();
        let x_pub = *X25519PublicKey::from(&x25519_priv).as_bytes();

        let mut kem_seed = Zeroizing::new([0u8; 64]);
        kem_seed[..32].copy_from_slice(&mlkem_d);
        kem_seed[32..].copy_from_slice(&mlkem_z);
        mlkem_d.zeroize();
        mlkem_z.zeroize();
        let mlkem_dk = DecapsulationKey::<MlKem768>::from_seed((*kem_seed).into());
        drop(kem_seed);
        let ek_bytes = mlkem_dk.encapsulation_key().to_bytes();

        let unsigned = build_ch2_unsigned(
            cipher_suite,
            &client_pub,
            &expected_server_pub,
            &x_pub,
            &ek_bytes,
            &client_nonce,
            &cookie,
            requested_caps,
            session_name,
            cert_bytes,
        )?;
        let sign_in = client_hello2_signing_input(&unsigned);
        let hs_id = u64::from_le_bytes(client_nonce[..8].try_into().unwrap());
        Ok((
            Self {
                x25519_priv,
                mlkem_dk,
                expected_server_pub,
                ch_bytes: unsigned,
                hs_id,
                client_nonce,
                sig_attached: false,
            },
            sign_in,
        ))
    }

    #[inline(never)]
    pub fn attach_external_sig(&mut self, sig: &[u8; 64]) -> Result<Vec<Vec<u8>>, Mote2CryptoError> {
        if self.sig_attached || self.ch_bytes.get(1) != Some(&CIPHER_SUITE_MLKEM768_X25519_ED25519) {
            return Err(Mote2CryptoError::BadPacket);
        }
        self.ch_bytes.extend_from_slice(sig);
        self.sig_attached = true;
        fragment_handshake_msg(HS2_MSG_CLIENT_HELLO, self.hs_id, &self.ch_bytes)
    }

    #[inline(never)]
    pub fn attach_external_sk_sig(
        &mut self,
        application: &str,
        sig: &crate::openssh_compat::SkSignature,
    ) -> Result<Vec<Vec<u8>>, Mote2CryptoError> {
        if self.sig_attached
            || self.ch_bytes.get(1) != Some(&CIPHER_SUITE_MLKEM768_X25519_SK_ED25519)
            || !crate::openssh_compat::is_valid_sk_application(application)
        {
            return Err(Mote2CryptoError::BadPacket);
        }
        let app_b = application.as_bytes();
        self.ch_bytes.push(app_b.len() as u8);
        self.ch_bytes.extend_from_slice(app_b);
        self.ch_bytes.push(sig.flags);
        self.ch_bytes.extend_from_slice(&sig.counter.to_le_bytes());
        self.ch_bytes.extend_from_slice(&sig.signature);
        self.sig_attached = true;
        fragment_handshake_msg(HS2_MSG_CLIENT_HELLO, self.hs_id, &self.ch_bytes)
    }

    #[inline(never)]
    pub fn finish(
        self,
        sh_bytes: &[u8],
        now_us: u64,
    ) -> Result<(SessionKeysV2, u32, Vec<Vec<u8>>), Mote2CryptoError> {
        if !self.sig_attached {
            return Err(Mote2CryptoError::BadPacket);
        }
        let sh = decode_and_verify_server_hello2(sh_bytes, &self.ch_bytes, &self.expected_server_pub)?;
        let x_shared = self
            .x25519_priv
            .diffie_hellman(&X25519PublicKey::from(sh.server_x25519_pub));
        if !x_shared.was_contributory() {
            return Err(Mote2CryptoError::KeyExchangeFailed);
        }
        let x_ss = Zeroizing::new(*x_shared.as_bytes());
        let mut kem_shared = self.mlkem_dk.decapsulate(&sh.mlkem_ct.into());
        let mut kem_ss = Zeroizing::new([0u8; 32]);
        kem_ss.copy_from_slice(&kem_shared);
        kem_shared.zeroize();

        let (keys, confirm_mac) =
            derive_v2_session_keys(&x_ss, &kem_ss, &self.ch_bytes, sh_bytes, sh.cid, now_us)?;
        drop(x_ss);
        drop(kem_ss);
        let cc = encode_client_confirm2_arr(sh.cid, &confirm_mac);
        let frags = fragment_handshake_msg(HS2_MSG_CLIENT_CONFIRM, self.hs_id, &cc)?;
        Ok((keys, sh.granted_caps, frags))
    }
}

// ============================================================================
// 6. Tamper-Evident Hash-Chained Signed Audit Log
// ============================================================================

pub const MAX_AUDIT_ENTRIES: usize = 16_384;

pub(crate) fn truncate_utf8(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

#[derive(Debug, Clone)]
pub struct AuditEntry {
    pub seq: u64,
    pub ts_us: u64,
    pub cid: u64,
    pub actor: String,
    pub event_kind: String,
    pub detail: String,
    pub prev_hash: [u8; 32],
    pub entry_hash: [u8; 32],
    pub sig: [u8; 64],
}

#[derive(Default)]
pub struct AuditLog {
    pub entries: Vec<AuditEntry>,
    pub head_hash: [u8; 32],
}

#[cold]
#[inline(never)]
pub(crate) fn compute_audit_hash(
    prev_hash: &[u8; 32],
    seq: u64,
    ts_us: u64,
    cid: u64,
    actor: &str,
    event_kind: &str,
    detail: &str,
) -> [u8; 32] {
    let a = truncate_utf8(actor, u16::MAX as usize);
    let e = truncate_utf8(event_kind, u16::MAX as usize);
    let d = truncate_utf8(detail, u16::MAX as usize);
    let mut h = Sha256::new();
    h.update(b"MOTE2-AUDIT");
    h.update(prev_hash);
    h.update(seq.to_le_bytes());
    h.update(ts_us.to_le_bytes());
    h.update(cid.to_le_bytes());
    h.update((a.len() as u16).to_le_bytes());
    h.update(a.as_bytes());
    h.update((e.len() as u16).to_le_bytes());
    h.update(e.as_bytes());
    h.update((d.len() as u16).to_le_bytes());
    h.update(d.as_bytes());
    h.finalize().into()
}

impl AuditLog {
    pub const fn new() -> Self {
        Self {
            entries: Vec::new(),
            head_hash: [0u8; 32],
        }
    }

    #[cold]
    #[inline(never)]
    pub fn append(
        &mut self,
        server_id: &IdentityKey,
        ts_us: u64,
        cid: u64,
        actor: &str,
        event_kind: &str,
        detail: &str,
    ) {
        self.append_with_sign_fn(ts_us, cid, actor, event_kind, detail, |h| Ok(server_id.sign(h)));
    }

    #[cold]
    #[inline(never)]
    pub fn append_with_signer(
        &mut self,
        signer: &crate::privsep::HostSigner,
        ts_us: u64,
        cid: u64,
        actor: &str,
        event_kind: &str,
        detail: &str,
    ) {
        self.append_with_sign_fn(ts_us, cid, actor, event_kind, detail, |h| {
            signer.sign_audit_entry(h)
        });
    }

    #[cold]
    #[inline(never)]
    fn append_with_sign_fn<F>(
        &mut self,
        ts_us: u64,
        cid: u64,
        actor: &str,
        event_kind: &str,
        detail: &str,
        sign_fn: F,
    ) where
        F: FnOnce(&[u8; 32]) -> Result<[u8; 64], String>,
    {
        if self.entries.len() >= MAX_AUDIT_ENTRIES {
            return;
        }
        let a = truncate_utf8(actor, u16::MAX as usize);
        let e = truncate_utf8(event_kind, u16::MAX as usize);
        let d = truncate_utf8(detail, u16::MAX as usize);
        let seq = self.entries.len() as u64 + 1;
        let prev = self.head_hash;
        let entry_hash = compute_audit_hash(&prev, seq, ts_us, cid, a, e, d);
        let Ok(sig) = sign_fn(&entry_hash) else {
            return;
        };
        self.head_hash = entry_hash;
        self.entries.push(AuditEntry {
            seq,
            ts_us,
            cid,
            actor: a.to_owned(),
            event_kind: e.to_owned(),
            detail: d.to_owned(),
            prev_hash: prev,
            entry_hash,
            sig,
        });
    }

    #[cold]
    #[inline(never)]
    pub fn verify(&self, server_pub: &[u8; 32]) -> bool {
        let mut expected_prev = [0u8; 32];
        for (i, e) in self.entries.iter().enumerate() {
            if e.seq != (i as u64 + 1)
                || e.actor.len() > u16::MAX as usize
                || e.event_kind.len() > u16::MAX as usize
                || e.detail.len() > u16::MAX as usize
                || !ct_eq_32(&e.prev_hash, &expected_prev)
            {
                return false;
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
            if !ct_eq_32(&h, &e.entry_hash) || !verify_ed25519(server_pub, &h, &e.sig) {
                return false;
            }
            expected_prev = h;
        }
        ct_eq_32(&expected_prev, &self.head_hash)
    }
}
