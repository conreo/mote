//! Shared Mote Cryptographic Primitives:
//! - Non-Copy zeroizing Ed25519 `IdentityKey`
//! - 64-slot RFC 6479 / WireGuard `ReplayWindow`
//! - Constant-time equality & OS CSPRNG helper
//! - Shared UDP MTU & packet flag constants

use ed25519_dalek::{Signer, SigningKey};
use subtle::ConstantTimeEq;
use zeroize::Zeroize;

pub const FLAG_DIR_S2C: u8 = 0x01;
pub const FLAG_COMPRESSED: u8 = 0x02;
pub const ALLOWED_DATA_FLAGS: u8 = FLAG_DIR_S2C | FLAG_COMPRESSED;

pub const AEAD_TAG_LEN: usize = 16;
pub const MAX_UDP_PACKET: usize = 1200;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CryptoError {
    BadPacket,
    UnsupportedVersion(u8),
    UnsupportedSuite(u8),
    InvalidSignature,
    UnauthorizedPeer,
    ServerIdentityMismatch,
    InvalidConfirmation,
    HandshakeReplay,
    KeyExchangeFailed,
    KeyDerivationFailed,
    AuthFailed,
    ReplayDetected,
    NonceExhausted,
    CidMismatch,
    DirectionMismatch,
    PacketTooLarge,
    RandomFailed,
}

impl core::fmt::Display for CryptoError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let msg = match self {
            Self::BadPacket => "bad packet",
            Self::UnsupportedVersion(_) => "unsupported version",
            Self::UnsupportedSuite(_) => "unsupported suite",
            Self::InvalidSignature => "invalid signature",
            Self::UnauthorizedPeer => "unauthorized peer",
            Self::ServerIdentityMismatch => "server identity mismatch",
            Self::InvalidConfirmation => "invalid confirmation",
            Self::HandshakeReplay => "handshake replay",
            Self::KeyExchangeFailed => "key exchange failed",
            Self::KeyDerivationFailed => "key derivation failed",
            Self::AuthFailed => "auth failed",
            Self::ReplayDetected => "replay detected",
            Self::NonceExhausted => "nonce exhausted",
            Self::CidMismatch => "cid mismatch",
            Self::DirectionMismatch => "direction mismatch",
            Self::PacketTooLarge => "packet too large",
            Self::RandomFailed => "random failed",
        };
        f.write_str(msg)
    }
}

impl std::error::Error for CryptoError {}

/// 64-slot RFC 6479 / WireGuard anti-replay sliding window.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ReplayWindow {
    pub max_seen: u64,
    pub bitmap: u64,
}

impl ReplayWindow {
    #[inline]
    pub const fn new() -> Self {
        Self {
            max_seen: 0,
            bitmap: 0,
        }
    }

    #[inline(always)]
    pub const fn would_accept(&self, pkt_num: u64) -> bool {
        if pkt_num == 0 {
            return false;
        }
        if pkt_num > self.max_seen {
            return true;
        }
        let delta = self.max_seen - pkt_num;
        if delta >= 64 {
            return false;
        }
        ((self.bitmap >> delta) & 1) == 0
    }

    #[inline(always)]
    pub fn accept(&mut self, pkt_num: u64) -> Result<(), CryptoError> {
        if pkt_num == 0 {
            return Err(CryptoError::ReplayDetected);
        }
        if pkt_num > self.max_seen {
            let shift = pkt_num - self.max_seen;
            if shift >= 64 {
                self.bitmap = 1;
            } else {
                self.bitmap = (self.bitmap << shift) | 1;
            }
            self.max_seen = pkt_num;
            return Ok(());
        }
        let delta = self.max_seen - pkt_num;
        if delta >= 64 {
            return Err(CryptoError::ReplayDetected);
        }
        let mask = 1u64 << delta;
        if (self.bitmap & mask) != 0 {
            return Err(CryptoError::ReplayDetected);
        }
        self.bitmap |= mask;
        Ok(())
    }
}

#[inline]
pub fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    a.ct_eq(b).into()
}

pub fn random_bytes<const N: usize>() -> Result<[u8; N], CryptoError> {
    let mut out = [0u8; N];
    getrandom::getrandom(&mut out).map_err(|_| CryptoError::RandomFailed)?;
    Ok(out)
}

/// Non-Copy, automatically zeroizing Ed25519 identity key (`SigningKey` implements `ZeroizeOnDrop`).
pub struct IdentityKey {
    signing: SigningKey,
    pub public: [u8; 32],
}

impl IdentityKey {
    pub fn from_seed(mut seed: [u8; 32]) -> Self {
        let signing = SigningKey::from_bytes(&seed);
        seed.zeroize();
        let public = signing.verifying_key().to_bytes();
        Self { signing, public }
    }

    pub fn generate() -> Result<Self, CryptoError> {
        let seed = random_bytes::<32>()?;
        Ok(Self::from_seed(seed))
    }

    pub fn sign(&self, message: &[u8]) -> [u8; 64] {
        self.signing.sign(message).to_bytes()
    }

    pub fn seed_bytes(&self) -> zeroize::Zeroizing<[u8; 32]> {
        zeroize::Zeroizing::new(self.signing.to_bytes())
    }
}
