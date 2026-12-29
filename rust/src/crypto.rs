//! MOTE/1 Cryptography: 3-message mutual Ed25519 + X25519 + HKDF-SHA256 handshake,
//! non-Copy zeroizing SessionKeys with cached AEAD ciphers, ChaCha20-Poly1305 AEAD,
//! and 64-slot anti-replay window.
//! 100% wire-compatible with Blood MOTE/1 (`src/crypto.blood`).

use chacha20poly1305::aead::{AeadInPlace, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Nonce, Tag};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use hkdf::Hkdf;
use sha2::Sha256;
use subtle::ConstantTimeEq;
use x25519_dalek::{PublicKey as X25519Public, StaticSecret as X25519Secret};
use zeroize::{Zeroize, ZeroizeOnDrop};

pub const PROTO_VERSION: u8 = 1;
pub const CIPHER_SUITE_CHACHA20_X25519_ED25519: u8 = 1;

pub const PKT_CLIENT_HELLO: u8 = 0x01;
pub const PKT_SERVER_HELLO: u8 = 0x02;
pub const PKT_DATA: u8 = 0x03;
pub const PKT_CLIENT_CONFIRM: u8 = 0x04;

pub const CLIENT_HELLO_LEN: usize = 179;
pub const SERVER_HELLO_LEN: usize = 155;
pub const CLIENT_CONFIRM_LEN: usize = 42;

pub const FLAG_DIR_S2C: u8 = 0x01;
pub const FLAG_COMPRESSED: u8 = 0x02;
pub const ALLOWED_DATA_FLAGS: u8 = FLAG_DIR_S2C | FLAG_COMPRESSED;

pub const DATA_HEADER_LEN: usize = 18;
pub const AEAD_TAG_LEN: usize = 16;
pub const MAX_UDP_PACKET: usize = 1200;
pub const MAX_WIRE_PAYLOAD: usize = MAX_UDP_PACKET - DATA_HEADER_LEN - AEAD_TAG_LEN;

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
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientHello {
    pub version: u8,
    pub suite: u8,
    pub ephem_pub: [u8; 32],
    pub identity_pub: [u8; 32],
    pub expected_server_pub: [u8; 32],
    pub nonce: [u8; 16],
    pub signature: [u8; 64],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerHello {
    pub version: u8,
    pub suite: u8,
    pub cid: u64,
    pub ephem_pub: [u8; 32],
    pub identity_pub: [u8; 32],
    pub nonce: [u8; 16],
    pub signature: [u8; 64],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClientConfirm {
    pub version: u8,
    pub cid: u64,
    pub confirm_tag: [u8; 32],
}

/// Non-Copy, automatically zeroizing session keys with pre-initialized AEAD ciphers.
/// `ChaCha20Poly1305` implements `Drop` + `ZeroizeOnDrop` (zeroizing its internal key),
/// and `SessionKeys::drop` zeroizes `confirm_tag`.
pub struct SessionKeys {
    pub cid: u64,
    send_cipher: ChaCha20Poly1305,
    recv_cipher: ChaCha20Poly1305,
    confirm_tag: [u8; 32],
    pub is_server: bool,
    send_pkt_num: u64,
    replay: ReplayWindow,
}

impl Drop for SessionKeys {
    fn drop(&mut self) {
        self.confirm_tag.zeroize();
    }
}

impl ZeroizeOnDrop for SessionKeys {}

impl SessionKeys {
    #[inline]
    pub const fn last_send_pkt_num(&self) -> u64 {
        self.send_pkt_num
    }

    #[inline]
    pub const fn confirm_tag_bytes(&self) -> [u8; 32] {
        self.confirm_tag
    }

    #[inline]
    pub fn verify_confirm_tag(&self, peer_tag: &[u8; 32]) -> bool {
        ct_eq_32(&self.confirm_tag, peer_tag)
    }

    /// Seals a plaintext payload strictly `<= MAX_WIRE_PAYLOAD` into an authenticated MOTE/1 packet.
    #[inline]
    pub fn seal_packet(
        &mut self,
        compressed: bool,
        payload: &[u8],
        out: &mut Vec<u8>,
    ) -> Result<u64, CryptoError> {
        if payload.len() > MAX_WIRE_PAYLOAD {
            return Err(CryptoError::PacketTooLarge);
        }
        if self.send_pkt_num == u64::MAX {
            return Err(CryptoError::NonceExhausted);
        }
        self.send_pkt_num += 1;
        let pkt_num = self.send_pkt_num;
        let dir_byte: u8 = if self.is_server { FLAG_DIR_S2C } else { 0 };
        let flags: u8 = dir_byte | if compressed { FLAG_COMPRESSED } else { 0 };

        let mut hdr = [0u8; DATA_HEADER_LEN];
        hdr[0] = PKT_DATA;
        hdr[1] = flags;
        hdr[2..10].copy_from_slice(&self.cid.to_le_bytes());
        hdr[10..18].copy_from_slice(&pkt_num.to_le_bytes());

        let nonce_bytes = make_aead_nonce(dir_byte, pkt_num);

        let start_len = out.len();
        out.reserve(DATA_HEADER_LEN + payload.len() + AEAD_TAG_LEN);
        out.extend_from_slice(&hdr);
        out.extend_from_slice(payload);
        let tag = self
            .send_cipher
            .encrypt_in_place_detached(
                Nonce::from_slice(&nonce_bytes),
                &hdr,
                &mut out[start_len + DATA_HEADER_LEN..],
            )
            .map_err(|_| CryptoError::AuthFailed)?;
        out.extend_from_slice(tag.as_slice());
        Ok(pkt_num)
    }

    /// Zero-allocation packet authentication & decryption into `plain_out`.
    /// Updates anti-replay state ONLY after AEAD passes. Returns `(cid, pkt_num, compressed)`.
    #[inline]
    pub fn open_packet_into(
        &mut self,
        pkt: &[u8],
        plain_out: &mut Vec<u8>,
    ) -> Result<(u64, u64, bool), CryptoError> {
        if pkt.len() < DATA_HEADER_LEN + AEAD_TAG_LEN
            || pkt.len() > MAX_UDP_PACKET
            || pkt[0] != PKT_DATA
        {
            return Err(CryptoError::BadPacket);
        }
        let flags = pkt[1];
        if (flags & !ALLOWED_DATA_FLAGS) != 0 {
            return Err(CryptoError::BadPacket);
        }
        let pkt_is_s2c = (flags & FLAG_DIR_S2C) != 0;
        if self.is_server == pkt_is_s2c {
            return Err(CryptoError::DirectionMismatch);
        }
        let cid = u64::from_le_bytes(pkt[2..10].try_into().map_err(|_| CryptoError::BadPacket)?);
        if cid != self.cid {
            return Err(CryptoError::CidMismatch);
        }
        let pkt_num =
            u64::from_le_bytes(pkt[10..18].try_into().map_err(|_| CryptoError::BadPacket)?);
        if !self.replay.would_accept(pkt_num) {
            return Err(CryptoError::ReplayDetected);
        }
        let dir_byte: u8 = if pkt_is_s2c { FLAG_DIR_S2C } else { 0 };
        let nonce_bytes = make_aead_nonce(dir_byte, pkt_num);
        let aad = &pkt[..DATA_HEADER_LEN];
        let ct_end = pkt.len() - AEAD_TAG_LEN;
        let tag = Tag::from_slice(&pkt[ct_end..]);

        plain_out.clear();
        plain_out.extend_from_slice(&pkt[DATA_HEADER_LEN..ct_end]);

        if self
            .recv_cipher
            .decrypt_in_place_detached(Nonce::from_slice(&nonce_bytes), aad, plain_out, tag)
            .is_err()
        {
            plain_out.clear();
            return Err(CryptoError::AuthFailed);
        }

        self.replay.accept(pkt_num)?;
        Ok((cid, pkt_num, (flags & FLAG_COMPRESSED) != 0))
    }

    /// Authenticates AEAD and anti-replay window (updating replay state ONLY after AEAD passes).
    pub fn open_packet(&mut self, pkt: &[u8]) -> Result<OpenedPacket, CryptoError> {
        let mut payload = Vec::with_capacity(pkt.len().saturating_sub(DATA_HEADER_LEN + AEAD_TAG_LEN));
        let (cid, pkt_num, compressed) = self.open_packet_into(pkt, &mut payload)?;
        Ok(OpenedPacket {
            cid,
            pkt_num,
            compressed,
            payload,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenedPacket {
    pub cid: u64,
    pub pkt_num: u64,
    pub compressed: bool,
    pub payload: Vec<u8>,
}

#[inline(always)]
fn make_aead_nonce(dir_byte: u8, pkt_num: u64) -> [u8; 12] {
    let mut n = [0u8; 12];
    n[0] = dir_byte;
    n[4..12].copy_from_slice(&pkt_num.to_le_bytes());
    n
}

fn client_hello_transcript(
    version: u8,
    suite: u8,
    ephem_pub: &[u8; 32],
    identity_pub: &[u8; 32],
    expected_server_pub: &[u8; 32],
    nonce: &[u8; 16],
) -> [u8; 122] {
    let mut b = [0u8; 122];
    b[0..8].copy_from_slice(b"mote1-ch");
    b[8] = version;
    b[9] = suite;
    b[10..42].copy_from_slice(ephem_pub);
    b[42..74].copy_from_slice(identity_pub);
    b[74..106].copy_from_slice(expected_server_pub);
    b[106..122].copy_from_slice(nonce);
    b
}

/// Canonical transcript hash matching Blood `compute_handshake_transcript_hash` byte-for-byte.
pub fn compute_handshake_transcript_hash(
    version: u8,
    suite: u8,
    cid: u64,
    client_id_pub: &[u8; 32],
    server_id_pub: &[u8; 32],
    client_ephem_pub: &[u8; 32],
    server_ephem_pub: &[u8; 32],
    client_nonce: &[u8; 16],
    server_nonce: &[u8; 16],
) -> [u8; 32] {
    let mut tr = [0u8; 178];
    tr[0..8].copy_from_slice(b"mote1-tr");
    tr[8] = version;
    tr[9] = suite;
    tr[10..18].copy_from_slice(&cid.to_le_bytes());
    tr[18..50].copy_from_slice(client_id_pub);
    tr[50..82].copy_from_slice(server_id_pub);
    tr[82..114].copy_from_slice(client_ephem_pub);
    tr[114..146].copy_from_slice(server_ephem_pub);
    tr[146..162].copy_from_slice(client_nonce);
    tr[162..178].copy_from_slice(server_nonce);
    let (prk, _) = Hkdf::<Sha256>::extract(Some(b"mote1-th"), &tr);
    let mut out = [0u8; 32];
    out.copy_from_slice(prk.as_slice());
    out
}

fn server_hello_sig_input(transcript_hash: &[u8; 32]) -> [u8; 40] {
    let mut b = [0u8; 40];
    b[0..8].copy_from_slice(b"mote1-sh");
    b[8..40].copy_from_slice(transcript_hash);
    b
}

pub fn x25519_public_from_bytes(sk: &[u8; 32]) -> [u8; 32] {
    let secret = X25519Secret::from(*sk);
    X25519Public::from(&secret).to_bytes()
}

pub fn build_client_hello(
    client_id: &IdentityKey,
    expected_server_pub: [u8; 32],
    ephem_sk: &[u8; 32],
    nonce: [u8; 16],
) -> ClientHello {
    let ephem_pub = x25519_public_from_bytes(ephem_sk);
    let tr = client_hello_transcript(
        PROTO_VERSION,
        CIPHER_SUITE_CHACHA20_X25519_ED25519,
        &ephem_pub,
        &client_id.public,
        &expected_server_pub,
        &nonce,
    );
    let signature = client_id.sign(&tr);
    ClientHello {
        version: PROTO_VERSION,
        suite: CIPHER_SUITE_CHACHA20_X25519_ED25519,
        ephem_pub,
        identity_pub: client_id.public,
        expected_server_pub,
        nonce,
        signature,
    }
}

pub fn encode_client_hello(ch: &ClientHello, out: &mut Vec<u8>) {
    out.reserve(CLIENT_HELLO_LEN);
    out.push(PKT_CLIENT_HELLO);
    out.push(ch.version);
    out.push(ch.suite);
    out.extend_from_slice(&ch.ephem_pub);
    out.extend_from_slice(&ch.identity_pub);
    out.extend_from_slice(&ch.expected_server_pub);
    out.extend_from_slice(&ch.nonce);
    out.extend_from_slice(&ch.signature);
}

pub fn decode_client_hello(
    pkt: &[u8],
    server_identity_pub: &[u8; 32],
    authorized_clients: &[[u8; 32]],
) -> Result<ClientHello, CryptoError> {
    if pkt.len() != CLIENT_HELLO_LEN || pkt[0] != PKT_CLIENT_HELLO {
        return Err(CryptoError::BadPacket);
    }
    let ver = pkt[1];
    if ver != PROTO_VERSION {
        return Err(CryptoError::UnsupportedVersion(ver));
    }
    let suite = pkt[2];
    if suite != CIPHER_SUITE_CHACHA20_X25519_ED25519 {
        return Err(CryptoError::UnsupportedSuite(suite));
    }
    let ephem_pub: [u8; 32] = pkt[3..35].try_into().map_err(|_| CryptoError::BadPacket)?;
    let identity_pub: [u8; 32] = pkt[35..67].try_into().map_err(|_| CryptoError::BadPacket)?;
    let expected_server_pub: [u8; 32] =
        pkt[67..99].try_into().map_err(|_| CryptoError::BadPacket)?;
    let nonce: [u8; 16] = pkt[99..115].try_into().map_err(|_| CryptoError::BadPacket)?;
    let signature: [u8; 64] = pkt[115..179]
        .try_into()
        .map_err(|_| CryptoError::BadPacket)?;

    if !ct_eq_32(&expected_server_pub, server_identity_pub) {
        return Err(CryptoError::ServerIdentityMismatch);
    }
    if !authorized_clients.iter().any(|k| ct_eq_32(k, &identity_pub)) {
        return Err(CryptoError::UnauthorizedPeer);
    }
    let tr = client_hello_transcript(
        ver,
        suite,
        &ephem_pub,
        &identity_pub,
        &expected_server_pub,
        &nonce,
    );
    let vk = VerifyingKey::from_bytes(&identity_pub).map_err(|_| CryptoError::InvalidSignature)?;
    let sig = Signature::from_bytes(&signature);
    vk.verify(&tr, &sig)
        .map_err(|_| CryptoError::InvalidSignature)?;

    Ok(ClientHello {
        version: ver,
        suite,
        ephem_pub,
        identity_pub,
        expected_server_pub,
        nonce,
        signature,
    })
}

pub fn build_server_hello_with_hash(
    server_id: &IdentityKey,
    cid: u64,
    client_hello: &ClientHello,
    server_ephem_sk: &[u8; 32],
    server_nonce: [u8; 16],
) -> (ServerHello, [u8; 32]) {
    let ephem_pub = x25519_public_from_bytes(server_ephem_sk);
    let th = compute_handshake_transcript_hash(
        PROTO_VERSION,
        CIPHER_SUITE_CHACHA20_X25519_ED25519,
        cid,
        &client_hello.identity_pub,
        &server_id.public,
        &client_hello.ephem_pub,
        &ephem_pub,
        &client_hello.nonce,
        &server_nonce,
    );
    let sig_in = server_hello_sig_input(&th);
    let signature = server_id.sign(&sig_in);
    (
        ServerHello {
            version: PROTO_VERSION,
            suite: CIPHER_SUITE_CHACHA20_X25519_ED25519,
            cid,
            ephem_pub,
            identity_pub: server_id.public,
            nonce: server_nonce,
            signature,
        },
        th,
    )
}

pub fn build_server_hello(
    server_id: &IdentityKey,
    cid: u64,
    client_hello: &ClientHello,
    server_ephem_sk: &[u8; 32],
    server_nonce: [u8; 16],
) -> ServerHello {
    build_server_hello_with_hash(server_id, cid, client_hello, server_ephem_sk, server_nonce).0
}

pub fn encode_server_hello(sh: &ServerHello, out: &mut Vec<u8>) {
    out.reserve(SERVER_HELLO_LEN);
    out.push(PKT_SERVER_HELLO);
    out.push(sh.version);
    out.push(sh.suite);
    out.extend_from_slice(&sh.cid.to_le_bytes());
    out.extend_from_slice(&sh.ephem_pub);
    out.extend_from_slice(&sh.identity_pub);
    out.extend_from_slice(&sh.nonce);
    out.extend_from_slice(&sh.signature);
}

pub fn decode_server_hello_with_hash(
    pkt: &[u8],
    client_hello: &ClientHello,
    expected_server_pub: &[u8; 32],
) -> Result<(ServerHello, [u8; 32]), CryptoError> {
    if pkt.len() != SERVER_HELLO_LEN || pkt[0] != PKT_SERVER_HELLO {
        return Err(CryptoError::BadPacket);
    }
    let ver = pkt[1];
    if ver != PROTO_VERSION {
        return Err(CryptoError::UnsupportedVersion(ver));
    }
    let suite = pkt[2];
    if suite != CIPHER_SUITE_CHACHA20_X25519_ED25519 {
        return Err(CryptoError::UnsupportedSuite(suite));
    }
    let cid = u64::from_le_bytes(pkt[3..11].try_into().map_err(|_| CryptoError::BadPacket)?);
    let ephem_pub: [u8; 32] = pkt[11..43].try_into().map_err(|_| CryptoError::BadPacket)?;
    let identity_pub: [u8; 32] = pkt[43..75].try_into().map_err(|_| CryptoError::BadPacket)?;
    let nonce: [u8; 16] = pkt[75..91].try_into().map_err(|_| CryptoError::BadPacket)?;
    let signature: [u8; 64] = pkt[91..155]
        .try_into()
        .map_err(|_| CryptoError::BadPacket)?;

    if !ct_eq_32(&identity_pub, expected_server_pub) {
        return Err(CryptoError::ServerIdentityMismatch);
    }
    let th = compute_handshake_transcript_hash(
        ver,
        suite,
        cid,
        &client_hello.identity_pub,
        &identity_pub,
        &client_hello.ephem_pub,
        &ephem_pub,
        &client_hello.nonce,
        &nonce,
    );
    let sig_in = server_hello_sig_input(&th);
    let vk = VerifyingKey::from_bytes(&identity_pub).map_err(|_| CryptoError::InvalidSignature)?;
    let sig = Signature::from_bytes(&signature);
    vk.verify(&sig_in, &sig)
        .map_err(|_| CryptoError::InvalidSignature)?;

    Ok((
        ServerHello {
            version: ver,
            suite,
            cid,
            ephem_pub,
            identity_pub,
            nonce,
            signature,
        },
        th,
    ))
}

pub fn decode_server_hello(
    pkt: &[u8],
    client_hello: &ClientHello,
    expected_server_pub: &[u8; 32],
) -> Result<ServerHello, CryptoError> {
    decode_server_hello_with_hash(pkt, client_hello, expected_server_pub).map(|(sh, _)| sh)
}

pub fn encode_client_confirm(cc: &ClientConfirm, out: &mut Vec<u8>) {
    out.reserve(CLIENT_CONFIRM_LEN);
    out.push(PKT_CLIENT_CONFIRM);
    out.push(cc.version);
    out.extend_from_slice(&cc.cid.to_le_bytes());
    out.extend_from_slice(&cc.confirm_tag);
}

pub fn decode_client_confirm(pkt: &[u8]) -> Result<ClientConfirm, CryptoError> {
    if pkt.len() != CLIENT_CONFIRM_LEN || pkt[0] != PKT_CLIENT_CONFIRM {
        return Err(CryptoError::BadPacket);
    }
    let ver = pkt[1];
    if ver != PROTO_VERSION {
        return Err(CryptoError::UnsupportedVersion(ver));
    }
    let cid = u64::from_le_bytes(pkt[2..10].try_into().map_err(|_| CryptoError::BadPacket)?);
    let confirm_tag: [u8; 32] = pkt[10..42]
        .try_into()
        .map_err(|_| CryptoError::BadPacket)?;
    Ok(ClientConfirm {
        version: ver,
        cid,
        confirm_tag,
    })
}

pub fn derive_session_keys(
    cid: u64,
    mut my_ephem_sk: [u8; 32],
    peer_ephem_pub: &[u8; 32],
    transcript_hash: &[u8; 32],
    is_server: bool,
) -> Result<SessionKeys, CryptoError> {
    let secret = X25519Secret::from(my_ephem_sk);
    my_ephem_sk.zeroize();
    let shared = secret.diffie_hellman(&X25519Public::from(*peer_ephem_pub));
    if !shared.was_contributory() {
        return Err(CryptoError::KeyExchangeFailed);
    }
    let hk = Hkdf::<Sha256>::new(Some(transcript_hash), shared.as_bytes());

    let mut info_c2s = [0u8; 41];
    info_c2s[0..9].copy_from_slice(b"mote1-c2s");
    info_c2s[9..41].copy_from_slice(transcript_hash);

    let mut info_s2c = [0u8; 41];
    info_s2c[0..9].copy_from_slice(b"mote1-s2c");
    info_s2c[9..41].copy_from_slice(transcript_hash);

    let mut info_cfm = [0u8; 45];
    info_cfm[0..13].copy_from_slice(b"mote1-confirm");
    info_cfm[13..45].copy_from_slice(transcript_hash);

    let mut c2s_key = [0u8; 32];
    let mut s2c_key = [0u8; 32];
    let mut confirm_tag = [0u8; 32];
    hk.expand(&info_c2s, &mut c2s_key)
        .map_err(|_| CryptoError::KeyDerivationFailed)?;
    hk.expand(&info_s2c, &mut s2c_key)
        .map_err(|_| CryptoError::KeyDerivationFailed)?;
    hk.expand(&info_cfm, &mut confirm_tag)
        .map_err(|_| CryptoError::KeyDerivationFailed)?;

    let (send_cipher, recv_cipher) = if is_server {
        (
            ChaCha20Poly1305::new((&s2c_key).into()),
            ChaCha20Poly1305::new((&c2s_key).into()),
        )
    } else {
        (
            ChaCha20Poly1305::new((&c2s_key).into()),
            ChaCha20Poly1305::new((&s2c_key).into()),
        )
    };
    c2s_key.zeroize();
    s2c_key.zeroize();

    Ok(SessionKeys {
        cid,
        send_cipher,
        recv_cipher,
        confirm_tag,
        is_server,
        send_pkt_num: 0,
        replay: ReplayWindow::new(),
    })
}
