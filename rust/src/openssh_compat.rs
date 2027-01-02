//! Hardened OpenSSH Retro-Compatibility Layer (Modern Ed25519 Only, Zero Legacy Footguns).
//! Matches Blood `src/openssh_compat.blood` semantics (R10, R16, R17, R18, R19, R20, R22).

use aes::Aes256Enc;
use ctr::cipher::{BlockEncrypt, KeyInit};
use sha2::{Digest, Sha256};
use std::io::Write;
use std::net::{SocketAddr, ToSocketAddrs};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

use crate::crypto::IdentityKey;
use crate::mote2_crypto::{ct_eq_32, verify_ed25519};
use crate::varint::hex_decode_32;

const MAX_OPENSSH_PRIV_PEM_LEN: usize = 16_384;
const MAX_BCRYPT_ROUNDS: u32 = 4_096;

/// OpenSSH `PROTOCOL.u2f` hardware-backed FIDO2 / YubiKey Ed25519 key type.
pub const SK_ED25519_ALGO: &str = "sk-ssh-ed25519@openssh.com";
/// FIDO2 authenticator flag bit 0: User Presence (physical touch).
pub const SK_FLAG_USER_PRESENCE: u8 = 0x01;
/// FIDO2 authenticator flag bit 2: User Verification (PIN / biometric).
pub const SK_FLAG_USER_VERIFIED: u8 = 0x04;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SkEd25519PubKey {
    pub pub_key: [u8; 32],
    pub application: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SkAuthorizedKey {
    pub pub_key: [u8; 32],
    pub application: String,
    pub require_up: bool,
    pub require_uv: bool,
}

/// Optional server-side OS account binding parsed from `user=<name>` in `authorized_keys`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyUserBinding {
    pub pub_key: [u8; 32],
    /// `None` for `ssh-ed25519`, `Some(application)` for `sk-ssh-ed25519@openssh.com`.
    pub sk_application: Option<String>,
    pub target_user: String,
}

const MAX_PERMITOPEN_RULES_PER_KEY: usize = 64;

/// A single `permitopen="host:port"` allowlist rule parsed from `authorized_keys`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PermitOpenRule {
    /// Canonical lowercased hostname, IPv4/IPv6 literal (without brackets), or `"*"`.
    pub host: String,
    /// `None` matches any port (`*`), `Some(port)` matches exact port `1..=65535`.
    pub port: Option<u16>,
}

impl PermitOpenRule {
    /// Returns `true` iff `(target_host, target_port)` satisfies this `permitopen` rule.
    pub fn matches(&self, target_host: &str, target_port: u16) -> bool {
        if let Some(p) = self.port {
            if p != target_port {
                return false;
            }
        }
        if self.host == "*" {
            return true;
        }
        let th = target_host
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(target_host);
        if th.is_empty() {
            return false;
        }
        if let (Ok(rule_ip), Ok(target_ip)) = (
            self.host.parse::<std::net::IpAddr>(),
            th.parse::<std::net::IpAddr>(),
        ) {
            return rule_ip == target_ip;
        }
        self.host.eq_ignore_ascii_case(th)
    }
}

/// Strictly parse an OpenSSH-style `permitopen` target spec:
/// `127.0.0.1:5432`, `[::1]:6379`, `db.internal:5432`, `127.0.0.1:*`, `*:443`, `*:*`.
/// Rejects malformed specs (missing port, port 0, unbracketed IPv6, partial host wildcards) fail-closed.
#[cold]
#[inline(never)]
pub fn parse_permitopen_spec(spec: &str) -> Result<PermitOpenRule, OpenSshError> {
    if spec.is_empty() || spec.len() > 264 {
        return Err(OpenSshError::UnsupportedAuthorizedKeyOption);
    }
    let (host_canon, port_str) = if let Some(after_open) = spec.strip_prefix('[') {
        let (ip_str, rest) = after_open
            .split_once(']')
            .ok_or(OpenSshError::UnsupportedAuthorizedKeyOption)?;
        let port_str = rest
            .strip_prefix(':')
            .ok_or(OpenSshError::UnsupportedAuthorizedKeyOption)?;
        let v6: std::net::Ipv6Addr = ip_str
            .parse()
            .map_err(|_| OpenSshError::UnsupportedAuthorizedKeyOption)?;
        (v6.to_string(), port_str)
    } else {
        let (host_raw, port_str) = spec
            .rsplit_once(':')
            .ok_or(OpenSshError::UnsupportedAuthorizedKeyOption)?;
        // Reject unbracketed IPv6 or extra colons.
        if host_raw.contains(':') || host_raw.is_empty() {
            return Err(OpenSshError::UnsupportedAuthorizedKeyOption);
        }
        if host_raw == "*" {
            ("*".to_owned(), port_str)
        } else {
            if host_raw.len() > 253
                || host_raw.starts_with('.')
                || host_raw.ends_with('.')
                || host_raw.starts_with('-')
                || host_raw.ends_with('-')
                || host_raw.contains("..")
                || !host_raw
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
            {
                return Err(OpenSshError::UnsupportedAuthorizedKeyOption);
            }
            (host_raw.to_ascii_lowercase(), port_str)
        }
    };

    let port = if port_str == "*" {
        None
    } else {
        if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
            return Err(OpenSshError::UnsupportedAuthorizedKeyOption);
        }
        let p = port_str
            .parse::<u16>()
            .map_err(|_| OpenSshError::UnsupportedAuthorizedKeyOption)?;
        if p == 0 {
            return Err(OpenSshError::UnsupportedAuthorizedKeyOption);
        }
        Some(p)
    };

    Ok(PermitOpenRule {
        host: host_canon,
        port,
    })
}

/// Per-key authorization restrictions parsed from OpenSSH-style `authorized_keys` options.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KeyPolicy {
    /// Allowed `(host, port)` forward targets (`permitopen="host:port"`). Empty = unrestricted.
    pub permit_open: Vec<PermitOpenRule>,
    /// `no-port-forwarding`: strips `CAP_PORT_FWD`.
    pub no_port_forwarding: bool,
    /// `no-pty`: strips `CAP_PTY`.
    pub no_pty: bool,
    /// `no-bulk-cp`: strips `CAP_BULK_CP`.
    pub no_bulk_cp: bool,
    /// `no-agent-forwarding` (and `restrict`): denies `CHAN_KIND_AGENT_FWD`.
    pub no_agent_forwarding: bool,
    /// `command="prefix"`: restricts `exec` via direct non-shell `execvp` argv prefix enforcement
    /// and strips `CAP_PTY | CAP_BULK_CP`.
    pub command: Option<String>,
}

impl KeyPolicy {
    pub fn is_empty(&self) -> bool {
        self.permit_open.is_empty()
            && !self.no_port_forwarding
            && !self.no_pty
            && !self.no_bulk_cp
            && !self.no_agent_forwarding
            && self.command.is_none()
    }

    /// Bitmask of `CAP_*` capabilities stripped by this key's policy options.
    pub fn cap_deny_mask(&self) -> u32 {
        let mut deny = 0u32;
        if self.no_pty || self.command.is_some() {
            deny |= crate::mote2_crypto::CAP_PTY;
        }
        if self.no_port_forwarding {
            deny |= crate::mote2_crypto::CAP_PORT_FWD;
        }
        if self.no_bulk_cp || self.command.is_some() {
            deny |= crate::mote2_crypto::CAP_BULK_CP;
        }
        deny
    }

    /// Returns `true` iff `(target_host, target_port)` is allowed by `permitopen` rules.
    /// If no `permitopen` rules are configured, returns `true`.
    pub fn allows_forward_target(&self, target_host: &str, target_port: u16) -> bool {
        if self.permit_open.is_empty() {
            return true;
        }
        self.permit_open
            .iter()
            .any(|r| r.matches(target_host, target_port))
    }
}

/// Associates a `KeyPolicy` with a specific Ed25519 or FIDO2 SK Ed25519 key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyPolicyBinding {
    pub pub_key: [u8; 32],
    /// `None` for `ssh-ed25519`, `Some(application)` for `sk-ssh-ed25519@openssh.com`.
    pub sk_application: Option<String>,
    pub policy: KeyPolicy,
}

/// Parsed `authorized_keys` result including per-key `user=<os_username>` bindings and policies.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ParsedAuthorizedKeys {
    pub ed_keys: Vec<[u8; 32]>,
    pub sk_keys: Vec<SkAuthorizedKey>,
    pub key_users: Vec<KeyUserBinding>,
    pub key_policies: Vec<KeyPolicyBinding>,
}

/// Strictly validate an OS username from `authorized_keys` `user=<name>`:
/// non-empty, `<= 32` chars, ASCII `[a-zA-Z0-9._-]`, cannot start with `-`.
pub fn is_valid_os_username(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 32
        && !name.starts_with('-')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-')
}

/// Validate a target OS username, rejecting `root` fail-closed unless `allow_root` is true.
pub fn validate_target_os_user(name: &str, allow_root: bool) -> Result<(), OpenSshError> {
    if !is_valid_os_username(name) {
        return Err(OpenSshError::UnsupportedAuthorizedKeyOption);
    }
    if name == "root" && !allow_root {
        return Err(OpenSshError::UnsupportedAuthorizedKeyOption);
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SkSignature {
    pub signature: [u8; 64],
    pub flags: u8,
    pub counter: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AgentIdentity {
    Ed25519([u8; 32]),
    SkEd25519(SkEd25519PubKey),
}

pub fn is_valid_sk_application(app: &str) -> bool {
    !app.is_empty()
        && app.len() <= 255
        && app.bytes().all(|b| (0x21..=0x7E).contains(&b))
}

#[cold]
#[inline(never)]
fn sha1_compress(h: &mut [u32; 5], blk: &[u8; 64]) {
    let mut w = [0u32; 80];
    for i in 0..16 {
        w[i] = u32::from_be_bytes(blk[i * 4..i * 4 + 4].try_into().unwrap());
    }
    for i in 16..80 {
        w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
    }
    let [mut a, mut b, mut c, mut d, mut e] = *h;
    for (i, &wi) in w.iter().enumerate() {
        let (f, k) = match i {
            0..=19 => ((b & c) | ((!b) & d), 0x5A827999u32),
            20..=39 => (b ^ c ^ d, 0x6ED9EBA1u32),
            40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDCu32),
            _ => (b ^ c ^ d, 0xCA62C1D6u32),
        };
        let temp = a
            .rotate_left(5)
            .wrapping_add(f)
            .wrapping_add(e)
            .wrapping_add(k)
            .wrapping_add(wi);
        e = d;
        d = c;
        c = b.rotate_left(30);
        b = a;
        a = temp;
    }
    h[0] = h[0].wrapping_add(a);
    h[1] = h[1].wrapping_add(b);
    h[2] = h[2].wrapping_add(c);
    h[3] = h[3].wrapping_add(d);
    h[4] = h[4].wrapping_add(e);
}

/// Compact RFC 3174 SHA-1 used exclusively for OpenSSH `known_hosts` `|1|salt|hash` matching.
#[cold]
#[inline(never)]
fn sha1_digest(chunks: &[&[u8]]) -> [u8; 20] {
    let mut h: [u32; 5] = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0];
    let mut block = [0u8; 64];
    let mut blen = 0usize;
    let mut total_bytes = 0u64;

    for &chunk in chunks {
        total_bytes = total_bytes.wrapping_add(chunk.len() as u64);
        let mut src = chunk;
        while !src.is_empty() {
            let take = (64 - blen).min(src.len());
            block[blen..blen + take].copy_from_slice(&src[..take]);
            blen += take;
            src = &src[take..];
            if blen == 64 {
                sha1_compress(&mut h, &block);
                blen = 0;
            }
        }
    }

    block[blen] = 0x80;
    blen += 1;
    if blen > 56 {
        block[blen..64].fill(0);
        sha1_compress(&mut h, &block);
        blen = 0;
    }
    block[blen..56].fill(0);
    block[56..64].copy_from_slice(&(total_bytes.wrapping_mul(8)).to_be_bytes());
    sha1_compress(&mut h, &block);

    let mut out = [0u8; 20];
    for i in 0..5 {
        out[i * 4..i * 4 + 4].copy_from_slice(&h[i].to_be_bytes());
    }
    out
}

fn hmac_sha1(key: &[u8], msg: &[u8]) -> [u8; 20] {
    let mut k0 = [0u8; 64];
    if key.len() > 64 {
        let kh = sha1_digest(&[key]);
        k0[..20].copy_from_slice(&kh);
    } else {
        k0[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0u8; 64];
    let mut opad = [0u8; 64];
    for i in 0..64 {
        ipad[i] = k0[i] ^ 0x36;
        opad[i] = k0[i] ^ 0x5C;
    }
    let inner = sha1_digest(&[&ipad, msg]);
    sha1_digest(&[&opad, &inner])
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpenSshError {
    MalformedBase64,
    MalformedKey,
    UnsupportedLegacyAlgorithm,
    EncryptedKeyRequiresAgent,
    UnsupportedAuthorizedKeyOption,
    PublicKeyMismatch,
    HostKeyMismatch,
    HostKeyRevoked,
    UnknownHostKey,
    AgentUnavailable,
    AgentProtocolError,
    AgentKeyNotFound,
    DnsResolutionFailed,
    BadTargetSpec,
}

impl core::fmt::Display for OpenSshError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::MalformedBase64 => "malformed base64",
            Self::MalformedKey => "malformed OpenSSH key",
            Self::UnsupportedLegacyAlgorithm => "unsupported legacy OpenSSH algorithm (only ssh-ed25519 allowed)",
            Self::EncryptedKeyRequiresAgent => "encrypted private key requires ssh-agent (SSH_AUTH_SOCK)",
            Self::UnsupportedAuthorizedKeyOption => "unsupported authorized_keys option",
            Self::PublicKeyMismatch => "public key mismatch in OpenSSH private key",
            Self::HostKeyMismatch => "host key mismatch in known_hosts",
            Self::HostKeyRevoked => "host key revoked in known_hosts",
            Self::UnknownHostKey => "unknown host key",
            Self::AgentUnavailable => "ssh-agent unavailable",
            Self::AgentProtocolError => "ssh-agent protocol error",
            Self::AgentKeyNotFound => "Ed25519 key not found in ssh-agent",
            Self::DnsResolutionFailed => "DNS resolution failed",
            Self::BadTargetSpec => "invalid target specification",
        })
    }
}

const B64_TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

#[inline]
fn b64_val(c: u8) -> Result<u32, OpenSshError> {
    match c {
        b'A'..=b'Z' => Ok((c - b'A') as u32),
        b'a'..=b'z' => Ok((c - b'a' + 26) as u32),
        b'0'..=b'9' => Ok((c - b'0' + 52) as u32),
        b'+' => Ok(62),
        b'/' => Ok(63),
        _ => Err(OpenSshError::MalformedBase64),
    }
}

#[cold]
#[inline(never)]
pub fn base64_encode(src: &[u8]) -> String {
    let mut out = Vec::with_capacity(src.len().div_ceil(3) * 4);
    for chunk in src.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = chunk.get(1).copied().unwrap_or(0) as u32;
        let b2 = chunk.get(2).copied().unwrap_or(0) as u32;
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(B64_TABLE[((triple >> 18) & 63) as usize]);
        out.push(B64_TABLE[((triple >> 12) & 63) as usize]);
        out.push(if chunk.len() > 1 {
            B64_TABLE[((triple >> 6) & 63) as usize]
        } else {
            b'='
        });
        out.push(if chunk.len() > 2 {
            B64_TABLE[(triple & 63) as usize]
        } else {
            b'='
        });
    }
    String::from_utf8(out).unwrap()
}

/// R22: Strict RFC 4648 Base64 decoder (rejects all whitespace & non-canonical padding; accepts `""`).
#[cold]
#[inline(never)]
pub fn base64_decode(text: &str) -> Result<Vec<u8>, OpenSshError> {
    let s = text.as_bytes();
    if s.is_empty() {
        return Ok(Vec::new());
    }
    if !s.len().is_multiple_of(4) {
        return Err(OpenSshError::MalformedBase64);
    }
    let mut out = Vec::with_capacity((s.len() / 4) * 3);
    for (idx, chunk) in s.as_chunks::<4>().0.iter().enumerate() {
        let last = (idx + 1) * 4 == s.len();
        let v0 = b64_val(chunk[0])?;
        let v1 = b64_val(chunk[1])?;
        let pad2 = chunk[2] == b'=';
        let pad3 = chunk[3] == b'=';
        if (pad2 && !pad3) || ((pad2 || pad3) && !last) {
            return Err(OpenSshError::MalformedBase64);
        }
        let v2 = if pad2 { 0 } else { b64_val(chunk[2])? };
        let v3 = if pad3 { 0 } else { b64_val(chunk[3])? };
        if (pad2 && (v1 & 0x0F) != 0) || (pad3 && !pad2 && (v2 & 0x03) != 0) {
            return Err(OpenSshError::MalformedBase64);
        }
        let triple = (v0 << 18) | (v1 << 12) | (v2 << 6) | v3;
        out.push(((triple >> 16) & 0xFF) as u8);
        if !pad2 {
            out.push(((triple >> 8) & 0xFF) as u8);
        }
        if !pad3 {
            out.push((triple & 0xFF) as u8);
        }
    }
    Ok(out)
}

#[inline(never)]
fn read_ssh_string<'a>(buf: &'a [u8], pos: &mut usize) -> Result<&'a [u8], OpenSshError> {
    if *pos + 4 > buf.len() {
        return Err(OpenSshError::MalformedKey);
    }
    let len = u32::from_be_bytes(buf[*pos..*pos + 4].try_into().unwrap()) as usize;
    *pos += 4;
    if len > 65536 || *pos + len > buf.len() {
        return Err(OpenSshError::MalformedKey);
    }
    let slice = &buf[*pos..*pos + len];
    *pos += len;
    Ok(slice)
}

#[inline(never)]
fn push_ssh_string(out: &mut Vec<u8>, data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(data);
}

fn reject_legacy_algo(algo: &str) -> Result<(), OpenSshError> {
    if algo == "ssh-ed25519" {
        Ok(())
    } else {
        Err(OpenSshError::UnsupportedLegacyAlgorithm)
    }
}

fn is_known_key_type(tok: &str) -> bool {
    tok == "ssh-ed25519"
        || tok.starts_with("ssh-rsa")
        || tok.starts_with("ssh-dss")
        || tok.starts_with("ecdsa-sha2-")
        || tok.starts_with("sk-ssh-ed25519")
        || tok.starts_with("sk-ecdsa-")
}

#[cold]
#[inline(never)]
fn split_horiz_quote_aware(line: &str) -> Result<Vec<&str>, OpenSshError> {
    let raw = line.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < raw.len() {
        while i < raw.len() && (raw[i] == b' ' || raw[i] == b'\t') {
            i += 1;
        }
        if i >= raw.len() {
            break;
        }
        let start = i;
        let mut in_quotes = false;
        while i < raw.len() {
            match raw[i] {
                b'"' => {
                    in_quotes = !in_quotes;
                    i += 1;
                }
                b'\\' if in_quotes && i + 1 < raw.len() => i += 2,
                b' ' | b'\t' if !in_quotes => break,
                _ => i += 1,
            }
        }
        if in_quotes {
            return Err(OpenSshError::MalformedKey);
        }
        out.push(&line[start..i]);
    }
    Ok(out)
}

pub fn encode_openssh_ed25519_blob(pub_key: &[u8; 32]) -> Vec<u8> {
    let mut b = Vec::with_capacity(51);
    push_ssh_string(&mut b, b"ssh-ed25519");
    push_ssh_string(&mut b, pub_key);
    b
}

pub fn encode_openssh_sk_ed25519_blob(
    pub_key: &[u8; 32],
    application: &str,
) -> Result<Vec<u8>, OpenSshError> {
    if !is_valid_sk_application(application) {
        return Err(OpenSshError::MalformedKey);
    }
    let mut b = Vec::with_capacity(68 + application.len());
    push_ssh_string(&mut b, SK_ED25519_ALGO.as_bytes());
    push_ssh_string(&mut b, pub_key);
    push_ssh_string(&mut b, application.as_bytes());
    Ok(b)
}

#[cold]
#[inline(never)]
pub fn format_openssh_sk_ed25519_pub(
    pub_key: &[u8; 32],
    application: &str,
    comment: &str,
) -> Result<String, OpenSshError> {
    let b64 = base64_encode(&encode_openssh_sk_ed25519_blob(pub_key, application)?);
    let mut s = String::with_capacity(SK_ED25519_ALGO.len() + 2 + b64.len() + comment.len());
    s.push_str(SK_ED25519_ALGO);
    s.push(' ');
    s.push_str(&b64);
    if !comment.is_empty() {
        s.push(' ');
        s.push_str(comment);
    }
    Ok(s)
}

#[inline(never)]
pub fn parse_openssh_sk_ed25519_blob(blob: &[u8]) -> Result<SkEd25519PubKey, OpenSshError> {
    let mut pos = 0;
    let algo = core::str::from_utf8(read_ssh_string(blob, &mut pos)?)
        .map_err(|_| OpenSshError::MalformedKey)?;
    if algo != SK_ED25519_ALGO {
        return Err(OpenSshError::UnsupportedLegacyAlgorithm);
    }
    let pk = read_ssh_string(blob, &mut pos)?;
    let app = core::str::from_utf8(read_ssh_string(blob, &mut pos)?)
        .map_err(|_| OpenSshError::MalformedKey)?;
    if pk.len() != 32 || !is_valid_sk_application(app) || pos != blob.len() {
        return Err(OpenSshError::MalformedKey);
    }
    Ok(SkEd25519PubKey {
        pub_key: pk.try_into().unwrap(),
        application: app.to_owned(),
    })
}

/// Exact OpenSSH `PROTOCOL.u2f` 69-byte hardware-signed message:
/// `SHA256(application) || flags (1 B) || counter (4 B BE) || SHA256(message)`.
pub fn build_sk_ed25519_signed_data(
    application: &str,
    flags: u8,
    counter: u32,
    message: &[u8],
) -> [u8; 69] {
    let app_hash: [u8; 32] = Sha256::digest(application.as_bytes()).into();
    let msg_hash: [u8; 32] = Sha256::digest(message).into();
    let mut out = [0u8; 69];
    out[0..32].copy_from_slice(&app_hash);
    out[32] = flags;
    out[33..37].copy_from_slice(&counter.to_be_bytes());
    out[37..69].copy_from_slice(&msg_hash);
    out
}

/// Verify an OpenSSH `sk-ssh-ed25519@openssh.com` FIDO2/YubiKey hardware signature.
#[inline(never)]
pub fn verify_sk_ed25519_signature(
    pub_key: &[u8; 32],
    application: &str,
    message: &[u8],
    sig: &SkSignature,
    require_up: bool,
    require_uv: bool,
) -> bool {
    if !is_valid_sk_application(application) {
        return false;
    }
    if require_up && (sig.flags & SK_FLAG_USER_PRESENCE) == 0 {
        return false;
    }
    if require_uv && (sig.flags & SK_FLAG_USER_VERIFIED) == 0 {
        return false;
    }
    let signed = build_sk_ed25519_signed_data(application, sig.flags, sig.counter, message);
    verify_ed25519(pub_key, &signed, &sig.signature)
}

#[cold]
#[inline(never)]
pub fn format_openssh_ed25519_pub(pub_key: &[u8; 32], comment: &str) -> String {
    let b64 = base64_encode(&encode_openssh_ed25519_blob(pub_key));
    let mut s = String::with_capacity(14 + b64.len() + comment.len());
    s.push_str("ssh-ed25519 ");
    s.push_str(&b64);
    if !comment.is_empty() {
        s.push(' ');
        s.push_str(comment);
    }
    s
}

fn parse_openssh_ed25519_algo_b64(algo: &str, b64: &str) -> Result<[u8; 32], OpenSshError> {
    reject_legacy_algo(algo)?;
    let blob = base64_decode(b64)?;
    if blob.is_empty() {
        return Err(OpenSshError::MalformedKey);
    }
    let mut pos = 0;
    let inner_algo = core::str::from_utf8(read_ssh_string(&blob, &mut pos)?)
        .map_err(|_| OpenSshError::MalformedKey)?;
    reject_legacy_algo(inner_algo)?;
    let pk = read_ssh_string(&blob, &mut pos)?;
    if pk.len() != 32 || pos != blob.len() {
        return Err(OpenSshError::MalformedKey);
    }
    Ok(pk.try_into().unwrap())
}

#[cold]
#[inline(never)]
fn split_auth_options_quote_aware(opt_str: &str) -> Result<Vec<&str>, OpenSshError> {
    if opt_str.is_empty() {
        return Err(OpenSshError::UnsupportedAuthorizedKeyOption);
    }
    let raw = opt_str.as_bytes();
    let mut out = Vec::new();
    let mut start = 0usize;
    let mut i = 0usize;
    let mut in_quotes = false;
    while i < raw.len() {
        match raw[i] {
            b'"' => {
                in_quotes = !in_quotes;
                i += 1;
            }
            b'\\' if in_quotes && i + 1 < raw.len() => i += 2,
            b',' if !in_quotes => {
                if i == start {
                    return Err(OpenSshError::UnsupportedAuthorizedKeyOption);
                }
                out.push(&opt_str[start..i]);
                i += 1;
                start = i;
            }
            _ => i += 1,
        }
    }
    if in_quotes || start >= raw.len() {
        return Err(OpenSshError::UnsupportedAuthorizedKeyOption);
    }
    out.push(&opt_str[start..]);
    Ok(out)
}

#[cold]
#[inline(never)]
fn parse_quoted_opt_value(val: &str) -> Result<String, OpenSshError> {
    let raw = val.as_bytes();
    if raw.len() < 2 || raw[0] != b'"' || raw[raw.len() - 1] != b'"' {
        return Err(OpenSshError::UnsupportedAuthorizedKeyOption);
    }
    let inner = &val[1..val.len() - 1];
    let ib = inner.as_bytes();
    let mut out = String::with_capacity(inner.len());
    let mut i = 0usize;
    while i < ib.len() {
        let b = ib[i];
        if b < 0x20 || b == 0x7F {
            return Err(OpenSshError::UnsupportedAuthorizedKeyOption);
        }
        if b == b'\\' {
            if i + 1 >= ib.len() {
                return Err(OpenSshError::UnsupportedAuthorizedKeyOption);
            }
            let next = ib[i + 1];
            match next {
                b'"' => out.push('"'),
                b'\\' => out.push('\\'),
                _ => return Err(OpenSshError::UnsupportedAuthorizedKeyOption),
            }
            i += 2;
        } else if b == b'"' {
            return Err(OpenSshError::UnsupportedAuthorizedKeyOption);
        } else {
            let ch = inner[i..]
                .chars()
                .next()
                .ok_or(OpenSshError::UnsupportedAuthorizedKeyOption)?;
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    Ok(out)
}

const OPT_RESTRICT: u16 = 1 << 0;
const OPT_NO_PTY: u16 = 1 << 1;
const OPT_PTY: u16 = 1 << 2;
const OPT_NO_PORT_FWD: u16 = 1 << 3;
const OPT_PORT_FWD: u16 = 1 << 4;
const OPT_NO_BULK_CP: u16 = 1 << 5;
const OPT_BULK_CP: u16 = 1 << 6;
const OPT_NO_AGENT_FWD: u16 = 1 << 7;
const OPT_AGENT_FWD: u16 = 1 << 8;

#[cold]
#[inline(never)]
fn parse_common_auth_opt(
    opt: &str,
    allow_root: bool,
    target_user: &mut Option<String>,
    policy: &mut KeyPolicy,
    seen: &mut u16,
) -> Result<bool, OpenSshError> {
    match opt {
        "restrict" => {
            if (*seen & OPT_RESTRICT) != 0 {
                return Err(OpenSshError::UnsupportedAuthorizedKeyOption);
            }
            *seen |= OPT_RESTRICT;
            if (*seen & OPT_PTY) == 0 {
                policy.no_pty = true;
            }
            if (*seen & OPT_PORT_FWD) == 0 {
                policy.no_port_forwarding = true;
            }
            if (*seen & OPT_BULK_CP) == 0 {
                policy.no_bulk_cp = true;
            }
            if (*seen & OPT_AGENT_FWD) == 0 {
                policy.no_agent_forwarding = true;
            }
            return Ok(true);
        }
        "no-port-forwarding" => {
            if (*seen & (OPT_NO_PORT_FWD | OPT_PORT_FWD)) != 0 {
                return Err(OpenSshError::UnsupportedAuthorizedKeyOption);
            }
            *seen |= OPT_NO_PORT_FWD;
            policy.no_port_forwarding = true;
            return Ok(true);
        }
        "port-forwarding" => {
            if (*seen & (OPT_PORT_FWD | OPT_NO_PORT_FWD)) != 0 {
                return Err(OpenSshError::UnsupportedAuthorizedKeyOption);
            }
            *seen |= OPT_PORT_FWD;
            policy.no_port_forwarding = false;
            return Ok(true);
        }
        "no-pty" => {
            if (*seen & (OPT_NO_PTY | OPT_PTY)) != 0 {
                return Err(OpenSshError::UnsupportedAuthorizedKeyOption);
            }
            *seen |= OPT_NO_PTY;
            policy.no_pty = true;
            return Ok(true);
        }
        "pty" => {
            if (*seen & (OPT_PTY | OPT_NO_PTY)) != 0 {
                return Err(OpenSshError::UnsupportedAuthorizedKeyOption);
            }
            *seen |= OPT_PTY;
            policy.no_pty = false;
            return Ok(true);
        }
        "no-bulk-cp" => {
            if (*seen & (OPT_NO_BULK_CP | OPT_BULK_CP)) != 0 {
                return Err(OpenSshError::UnsupportedAuthorizedKeyOption);
            }
            *seen |= OPT_NO_BULK_CP;
            policy.no_bulk_cp = true;
            return Ok(true);
        }
        "bulk-cp" => {
            if (*seen & (OPT_BULK_CP | OPT_NO_BULK_CP)) != 0 {
                return Err(OpenSshError::UnsupportedAuthorizedKeyOption);
            }
            *seen |= OPT_BULK_CP;
            policy.no_bulk_cp = false;
            return Ok(true);
        }
        "no-agent-forwarding" => {
            if (*seen & (OPT_NO_AGENT_FWD | OPT_AGENT_FWD)) != 0 {
                return Err(OpenSshError::UnsupportedAuthorizedKeyOption);
            }
            *seen |= OPT_NO_AGENT_FWD;
            policy.no_agent_forwarding = true;
            return Ok(true);
        }
        "agent-forwarding" => {
            if (*seen & (OPT_AGENT_FWD | OPT_NO_AGENT_FWD)) != 0 {
                return Err(OpenSshError::UnsupportedAuthorizedKeyOption);
            }
            *seen |= OPT_AGENT_FWD;
            policy.no_agent_forwarding = false;
            return Ok(true);
        }
        _ => {}
    }
    if let Some(u) = opt.strip_prefix("user=") {
        if target_user.is_some() {
            return Err(OpenSshError::UnsupportedAuthorizedKeyOption);
        }
        validate_target_os_user(u, allow_root)?;
        *target_user = Some(u.to_owned());
        return Ok(true);
    }
    if let Some(raw_po) = opt.strip_prefix("permitopen=") {
        if policy.permit_open.len() >= MAX_PERMITOPEN_RULES_PER_KEY {
            return Err(OpenSshError::UnsupportedAuthorizedKeyOption);
        }
        let unquoted = parse_quoted_opt_value(raw_po)?;
        let rule = parse_permitopen_spec(&unquoted)?;
        policy.permit_open.push(rule);
        return Ok(true);
    }
    if let Some(raw_cmd) = opt.strip_prefix("command=") {
        if policy.command.is_some() {
            return Err(OpenSshError::UnsupportedAuthorizedKeyOption);
        }
        let unquoted = parse_quoted_opt_value(raw_cmd)?;
        if unquoted.is_empty()
            || unquoted.len() > 256
            || crate::mote2_crypto::split_safe_argv(&unquoted).is_err()
        {
            return Err(OpenSshError::UnsupportedAuthorizedKeyOption);
        }
        policy.command = Some(unquoted);
        return Ok(true);
    }
    Ok(false)
}

fn parse_ed25519_auth_options(
    opt_str: &str,
    allow_root: bool,
) -> Result<(Option<String>, KeyPolicy), OpenSshError> {
    let mut target_user: Option<String> = None;
    let mut policy = KeyPolicy::default();
    let mut seen = 0u16;
    for opt in split_auth_options_quote_aware(opt_str)? {
        if !parse_common_auth_opt(opt, allow_root, &mut target_user, &mut policy, &mut seen)? {
            return Err(OpenSshError::UnsupportedAuthorizedKeyOption);
        }
    }
    Ok((target_user, policy))
}

#[cold]
#[inline(never)]
pub fn parse_openssh_ed25519_pub_with_policy(
    line: &str,
    allow_root: bool,
) -> Result<([u8; 32], Option<String>, KeyPolicy), OpenSshError> {
    let toks = split_horiz_quote_aware(line.trim())?;
    if toks.len() < 2 {
        return Err(OpenSshError::MalformedKey);
    }
    let (algo_idx, target_user, policy) = if !is_known_key_type(toks[0]) {
        if toks.len() >= 3 && is_known_key_type(toks[1]) {
            let (user, pol) = parse_ed25519_auth_options(toks[0], allow_root)?;
            (1, user, pol)
        } else {
            return Err(OpenSshError::UnsupportedLegacyAlgorithm);
        }
    } else {
        (0, None, KeyPolicy::default())
    };
    if algo_idx + 1 >= toks.len() {
        return Err(OpenSshError::MalformedKey);
    }
    let pk = parse_openssh_ed25519_algo_b64(toks[algo_idx], toks[algo_idx + 1])?;
    Ok((pk, target_user, policy))
}

#[cold]
#[inline(never)]
pub fn parse_openssh_ed25519_pub_with_user(
    line: &str,
    allow_root: bool,
) -> Result<([u8; 32], Option<String>), OpenSshError> {
    parse_openssh_ed25519_pub_with_policy(line, allow_root).map(|(pk, u, _)| (pk, u))
}

pub fn parse_openssh_ed25519_pub(line: &str) -> Result<[u8; 32], OpenSshError> {
    parse_openssh_ed25519_pub_with_policy(line, false).map(|(pk, _, _)| pk)
}

fn parse_sk_auth_options(
    opt_str: &str,
    allow_root: bool,
) -> Result<(bool, bool, Option<String>, KeyPolicy), OpenSshError> {
    let mut require_up = true;
    let mut require_uv = false;
    let mut target_user: Option<String> = None;
    let mut policy = KeyPolicy::default();
    let mut seen = 0u16;
    for opt in split_auth_options_quote_aware(opt_str)? {
        match opt {
            "no-touch-required" => require_up = false,
            "verify-required" => {
                require_uv = true;
                require_up = true;
            }
            _ => {
                if !parse_common_auth_opt(
                    opt,
                    allow_root,
                    &mut target_user,
                    &mut policy,
                    &mut seen,
                )? {
                    return Err(OpenSshError::UnsupportedAuthorizedKeyOption);
                }
            }
        }
    }
    if require_uv {
        require_up = true;
    }
    Ok((require_up, require_uv, target_user, policy))
}

#[cold]
#[inline(never)]
pub fn parse_openssh_sk_ed25519_pub_with_policy(
    line: &str,
    allow_root: bool,
) -> Result<(SkAuthorizedKey, Option<String>, KeyPolicy), OpenSshError> {
    let toks = split_horiz_quote_aware(line.trim())?;
    if toks.len() < 2 {
        return Err(OpenSshError::MalformedKey);
    }
    let (algo_idx, require_up, require_uv, target_user, policy) = if !is_known_key_type(toks[0]) {
        if toks.len() >= 3 && is_known_key_type(toks[1]) {
            let (up, uv, user, pol) = parse_sk_auth_options(toks[0], allow_root)?;
            (1, up, uv, user, pol)
        } else {
            return Err(OpenSshError::UnsupportedLegacyAlgorithm);
        }
    } else {
        (0, true, false, None, KeyPolicy::default())
    };
    if algo_idx + 1 >= toks.len() {
        return Err(OpenSshError::MalformedKey);
    }
    if toks[algo_idx] != SK_ED25519_ALGO {
        return Err(OpenSshError::UnsupportedLegacyAlgorithm);
    }
    let blob = base64_decode(toks[algo_idx + 1])?;
    let sk = parse_openssh_sk_ed25519_blob(&blob)?;
    Ok((
        SkAuthorizedKey {
            pub_key: sk.pub_key,
            application: sk.application,
            require_up,
            require_uv,
        },
        target_user,
        policy,
    ))
}

#[cold]
#[inline(never)]
pub fn parse_openssh_sk_ed25519_pub_with_user(
    line: &str,
    allow_root: bool,
) -> Result<(SkAuthorizedKey, Option<String>), OpenSshError> {
    parse_openssh_sk_ed25519_pub_with_policy(line, allow_root).map(|(sk, u, _)| (sk, u))
}

#[cold]
#[inline(never)]
pub fn parse_openssh_sk_ed25519_pub(line: &str) -> Result<SkAuthorizedKey, OpenSshError> {
    parse_openssh_sk_ed25519_pub_with_policy(line, false).map(|(sk, _, _)| sk)
}

/// Parse an `authorized_keys` file preserving optional `user=<os_username>` bindings and per-key
/// restriction policies (`permitopen=`, `no-port-forwarding`, `no-pty`, `no-bulk-cp`, `command=`).
/// Rejects conflicting `user=` or policy bindings for the same key and rejects `user=root` unless `allow_root`.
#[cold]
#[inline(never)]
pub fn parse_authorized_keys_with_users(
    text: &str,
    allow_root: bool,
) -> Result<ParsedAuthorizedKeys, OpenSshError> {
    let mut ed_keys = Vec::new();
    let mut sk_keys = Vec::new();
    let mut key_users: Vec<KeyUserBinding> = Vec::new();
    let mut key_policies: Vec<KeyPolicyBinding> = Vec::new();
    let mut seen_ed: Vec<([u8; 32], Option<String>, KeyPolicy)> = Vec::new();
    let mut seen_sk: Vec<([u8; 32], String, Option<String>, KeyPolicy)> = Vec::new();

    for line in text.lines() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        if t.len() == 64 && !t.contains(' ') && !t.contains('\t') {
            let pk = hex_decode_32(t).map_err(|_| OpenSshError::MalformedKey)?;
            if let Some((_, existing_u, existing_p)) =
                seen_ed.iter().find(|(k, _, _)| ct_eq_32(k, &pk))
            {
                if existing_u.is_some() || !existing_p.is_empty() {
                    return Err(OpenSshError::UnsupportedAuthorizedKeyOption);
                }
            } else {
                seen_ed.push((pk, None, KeyPolicy::default()));
            }
            ed_keys.push(pk);
            continue;
        }
        let toks = split_horiz_quote_aware(t)?;
        if toks.len() < 2 {
            return Err(OpenSshError::MalformedKey);
        }
        let algo = if !is_known_key_type(toks[0]) && toks.len() >= 3 && is_known_key_type(toks[1]) {
            toks[1]
        } else {
            toks[0]
        };
        if algo == SK_ED25519_ALGO {
            let (sk, user, policy) = parse_openssh_sk_ed25519_pub_with_policy(t, allow_root)?;
            if let Some((_, _, existing_u, existing_p)) = seen_sk
                .iter()
                .find(|(k, app, _, _)| ct_eq_32(k, &sk.pub_key) && app == &sk.application)
            {
                if existing_u != &user || existing_p != &policy {
                    return Err(OpenSshError::UnsupportedAuthorizedKeyOption);
                }
            } else {
                seen_sk.push((
                    sk.pub_key,
                    sk.application.clone(),
                    user.clone(),
                    policy.clone(),
                ));
                if let Some(u) = user {
                    key_users.push(KeyUserBinding {
                        pub_key: sk.pub_key,
                        sk_application: Some(sk.application.clone()),
                        target_user: u,
                    });
                }
                if !policy.is_empty() {
                    key_policies.push(KeyPolicyBinding {
                        pub_key: sk.pub_key,
                        sk_application: Some(sk.application.clone()),
                        policy,
                    });
                }
            }
            sk_keys.push(sk);
        } else {
            let (pk, user, policy) = parse_openssh_ed25519_pub_with_policy(t, allow_root)?;
            if let Some((_, existing_u, existing_p)) =
                seen_ed.iter().find(|(k, _, _)| ct_eq_32(k, &pk))
            {
                if existing_u != &user || existing_p != &policy {
                    return Err(OpenSshError::UnsupportedAuthorizedKeyOption);
                }
            } else {
                seen_ed.push((pk, user.clone(), policy.clone()));
                if let Some(u) = user {
                    key_users.push(KeyUserBinding {
                        pub_key: pk,
                        sk_application: None,
                        target_user: u,
                    });
                }
                if !policy.is_empty() {
                    key_policies.push(KeyPolicyBinding {
                        pub_key: pk,
                        sk_application: None,
                        policy,
                    });
                }
            }
            ed_keys.push(pk);
        }
    }
    Ok(ParsedAuthorizedKeys {
        ed_keys,
        sk_keys,
        key_users,
        key_policies,
    })
}

/// Parse an `authorized_keys` file containing hex Ed25519 keys, OpenSSH `ssh-ed25519` keys,
/// and/or FIDO2/YubiKey `sk-ssh-ed25519@openssh.com` keys (fail-closed on legacy RSA/DSA/ECDSA).
#[cold]
#[inline(never)]
pub fn parse_authorized_keys_all(
    text: &str,
) -> Result<(Vec<[u8; 32]>, Vec<SkAuthorizedKey>), OpenSshError> {
    let parsed = parse_authorized_keys_with_users(text, false)?;
    Ok((parsed.ed_keys, parsed.sk_keys))
}

#[cold]
#[inline(never)]
pub fn parse_authorized_keys_mixed(text: &str) -> Result<Vec<[u8; 32]>, OpenSshError> {
    let mut out = Vec::new();
    for line in text.lines() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        if t.len() == 64 && !t.contains(' ') && !t.contains('\t') {
            let k = hex_decode_32(t).map_err(|_| OpenSshError::MalformedKey)?;
            out.push(k);
        } else {
            out.push(parse_openssh_ed25519_pub(t)?);
        }
    }
    Ok(out)
}

pub fn format_openssh_ed25519_private_key(
    seed: &[u8; 32],
    pub_key: &[u8; 32],
    comment: &str,
) -> String {
    let pub_blob = encode_openssh_ed25519_blob(pub_key);
    let mut priv_sec = Vec::with_capacity(160);
    priv_sec.extend_from_slice(&0x4D4F5445u32.to_be_bytes());
    priv_sec.extend_from_slice(&0x4D4F5445u32.to_be_bytes());
    push_ssh_string(&mut priv_sec, b"ssh-ed25519");
    push_ssh_string(&mut priv_sec, pub_key);
    let mut sk64 = [0u8; 64];
    sk64[..32].copy_from_slice(seed);
    sk64[32..].copy_from_slice(pub_key);
    push_ssh_string(&mut priv_sec, &sk64);
    sk64.zeroize();
    push_ssh_string(&mut priv_sec, comment.as_bytes());
    let mut pad = 1u8;
    while priv_sec.len() % 8 != 0 {
        priv_sec.push(pad);
        pad += 1;
    }

    let mut outer = Vec::with_capacity(320);
    outer.extend_from_slice(b"openssh-key-v1\0");
    push_ssh_string(&mut outer, b"none");
    push_ssh_string(&mut outer, b"none");
    push_ssh_string(&mut outer, &[]);
    outer.extend_from_slice(&1u32.to_be_bytes());
    push_ssh_string(&mut outer, &pub_blob);
    push_ssh_string(&mut outer, &priv_sec);
    let mut b64 = base64_encode(&outer);
    priv_sec.zeroize();
    outer.zeroize();
    let pem = format!("-----BEGIN OPENSSH PRIVATE KEY-----\n{b64}\n-----END OPENSSH PRIVATE KEY-----\n");
    b64.zeroize();
    pem
}

/// R16: Strict OpenSSH `PROTOCOL.key` parser (unencrypted).
pub fn parse_openssh_ed25519_private_key(pem: &str) -> Result<IdentityKey, OpenSshError> {
    parse_openssh_ed25519_private_key_with_passphrase(pem, None)
}

/// Strict OpenSSH `PROTOCOL.key` parser supporting both unencrypted (`none`) and
/// passphrase-encrypted (`aes256-ctr` + `bcrypt` KDF, OpenSSH's default format).
#[inline(never)]
pub fn parse_openssh_ed25519_private_key_with_passphrase(
    pem: &str,
    passphrase: Option<&[u8]>,
) -> Result<IdentityKey, OpenSshError> {
    parse_openssh_pem_inner(pem, passphrase, None)
}

/// Parse an OpenSSH Ed25519 private key, invoking `get_passphrase` ONLY when the key
/// actually uses supported `aes256-ctr` + `bcrypt` encryption.
#[inline(never)]
pub(crate) fn parse_openssh_ed25519_private_key_prompt(
    pem: &str,
    get_passphrase: &mut dyn FnMut() -> Option<Zeroizing<String>>,
) -> Result<IdentityKey, OpenSshError> {
    parse_openssh_pem_inner(pem, None, Some(get_passphrase))
}

#[cold]
#[inline(never)]
fn unwrap_openssh_private_pem(pem: &str) -> Result<Zeroizing<Vec<u8>>, OpenSshError> {
    if pem.len() > MAX_OPENSSH_PRIV_PEM_LEN {
        return Err(OpenSshError::MalformedKey);
    }
    let mut b64 = String::with_capacity(pem.len());
    let mut saw_begin = false;
    let mut saw_end = false;
    for line in pem.lines() {
        let t = line.trim();
        if !saw_begin {
            if t.is_empty() {
                continue;
            }
            if t == "-----BEGIN OPENSSH PRIVATE KEY-----" {
                saw_begin = true;
                continue;
            }
            b64.zeroize();
            return Err(OpenSshError::MalformedKey);
        }
        if !saw_end {
            if t == "-----END OPENSSH PRIVATE KEY-----" {
                saw_end = true;
                continue;
            }
            if t.is_empty() {
                b64.zeroize();
                return Err(OpenSshError::MalformedKey);
            }
            b64.push_str(t);
        } else if !t.is_empty() {
            b64.zeroize();
            return Err(OpenSshError::MalformedKey);
        }
    }
    if !saw_begin || !saw_end || b64.is_empty() {
        b64.zeroize();
        return Err(OpenSshError::MalformedKey);
    }
    let decoded = base64_decode(&b64);
    b64.zeroize();
    Ok(Zeroizing::new(decoded?))
}

/// Extract the unencrypted outer `sk-ssh-ed25519@openssh.com` public key + application from an
/// OpenSSH `id_ed25519_sk` key-handle PEM file (so signing can be delegated cleanly to `ssh-agent`).
#[cold]
#[inline(never)]
pub fn parse_openssh_sk_ed25519_key_handle_pub(pem: &str) -> Result<SkEd25519PubKey, OpenSshError> {
    let raw = unwrap_openssh_private_pem(pem)?;
    if raw.len() < 16 || &raw[..15] != b"openssh-key-v1\0" {
        return Err(OpenSshError::MalformedKey);
    }
    let mut pos = 15;
    let _cipher = read_ssh_string(&raw, &mut pos)?;
    let _kdf = read_ssh_string(&raw, &mut pos)?;
    let _kdf_opts = read_ssh_string(&raw, &mut pos)?;
    if pos + 4 > raw.len() {
        return Err(OpenSshError::MalformedKey);
    }
    let nkeys = u32::from_be_bytes(raw[pos..pos + 4].try_into().unwrap());
    pos += 4;
    if nkeys != 1 {
        return Err(OpenSshError::MalformedKey);
    }
    let outer_pub_blob = read_ssh_string(&raw, &mut pos)?;
    parse_openssh_sk_ed25519_blob(outer_pub_blob)
}

#[cold]
#[inline(never)]
fn parse_openssh_pem_inner(
    pem: &str,
    passphrase: Option<&[u8]>,
    prompt: Option<&mut dyn FnMut() -> Option<Zeroizing<String>>>,
) -> Result<IdentityKey, OpenSshError> {
    let raw = unwrap_openssh_private_pem(pem)?;
    parse_openssh_key_raw(&raw, passphrase, prompt)
}

#[cold]
#[inline(never)]
fn parse_openssh_key_raw(
    raw: &[u8],
    passphrase: Option<&[u8]>,
    prompt: Option<&mut dyn FnMut() -> Option<Zeroizing<String>>>,
) -> Result<IdentityKey, OpenSshError> {
    if raw.len() < 16 || &raw[..15] != b"openssh-key-v1\0" {
        return Err(OpenSshError::MalformedKey);
    }
    let mut pos = 15;
    let cipher = core::str::from_utf8(read_ssh_string(raw, &mut pos)?)
        .map_err(|_| OpenSshError::MalformedKey)?;
    let kdf = core::str::from_utf8(read_ssh_string(raw, &mut pos)?)
        .map_err(|_| OpenSshError::MalformedKey)?;
    let kdf_opts = read_ssh_string(raw, &mut pos)?;

    let encrypted = match (cipher, kdf) {
        ("none", "none") => {
            if !kdf_opts.is_empty() {
                return Err(OpenSshError::MalformedKey);
            }
            false
        }
        ("none", _) | (_, "none") => return Err(OpenSshError::MalformedKey),
        ("aes256-ctr", "bcrypt") => true,
        _ => return Err(OpenSshError::EncryptedKeyRequiresAgent),
    };
    if pos + 4 > raw.len() {
        return Err(OpenSshError::MalformedKey);
    }
    let nkeys = u32::from_be_bytes(raw[pos..pos + 4].try_into().unwrap());
    pos += 4;
    if nkeys != 1 {
        return Err(OpenSshError::MalformedKey);
    }
    let outer_pub_blob = read_ssh_string(raw, &mut pos)?;
    let mut opos = 0;
    let outer_algo = core::str::from_utf8(read_ssh_string(outer_pub_blob, &mut opos)?)
        .map_err(|_| OpenSshError::MalformedKey)?;
    reject_legacy_algo(outer_algo)?;
    let outer_pk_b = read_ssh_string(outer_pub_blob, &mut opos)?;
    if outer_pk_b.len() != 32 || opos != outer_pub_blob.len() {
        return Err(OpenSshError::MalformedKey);
    }
    let outer_pk: [u8; 32] = outer_pk_b.try_into().unwrap();

    let priv_sec_enc = read_ssh_string(raw, &mut pos)?;
    let block_size = if encrypted { 16usize } else { 8usize };
    if pos != raw.len() || priv_sec_enc.len() < 8 || priv_sec_enc.len() % block_size != 0 {
        return Err(OpenSshError::MalformedKey);
    }

    let mut decrypted_buf = Zeroizing::new(Vec::new());
    let priv_sec: &[u8] = if encrypted {
        let mut kop = 0usize;
        let salt = read_ssh_string(kdf_opts, &mut kop)?;
        if salt.is_empty() || salt.len() > 64 || kop + 4 != kdf_opts.len() {
            return Err(OpenSshError::MalformedKey);
        }
        let rounds = u32::from_be_bytes(kdf_opts[kop..kop + 4].try_into().unwrap());
        if rounds == 0 || rounds > MAX_BCRYPT_ROUNDS {
            return Err(OpenSshError::MalformedKey);
        }
        let prompted_pass = if passphrase.is_none() {
            match prompt {
                Some(cb) => match cb() {
                    Some(p) => Some(p),
                    None => return Err(OpenSshError::EncryptedKeyRequiresAgent),
                },
                None => return Err(OpenSshError::EncryptedKeyRequiresAgent),
            }
        } else {
            None
        };
        let pass_bytes: &[u8] = match (passphrase, &prompted_pass) {
            (Some(p), _) => p,
            (None, Some(p)) => p.as_bytes(),
            (None, None) => return Err(OpenSshError::EncryptedKeyRequiresAgent),
        };
        if pass_bytes.is_empty() {
            return Err(OpenSshError::MalformedKey);
        }
        let mut key_iv = Zeroizing::new([0u8; 48]);
        bcrypt_pbkdf::bcrypt_pbkdf(pass_bytes, salt, rounds, &mut *key_iv)
            .map_err(|_| OpenSshError::MalformedKey)?;
        drop(prompted_pass);
        decrypted_buf.extend_from_slice(priv_sec_enc);
        let cipher = Aes256Enc::new_from_slice(&key_iv[..32])
            .map_err(|_| OpenSshError::MalformedKey)?;
        let mut ctr = u128::from_be_bytes(key_iv[32..48].try_into().unwrap());
        let mut blk = aes::Block::default();
        for chunk in decrypted_buf.chunks_mut(16) {
            blk.copy_from_slice(&ctr.to_be_bytes());
            cipher.encrypt_block(&mut blk);
            for (dst, &k) in chunk.iter_mut().zip(blk.iter()) {
                *dst ^= k;
            }
            ctr = ctr.wrapping_add(1);
        }
        blk.as_mut_slice().zeroize();
        &decrypted_buf
    } else {
        priv_sec_enc
    };

    if !bool::from(priv_sec[0..4].ct_eq(&priv_sec[4..8])) {
        return Err(OpenSshError::MalformedKey);
    }
    let mut p = 8;
    let algo = core::str::from_utf8(read_ssh_string(priv_sec, &mut p)?)
        .map_err(|_| OpenSshError::MalformedKey)?;
    reject_legacy_algo(algo)?;
    let pk_b = read_ssh_string(priv_sec, &mut p)?;
    let sk_b = read_ssh_string(priv_sec, &mut p)?;
    let _comment = read_ssh_string(priv_sec, &mut p)?;
    let pad = &priv_sec[p..];
    if pad.len() >= block_size || pad.iter().enumerate().any(|(i, &b)| b != (i + 1) as u8) {
        return Err(OpenSshError::MalformedKey);
    }
    if pk_b.len() != 32 || sk_b.len() != 64 {
        return Err(OpenSshError::MalformedKey);
    }
    let seed = Zeroizing::new(<[u8; 32]>::try_from(&sk_b[..32]).unwrap());
    let inner_pk: [u8; 32] = pk_b.try_into().unwrap();
    let embed_pk: [u8; 32] = sk_b[32..64].try_into().unwrap();
    let id = IdentityKey::from_seed(*seed);
    drop(seed);
    if !ct_eq_32(&id.public, &outer_pk)
        || !ct_eq_32(&id.public, &inner_pk)
        || !ct_eq_32(&id.public, &embed_pk)
    {
        return Err(OpenSshError::PublicKeyMismatch);
    }
    Ok(id)
}

// ============================================================================
// R18: OpenSSH `ssh_config(5)` Parser + R10 `known_hosts` Verifier
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshHostConfig {
    pub host_alias: String,
    pub hostname: String,
    pub user: String,
    pub port: u16,
    pub identity_file: String,
    pub identity_files: Vec<String>,
    pub proxy_jump: String,
    pub forward_agent: Option<bool>,
    pub control_master: Option<String>,
    pub control_path: Option<String>,
    pub control_persist: Option<String>,
    pub connect_timeout: Option<u64>,
    pub batch_mode: Option<bool>,
    pub strict_host_key_checking: Option<String>,
    pub local_forwards: Vec<String>,
    pub remote_forwards: Vec<String>,
    pub dynamic_forwards: Vec<String>,
}

const MAX_SSH_CONFIG_INCLUDE_DEPTH: usize = 8;
const MAX_SSH_CONFIG_INCLUDE_FILES: usize = 64;
const MAX_SSH_CONFIG_FILE_BYTES: usize = 1_048_576;

fn wildcard_match_bytes(pat: &[u8], txt: &[u8], ascii_case_insensitive: bool) -> bool {
    let (mut p, mut t) = (0usize, 0usize);
    let (mut star_p, mut star_t) = (None, 0usize);
    while t < txt.len() {
        let eq = p < pat.len()
            && (pat[p] == b'?'
                || if ascii_case_insensitive {
                    pat[p].eq_ignore_ascii_case(&txt[t])
                } else {
                    pat[p] == txt[t]
                });
        if eq {
            p += 1;
            t += 1;
        } else if p < pat.len() && pat[p] == b'*' {
            star_p = Some(p);
            star_t = t;
            p += 1;
        } else if let Some(sp) = star_p {
            p = sp + 1;
            star_t += 1;
            t = star_t;
        } else {
            return false;
        }
    }
    while p < pat.len() && pat[p] == b'*' {
        p += 1;
    }
    p == pat.len()
}

fn match_pattern_iter<'a>(
    patterns: impl Iterator<Item = &'a str>,
    target: &str,
    ascii_case_insensitive: bool,
) -> bool {
    let mut positive = false;
    let tb = target.as_bytes();
    for p in patterns {
        if let Some(neg) = p.strip_prefix('!') {
            if !neg.is_empty()
                && wildcard_match_bytes(neg.as_bytes(), tb, ascii_case_insensitive)
            {
                return false;
            }
        } else if !p.is_empty() && wildcard_match_bytes(p.as_bytes(), tb, ascii_case_insensitive) {
            positive = true;
        }
    }
    positive
}

fn parse_ssh_config_line(line: &str) -> Option<(String, Vec<String>)> {
    let b = line.as_bytes();
    let mut i = 0;
    while i < b.len() && matches!(b[i], b' ' | b'\t') {
        i += 1;
    }
    if i >= b.len() || b[i] == b'#' {
        return None;
    }
    let ks = i;
    while i < b.len() && !matches!(b[i], b' ' | b'\t' | b'=') {
        i += 1;
    }
    let kw = line[ks..i].to_ascii_lowercase();
    while i < b.len() && matches!(b[i], b' ' | b'\t') {
        i += 1;
    }
    if i < b.len() && b[i] == b'=' {
        i += 1;
    }
    let mut args = Vec::new();
    while i < b.len() {
        while i < b.len() && matches!(b[i], b' ' | b'\t') {
            i += 1;
        }
        if i >= b.len() || b[i] == b'#' {
            break;
        }
        if b[i] == b'"' {
            i += 1;
            let s = i;
            while i < b.len() && b[i] != b'"' {
                i += 1;
            }
            if i > s {
                args.push(line[s..i].to_owned());
            }
            if i < b.len() && b[i] == b'"' {
                i += 1;
            }
        } else {
            let s = i;
            while i < b.len() && !matches!(b[i], b' ' | b'\t') {
                i += 1;
            }
            if i > s {
                args.push(line[s..i].to_owned());
            }
        }
    }
    (!args.is_empty()).then_some((kw, args))
}

fn parse_ssh_yes_no(val: &str) -> Option<bool> {
    match val.to_ascii_lowercase().as_str() {
        "yes" | "true" => Some(true),
        "no" | "false" => Some(false),
        _ => None,
    }
}

fn ssh_home_dir() -> Option<String> {
    std::env::var("HOME")
        .or_else(|_| std::env::var("USERPROFILE"))
        .ok()
        .filter(|s| !s.is_empty())
}

fn expand_ssh_include_tilde(pat: &str) -> String {
    if let Some(rest) = pat.strip_prefix("~/") {
        if let Some(mut h) = ssh_home_dir() {
            if !h.ends_with('/') && !h.ends_with('\\') {
                h.push('/');
            }
            h.push_str(rest);
            return h;
        }
    }
    pat.to_owned()
}

#[cold]
#[inline(never)]
fn expand_include_glob(pattern: &str, base_dir: &std::path::Path) -> Vec<std::path::PathBuf> {
    use std::path::{Component, Path, PathBuf};

    if pattern.is_empty() || pattern.bytes().any(|b| b == 0) {
        return Vec::new();
    }
    let expanded = expand_ssh_include_tilde(pattern);
    let pat_path = Path::new(&expanded);
    let full_pat: PathBuf = if pat_path.is_absolute() {
        pat_path.to_path_buf()
    } else {
        base_dir.join(pat_path)
    };

    let mut frontier: Vec<PathBuf> = vec![PathBuf::new()];
    for comp in full_pat.components() {
        let mut next: Vec<PathBuf> = Vec::new();
        match comp {
            Component::Prefix(p) => {
                for cur in frontier {
                    let mut pb = cur;
                    pb.push(p.as_os_str());
                    next.push(pb);
                }
            }
            Component::RootDir => {
                for cur in frontier {
                    let mut pb = cur;
                    pb.push(Component::RootDir.as_os_str());
                    next.push(pb);
                }
            }
            Component::CurDir => {
                next = frontier;
            }
            Component::ParentDir => {
                for mut cur in frontier {
                    cur.push("..");
                    next.push(cur);
                }
            }
            Component::Normal(seg) => {
                let seg_str = seg.to_string_lossy();
                let has_wild = seg_str.contains('*') || seg_str.contains('?');
                if !has_wild {
                    for mut cur in frontier {
                        cur.push(seg);
                        next.push(cur);
                    }
                } else {
                    let allow_dot = seg_str.starts_with('.');
                    for dir in frontier {
                        let search_dir = if dir.as_os_str().is_empty() {
                            Path::new(".")
                        } else {
                            dir.as_path()
                        };
                        let Ok(rd) = std::fs::read_dir(search_dir) else {
                            continue;
                        };
                        let mut matched_names: Vec<String> = Vec::new();
                        for ent in rd.flatten() {
                            let Ok(name) = ent.file_name().into_string() else {
                                continue;
                            };
                            if name.starts_with('.') && !allow_dot {
                                continue;
                            }
                            if wildcard_match_bytes(seg_str.as_bytes(), name.as_bytes(), false) {
                                matched_names.push(name);
                            }
                        }
                        matched_names.sort();
                        for name in matched_names {
                            if next.len() >= MAX_SSH_CONFIG_INCLUDE_FILES {
                                break;
                            }
                            next.push(dir.join(name));
                        }
                    }
                }
            }
        }
        frontier = next;
        if frontier.is_empty() {
            break;
        }
    }

    frontier
        .into_iter()
        .filter(|p| std::fs::metadata(p).map(|m| m.is_file()).unwrap_or(false))
        .collect()
}

fn read_ssh_config_bounded(path: &std::path::Path) -> Option<String> {
    use std::io::Read;
    let f = std::fs::File::open(path).ok()?;
    if !f.metadata().ok()?.is_file() {
        return None;
    }
    let mut buf = Vec::new();
    f.take((MAX_SSH_CONFIG_FILE_BYTES as u64) + 1)
        .read_to_end(&mut buf)
        .ok()?;
    if buf.len() > MAX_SSH_CONFIG_FILE_BYTES {
        return None;
    }
    String::from_utf8(buf).ok()
}

fn empty_ssh_host_config(alias: &str) -> SshHostConfig {
    SshHostConfig {
        host_alias: alias.to_owned(),
        hostname: String::new(),
        user: String::new(),
        port: 0,
        identity_file: String::new(),
        identity_files: Vec::new(),
        proxy_jump: String::new(),
        forward_agent: None,
        control_master: None,
        control_path: None,
        control_persist: None,
        connect_timeout: None,
        batch_mode: None,
        strict_host_key_checking: None,
        local_forwards: Vec::new(),
        remote_forwards: Vec::new(),
        dynamic_forwards: Vec::new(),
    }
}

fn finalize_ssh_host_config(res: &mut SshHostConfig, alias: &str) {
    if res.hostname.is_empty() {
        res.hostname = alias.to_owned();
    }
    if res.port == 0 {
        res.port = 4242;
    }
}

#[cold]
#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn apply_ssh_config_text(
    config_text: &str,
    alias: &str,
    res: &mut SshHostConfig,
    root_base_dir: Option<&std::path::Path>,
    current_dir: Option<&std::path::Path>,
    depth: usize,
    active_stack: &mut Vec<std::path::PathBuf>,
    files_read: &mut usize,
) {
    let mut active = true;
    for line in config_text.lines() {
        let Some((key, args)) = parse_ssh_config_line(line) else {
            continue;
        };
        if key == "host" {
            active = match_pattern_iter(
                args.iter()
                    .flat_map(|a| a.split(','))
                    .filter(|s| !s.is_empty()),
                alias,
                false,
            );
            continue;
        }
        if key == "match" {
            active = false;
            continue;
        }
        if !active {
            continue;
        }
        if key == "include" {
            if depth >= MAX_SSH_CONFIG_INCLUDE_DEPTH {
                continue;
            }
            let Some(root_dir) = root_base_dir else {
                continue;
            };
            for pat in &args {
                let mut matched = expand_include_glob(pat, root_dir);
                if matched.is_empty() {
                    if let Some(cur_dir) = current_dir {
                        if cur_dir != root_dir {
                            matched = expand_include_glob(pat, cur_dir);
                        }
                    }
                }
                for inc_path in matched {
                    if *files_read >= MAX_SSH_CONFIG_INCLUDE_FILES {
                        break;
                    }
                    let Ok(canon) = std::fs::canonicalize(&inc_path) else {
                        continue;
                    };
                    if active_stack.contains(&canon) {
                        continue;
                    }
                    let Some(inc_text) = read_ssh_config_bounded(&canon) else {
                        continue;
                    };
                    *files_read += 1;
                    active_stack.push(canon.clone());
                    apply_ssh_config_text(
                        &inc_text,
                        alias,
                        res,
                        Some(root_dir),
                        canon.parent(),
                        depth + 1,
                        active_stack,
                        files_read,
                    );
                    active_stack.pop();
                }
            }
            continue;
        }

        let val = &args[0];
        match key.as_str() {
            "hostname" if res.hostname.is_empty() => res.hostname = val.clone(),
            "user" if res.user.is_empty() => res.user = val.clone(),
            "port" if res.port == 0 => {
                if let Ok(p) = val.parse::<u16>() {
                    if p > 0 {
                        res.port = p;
                    }
                }
            }
            "identityfile" => {
                if res.identity_file.is_empty() {
                    res.identity_file = val.clone();
                }
                res.identity_files.push(val.clone());
            }
            "proxyjump" if res.proxy_jump.is_empty() => res.proxy_jump = val.clone(),
            "forwardagent" if res.forward_agent.is_none() => {
                res.forward_agent = parse_ssh_yes_no(val);
            }
            "controlmaster" if res.control_master.is_none() => {
                let lc = val.to_ascii_lowercase();
                if matches!(lc.as_str(), "yes" | "no" | "auto" | "autoask" | "ask") {
                    res.control_master = Some(lc);
                }
            }
            "controlpath" if res.control_path.is_none() => {
                res.control_path = Some(val.clone());
            }
            "controlpersist" if res.control_persist.is_none() => {
                res.control_persist = Some(val.clone());
            }
            "connecttimeout" if res.connect_timeout.is_none() => {
                if let Ok(secs) = val.parse::<u64>() {
                    if secs > 0 {
                        res.connect_timeout = Some(secs);
                    }
                }
            }
            "batchmode" if res.batch_mode.is_none() => {
                res.batch_mode = parse_ssh_yes_no(val);
            }
            "stricthostkeychecking" if res.strict_host_key_checking.is_none() => {
                res.strict_host_key_checking = Some(val.to_ascii_lowercase());
            }
            "localforward" => {
                let spec = if args.len() >= 2 {
                    format!("{}:{}", args[0], args[1])
                } else {
                    val.clone()
                };
                res.local_forwards.push(spec);
            }
            "remoteforward" => {
                let spec = if args.len() >= 2 {
                    format!("{}:{}", args[0], args[1])
                } else {
                    val.clone()
                };
                res.remote_forwards.push(spec);
            }
            "dynamicforward" => {
                res.dynamic_forwards.push(val.clone());
            }
            _ => {}
        }
    }
}

#[cold]
#[inline(never)]
pub fn resolve_ssh_config(config_text: &str, alias: &str) -> SshHostConfig {
    let mut res = empty_ssh_host_config(alias);
    let mut stack = Vec::new();
    let mut files_read = 0usize;
    apply_ssh_config_text(config_text, alias, &mut res, None, None, 0, &mut stack, &mut files_read);
    finalize_ssh_host_config(&mut res, alias);
    res
}

/// Resolve an `ssh_config(5)` text with `Include` patterns expanded relative to `base_dir`
/// (supporting `~/`, `*`/`?` globbing, depth <= 8, and canonical-path cycle detection).
#[cold]
#[inline(never)]
pub fn resolve_ssh_config_in_dir(
    config_text: &str,
    base_dir: &std::path::Path,
    alias: &str,
) -> SshHostConfig {
    let mut res = empty_ssh_host_config(alias);
    let mut stack = Vec::new();
    let mut files_read = 0usize;
    apply_ssh_config_text(
        config_text,
        alias,
        &mut res,
        Some(base_dir),
        Some(base_dir),
        0,
        &mut stack,
        &mut files_read,
    );
    finalize_ssh_host_config(&mut res, alias);
    res
}

/// Read an OpenSSH config file (e.g. `~/.ssh/config`) and resolve `alias` with full `Include`
/// globbing, bounded recursion depth (`<= 8`), canonical-path cycle protection, negated `Host`
/// patterns, and first-match-wins scalar precedence.
#[cold]
#[inline(never)]
pub fn lookup_ssh_config(config_path: &std::path::Path, alias: &str) -> SshHostConfig {
    let mut res = empty_ssh_host_config(alias);
    if let Some(txt) = read_ssh_config_bounded(config_path) {
        let mut stack = Vec::new();
        if let Ok(canon) = std::fs::canonicalize(config_path) {
            stack.push(canon);
        }
        let base_dir = config_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| std::path::Path::new("."));
        let mut files_read = 1usize;
        apply_ssh_config_text(
            &txt,
            alias,
            &mut res,
            Some(base_dir),
            Some(base_dir),
            0,
            &mut stack,
            &mut files_read,
        );
    }
    finalize_ssh_host_config(&mut res, alias);
    res
}

fn match_hashed_known_host(entry: &str, candidate_lc: &str) -> bool {
    let Some(rest) = entry.strip_prefix("|1|") else {
        return false;
    };
    let Some((salt_b64, hash_b64)) = rest.split_once('|') else {
        return false;
    };
    let Ok(salt) = base64_decode(salt_b64) else {
        return false;
    };
    let Ok(expected) = base64_decode(hash_b64) else {
        return false;
    };
    if salt.is_empty() || expected.len() != 20 {
        return false;
    }
    let got = hmac_sha1(&salt, candidate_lc.as_bytes());
    bool::from(got.as_slice().ct_eq(expected.as_slice()))
}

fn known_host_field_matches(hosts_field: &str, candidate_lc: &str) -> bool {
    if hosts_field.starts_with("|1|") {
        return match_hashed_known_host(hosts_field, candidate_lc);
    }
    match_pattern_iter(
        hosts_field.split(',').filter(|h| !h.is_empty()),
        candidate_lc,
        true,
    )
}

fn parse_known_host_line(line: &str) -> Option<(bool, &str, [u8; 32])> {
    let t = line.trim();
    if t.is_empty() || t.starts_with('#') {
        return None;
    }
    let toks = split_horiz_quote_aware(t).ok()?;
    if toks.len() < 3 {
        return None;
    }
    let (is_revoked, idx) = match toks[0] {
        "@revoked" => (true, 1),
        "@cert-authority" => return None,
        _ => (false, 0),
    };
    if idx + 2 >= toks.len() {
        return None;
    }
    let pinned = parse_openssh_ed25519_algo_b64(toks[idx + 1], toks[idx + 2]).ok()?;
    Some((is_revoked, toks[idx], pinned))
}

#[inline(never)]
fn known_host_targets(host: &str, port: u16) -> Result<(String, String), OpenSshError> {
    if host.is_empty() || port == 0 || host.bytes().any(|b| b <= 0x20 || b == 0x7F) {
        return Err(OpenSshError::BadTargetSpec);
    }
    let host_lc = host.to_ascii_lowercase();
    let port_target = if port == 22 {
        host_lc.clone()
    } else {
        let mut s = String::with_capacity(host_lc.len() + 9);
        s.push('[');
        s.push_str(&host_lc);
        s.push_str("]:");
        crate::v03_ops::push_u64_str(&mut s, port as u64);
        s
    };
    Ok((host_lc, port_target))
}

#[cold]
#[inline(never)]
pub fn verify_known_hosts(
    known_hosts_text: &str,
    host: &str,
    port: u16,
    server_pub: &[u8; 32],
) -> Result<(), OpenSshError> {
    let (host_lc, port_target) = known_host_targets(host, port)?;
    let (mut port_revoked, mut port_matched, mut port_had_any) = (false, false, false);
    let (mut bare_revoked, mut bare_matched, mut bare_had_any) = (false, false, false);

    for line in known_hosts_text.lines() {
        let Some((is_revoked, hosts_field, pinned)) = parse_known_host_line(line) else {
            continue;
        };
        let same = ct_eq_32(&pinned, server_pub);
        if known_host_field_matches(hosts_field, &port_target) {
            if is_revoked {
                if same {
                    port_revoked = true;
                }
            } else {
                port_had_any = true;
                if same {
                    port_matched = true;
                }
            }
        }
        if port != 22 && known_host_field_matches(hosts_field, &host_lc) {
            if is_revoked {
                if same {
                    bare_revoked = true;
                }
            } else {
                bare_had_any = true;
                if same {
                    bare_matched = true;
                }
            }
        }
    }

    if port_revoked || bare_revoked {
        return Err(OpenSshError::HostKeyRevoked);
    }
    if port_had_any {
        return if port_matched {
            Ok(())
        } else {
            Err(OpenSshError::HostKeyMismatch)
        };
    }
    if bare_had_any {
        return if bare_matched {
            Ok(())
        } else {
            Err(OpenSshError::HostKeyMismatch)
        };
    }
    Err(OpenSshError::UnknownHostKey)
}

/// Look up a unique non-revoked Ed25519 host key for `host:port` in `known_hosts`.
/// Respects `[host]:port` precedence over bare `host`, rejects revoked keys, and fails
/// closed if multiple distinct non-revoked keys are pinned for the same host.
#[cold]
#[inline(never)]
pub fn lookup_known_host_ed25519(
    known_hosts_text: &str,
    host: &str,
    port: u16,
) -> Result<Option<[u8; 32]>, OpenSshError> {
    let (host_lc, port_target) = known_host_targets(host, port)?;
    let mut port_keys: Vec<[u8; 32]> = Vec::new();
    let mut bare_keys: Vec<[u8; 32]> = Vec::new();
    let mut revoked: Vec<[u8; 32]> = Vec::new();

    for line in known_hosts_text.lines() {
        let Some((is_revoked, hosts_field, pinned)) = parse_known_host_line(line) else {
            continue;
        };
        let m_port = known_host_field_matches(hosts_field, &port_target);
        let m_bare = port != 22 && known_host_field_matches(hosts_field, &host_lc);
        if is_revoked && (m_port || m_bare) {
            revoked.push(pinned);
        } else if m_port {
            port_keys.push(pinned);
        } else if m_bare {
            bare_keys.push(pinned);
        }
    }

    let cands = if !port_keys.is_empty() {
        port_keys
    } else {
        bare_keys
    };
    let mut chosen: Option<[u8; 32]> = None;
    for k in cands {
        if revoked.iter().any(|r| ct_eq_32(r, &k)) {
            return Err(OpenSshError::HostKeyRevoked);
        }
        if let Some(prev) = chosen {
            if !ct_eq_32(&prev, &k) {
                return Err(OpenSshError::HostKeyMismatch);
            }
        } else {
            chosen = Some(k);
        }
    }
    Ok(chosen)
}

/// Strict enrollment/revalidation check: enforces both `verify_known_hosts` (catching `@revoked`
/// even when no non-revoked pin exists) and `lookup_known_host_ed25519` uniqueness (rejecting
/// conflicting multiple non-revoked keys for the same `(host, port)` regardless of line order).
#[cold]
#[inline(never)]
pub fn verify_known_hosts_unique(
    known_hosts_text: &str,
    host: &str,
    port: u16,
    server_pub: &[u8; 32],
) -> Result<(), OpenSshError> {
    let direct = verify_known_hosts(known_hosts_text, host, port, server_pub);
    if matches!(direct, Err(OpenSshError::HostKeyRevoked)) {
        return Err(OpenSshError::HostKeyRevoked);
    }
    let unique = lookup_known_host_ed25519(known_hosts_text, host, port)?;
    match (direct, unique) {
        (Ok(()), Some(k)) if ct_eq_32(&k, server_pub) => Ok(()),
        (Err(OpenSshError::UnknownHostKey), None) => Err(OpenSshError::UnknownHostKey),
        _ => Err(OpenSshError::HostKeyMismatch),
    }
}

/// Format OpenSSH `SHA256:<unpadded-base64>` fingerprint (matches `ssh-keygen -lf`).
#[cold]
#[inline(never)]
pub fn format_openssh_fingerprint_sha256(pub_key: &[u8; 32]) -> String {
    let blob = encode_openssh_ed25519_blob(pub_key);
    let digest = Sha256::digest(&blob);
    let b64 = base64_encode(&digest);
    let mut s = String::with_capacity(7 + b64.len());
    s.push_str("SHA256:");
    s.push_str(b64.trim_end_matches('='));
    s
}

/// Format OpenSSH `SHA256:<unpadded-base64>` fingerprint for a FIDO2 `sk-ssh-ed25519@openssh.com` key.
#[cold]
#[inline(never)]
pub fn format_openssh_sk_fingerprint_sha256(
    pub_key: &[u8; 32],
    application: &str,
) -> Result<String, OpenSshError> {
    let blob = encode_openssh_sk_ed25519_blob(pub_key, application)?;
    let digest = Sha256::digest(&blob);
    let b64 = base64_encode(&digest);
    let mut s = String::with_capacity(7 + b64.len());
    s.push_str("SHA256:");
    s.push_str(b64.trim_end_matches('='));
    Ok(s)
}

fn is_safe_known_host_name(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= 255
        && !host.bytes().any(|b| {
            b <= 0x20
                || b >= 0x7F
                || matches!(b, b',' | b'*' | b'?' | b'!' | b'[' | b']' | b'|' | b'#' | b'@')
        })
}

const MAX_TRUST_FILE_BYTES: usize = 1_048_576;

/// Resolve a trust file path fail-closed.
/// - Truly absent path -> `Ok((path, false))`
/// - Regular file (<= 1 MiB) -> `Ok((path, true))`
/// - Symlink to an existing regular file (<= 1 MiB) -> `Ok((canonical_target, true))` so atomic
///   writes replace the target file in place and preserve the symlink itself.
/// - Dangling symlink, symlink loop, directory, non-regular file (FIFO/device), or > 1 MiB -> `Err`.
#[cold]
#[inline(never)]
fn resolve_trust_target(
    path: &std::path::Path,
    name: &str,
) -> Result<(std::path::PathBuf, bool), String> {
    match std::fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok((path.to_path_buf(), false)),
        Err(e) => Err(format!("stat {name}: {e}")),
        Ok(m) if m.file_type().is_symlink() => {
            let resolved = std::fs::canonicalize(path)
                .map_err(|e| format!("{name} symlink target invalid: {e}"))?;
            let tm =
                std::fs::metadata(&resolved).map_err(|e| format!("stat {name} target: {e}"))?;
            if tm.is_dir() {
                return Err(format!("{name} path is a directory"));
            }
            if !tm.is_file() {
                return Err(format!("{name} path is not a regular file"));
            }
            if tm.len() > MAX_TRUST_FILE_BYTES as u64 {
                return Err(format!("{name} exceeds 1 MiB safety limit"));
            }
            Ok((resolved, true))
        }
        Ok(m) if m.is_dir() => Err(format!("{name} path is a directory")),
        Ok(m) if !m.is_file() => Err(format!("{name} path is not a regular file")),
        Ok(m) if m.len() > MAX_TRUST_FILE_BYTES as u64 => {
            Err(format!("{name} exceeds 1 MiB safety limit"))
        }
        Ok(_) => Ok((path.to_path_buf(), true)),
    }
}

/// Strictly read an existing `known_hosts` file up to 1 MiB.
/// Returns `Ok(String::new())` ONLY when the file does not exist; fails closed on directories,
/// dangling/invalid symlinks, non-regular files, oversized files (>1 MiB), permission errors,
/// or invalid UTF-8 so a revoked pin can never be silently bypassed.
#[cold]
#[inline(never)]
pub fn read_known_hosts_strict(path: &std::path::Path) -> Result<String, String> {
    read_trust_file(path, "known_hosts")
}

fn read_trust_file(path: &std::path::Path, name: &str) -> Result<String, String> {
    let (target, exists) = resolve_trust_target(path, name)?;
    if !exists {
        return Ok(String::new());
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let f = opts
        .open(&target)
        .map_err(|e| format!("open {name}: {e}"))?;
    if !f
        .metadata()
        .map_err(|e| format!("stat {name}: {e}"))?
        .is_file()
    {
        return Err(format!("{name} path is not a regular file"));
    }
    let mut buf = Vec::new();
    use std::io::Read;
    f.take((MAX_TRUST_FILE_BYTES as u64) + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("read {name}: {e}"))?;
    if buf.len() > MAX_TRUST_FILE_BYTES {
        return Err(format!("{name} exceeds 1 MiB safety limit"));
    }
    String::from_utf8(buf).map_err(|_| format!("{name} is not valid UTF-8"))
}

/// Atomically append one or more `(host, port)` Ed25519 pins to `known_hosts` under an exclusive
/// directory lock (Unix `flock`), revalidating every port against the latest on-disk trust file
/// (rejecting `@revoked`, mismatched, or conflicting pins introduced concurrently), preserving
/// symlinks and file permissions, ignoring `SIGXFSZ` so `EFBIG` triggers cleanup cleanly, and
/// committing via exclusive temp file + `sync_all` + `rename`.
#[cold]
#[inline(never)]
pub fn append_known_hosts_ed25519_atomic(
    path: &std::path::Path,
    host: &str,
    ports: &[u16],
    pub_key: &[u8; 32],
) -> Result<(), String> {
    append_known_hosts_ed25519_atomic_checked(path, host, &[], ports, pub_key)
}

/// Same atomic locked commit as [`append_known_hosts_ed25519_atomic`], additionally requiring
/// every port in `required_existing_ports` to ALREADY be present and uniquely pinned to `pub_key`
/// under the directory lock (failing closed if a prior pin was deleted, truncated, replaced,
/// revoked, or retargeted away while waiting on the lock).
#[cold]
#[inline(never)]
pub fn append_known_hosts_ed25519_atomic_checked(
    path: &std::path::Path,
    host: &str,
    required_existing_ports: &[u16],
    ports: &[u16],
    pub_key: &[u8; 32],
) -> Result<(), String> {
    if !is_safe_known_host_name(host) {
        return Err("invalid host/port for known_hosts".into());
    }
    for &p in required_existing_ports {
        if p == 0 {
            return Err("invalid host/port for known_hosts".into());
        }
    }
    let mut uniq_ports: Vec<u16> = Vec::with_capacity(ports.len());
    for &p in ports {
        if p == 0 {
            return Err("invalid host/port for known_hosts".into());
        }
        if !uniq_ports.contains(&p) {
            uniq_ports.push(p);
        }
    }
    if uniq_ports.is_empty() && required_existing_ports.is_empty() {
        return Ok(());
    }

    edit_trust_file(path, "known_hosts", |existing| {
        for &p in required_existing_ports {
            verify_known_hosts_unique(existing, host, p, pub_key).map_err(|e| e.to_string())?;
        }
        let mut to_add: Vec<u16> = Vec::with_capacity(uniq_ports.len());
        for &p in &uniq_ports {
            match verify_known_hosts_unique(existing, host, p, pub_key) {
                Ok(()) => {}
                Err(OpenSshError::UnknownHostKey) => to_add.push(p),
                Err(e) => return Err(e.to_string()),
            }
        }
        if to_add.is_empty() {
            return Ok(None);
        }

        let host_lc = host.to_ascii_lowercase();
        let pub_line = format_openssh_ed25519_pub(pub_key, "");
        let mut combined = String::with_capacity(
            existing.len() + to_add.len() * (host_lc.len() + pub_line.len() + 16),
        );
        combined.push_str(existing);
        if !combined.is_empty() && !combined.ends_with('\n') {
            combined.push('\n');
        }
        for p in to_add {
            if p == 22 {
                combined.push_str(&host_lc);
            } else {
                combined.push('[');
                combined.push_str(&host_lc);
                combined.push_str("]:");
                crate::v03_ops::push_u64_str(&mut combined, p as u64);
            }
            combined.push(' ');
            combined.push_str(&pub_line);
            combined.push('\n');
        }
        Ok(Some(combined))
    })?;
    Ok(())
}

// Lock the resolved directory across the read, policy decision and atomic replacement.
// None means the operation was idempotent and leaves the inode untouched.
fn edit_trust_file(
    path: &std::path::Path,
    name: &str,
    edit: impl FnOnce(&str) -> Result<Option<String>, String>,
) -> Result<bool, String> {
    // Resolve target and acquire exclusive directory lock on Unix, retrying if a symlink
    // retargeted to a different parent directory between resolution and lock acquisition.
    #[cfg(unix)]
    let (_dir_lock, target) = {
        use std::os::unix::fs::MetadataExt;
        use std::os::unix::io::AsRawFd;
        let mut attempts = 0u8;
        loop {
            attempts += 1;
            if attempts > 8 {
                return Err(format!("{name} target changed concurrently; retry"));
            }
            let (pre_target, _) = resolve_trust_target(path, name)?;
            if let Some(parent) = pre_target.parent() {
                if !parent.as_os_str().is_empty() && !parent.exists() {
                    crate::v03_ops::create_dir_all_mode(parent, 0o700)
                        .map_err(|e| format!("create {name} dir: {e}"))?;
                }
            }
            let lock_dir = match pre_target.parent() {
                Some(p) if !p.as_os_str().is_empty() => p,
                _ => std::path::Path::new("."),
            };
            let df = std::fs::File::open(lock_dir).map_err(|e| format!("open {name} dir: {e}"))?;
            loop {
                let rc = unsafe { libc::flock(df.as_raw_fd(), libc::LOCK_EX) };
                if rc == 0 {
                    break;
                }
                let err = std::io::Error::last_os_error();
                if err.kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(format!("lock {name} dir: {err}"));
            }
            // Re-resolve while holding the lock and verify the locked fd matches the current
            // target's parent directory inode (st_dev, st_ino).
            let (cur_target, _) = resolve_trust_target(path, name)?;
            let cur_parent = match cur_target.parent() {
                Some(p) if !p.as_os_str().is_empty() => p,
                _ => std::path::Path::new("."),
            };
            let lock_meta = df
                .metadata()
                .map_err(|e| format!("stat {name} lock dir: {e}"))?;
            let cur_meta = std::fs::metadata(cur_parent)
                .map_err(|e| format!("stat {name} target dir: {e}"))?;
            if lock_meta.dev() == cur_meta.dev() && lock_meta.ino() == cur_meta.ino() {
                break (df, cur_target);
            }
        }
    };

    #[cfg(windows)]
    let (_win_lock, target) = {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::Storage::FileSystem::{
            LockFileEx, UnlockFileEx, LOCKFILE_EXCLUSIVE_LOCK,
        };
        use windows_sys::Win32::System::IO::OVERLAPPED;

        struct WinFileLock(std::fs::File);
        impl Drop for WinFileLock {
            fn drop(&mut self) {
                unsafe {
                    let mut ov: OVERLAPPED = std::mem::zeroed();
                    let _ = UnlockFileEx(self.0.as_raw_handle(), 0, 1, 0, &mut ov);
                }
            }
        }

        let (pre_target, _) = resolve_trust_target(path, name)?;
        if let Some(parent) = pre_target.parent() {
            if !parent.as_os_str().is_empty() && !parent.exists() {
                crate::v03_ops::create_dir_all_mode(parent, 0o700)
                    .map_err(|e| format!("create {name} dir: {e}"))?;
            }
        }
        let lock_path = match pre_target.parent() {
            Some(p) if !p.as_os_str().is_empty() => p.join(".mote_known_hosts.lock"),
            _ => std::path::PathBuf::from(".mote_known_hosts.lock"),
        };
        let lf = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .open(&lock_path)
            .map_err(|e| format!("open {name} lock: {e}"))?;
        let ok = unsafe {
            let mut ov: OVERLAPPED = std::mem::zeroed();
            LockFileEx(
                lf.as_raw_handle(),
                LOCKFILE_EXCLUSIVE_LOCK,
                0,
                1,
                0,
                &mut ov,
            )
        };
        if ok == 0 {
            return Err(format!("lock {name}: {}", std::io::Error::last_os_error()));
        }
        let (cur_target, _) = resolve_trust_target(path, name)?;
        let lock = WinFileLock(lf);
        if pre_target.parent() != cur_target.parent() {
            return Err(format!("{name} target changed concurrently; retry"));
        }
        (lock, cur_target)
    };

    #[cfg(not(any(unix, windows)))]
    let target = {
        let (pre_target, _) = resolve_trust_target(path, name)?;
        if let Some(parent) = pre_target.parent() {
            if !parent.as_os_str().is_empty() && !parent.exists() {
                crate::v03_ops::create_dir_all_mode(parent, 0o700)
                    .map_err(|e| format!("create {name} dir: {e}"))?;
            }
        }
        pre_target
    };

    let existing = read_trust_file(&target, name)?;
    let Some(combined) = edit(&existing)? else {
        return Ok(false);
    };
    if combined.len() > MAX_TRUST_FILE_BYTES {
        return Err(format!("{name} exceeds 1 MiB safety limit"));
    }

    let fname = target
        .file_name()
        .ok_or_else(|| format!("invalid {name} file path"))?;
    let suffix = crate::crypto::random_bytes::<8>().map_err(|e| e.to_string())?;
    let mut tmp_name = std::ffi::OsString::from(".");
    tmp_name.push(fname);
    tmp_name.push(".mote.");
    tmp_name.push(crate::varint::hex_encode(&suffix));
    tmp_name.push(".tmp");
    let tmp_path = match target.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.join(tmp_name),
        _ => std::path::PathBuf::from(tmp_name),
    };

    struct TmpGuard(Option<std::path::PathBuf>);
    impl Drop for TmpGuard {
        fn drop(&mut self) {
            if let Some(p) = self.0.take() {
                let _ = std::fs::remove_file(p);
            }
        }
    }

    #[cfg(unix)]
    struct SigxfszGuard(libc::sighandler_t);
    #[cfg(unix)]
    impl Drop for SigxfszGuard {
        fn drop(&mut self) {
            if self.0 != libc::SIG_ERR {
                unsafe {
                    libc::signal(libc::SIGXFSZ, self.0);
                }
            }
        }
    }
    #[cfg(unix)]
    let _sigxfsz_guard = SigxfszGuard(unsafe { libc::signal(libc::SIGXFSZ, libc::SIG_IGN) });

    let mut f = crate::pty_sys::create_exclusive_file_0600(&tmp_path)
        .map_err(|e| format!("create {name} tmp: {e}"))?;
    let mut guard = TmpGuard(Some(tmp_path.clone()));

    f.write_all(combined.as_bytes())
        .map_err(|e| format!("write {name}: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        use std::os::unix::io::AsRawFd;
        // In particular, root editing the packaged root:mote 0640 file must
        // leave it readable by the unprivileged daemon after rename.
        let mode = match std::fs::symlink_metadata(&target) {
            Ok(m) if m.is_file() => {
                let tmp = f.metadata().map_err(|e| format!("stat {name} tmp: {e}"))?;
                if (m.uid(), m.gid()) != (tmp.uid(), tmp.gid())
                    && unsafe { libc::fchown(f.as_raw_fd(), m.uid(), m.gid()) } != 0
                {
                    return Err(format!(
                        "preserve {name} owner: {}",
                        std::io::Error::last_os_error()
                    ));
                }
                m.mode() & 0o777
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => 0o600,
            _ => return Err(format!("could not preserve {name} permissions")),
        };
        f.set_permissions(std::fs::Permissions::from_mode(mode))
            .map_err(|e| format!("preserve {name} mode: {e}"))?;
    }
    f.sync_all().map_err(|e| format!("sync {name}: {e}"))?;
    drop(f);

    if resolve_trust_target(path, name)?.0 != target {
        return Err(format!("{name} target changed concurrently; retry"));
    }
    std::fs::rename(&tmp_path, &target).map_err(|e| format!("replace {name}: {e}"))?;
    guard.0 = None;
    Ok(true)
}

// The daemon also accepts legacy hex public keys. Recognize those in an existing
// file and for revocation, but never enroll a bare hex string (it could be a seed).
struct AuthEntry<'a> {
    fingerprint: String,
    algorithm: &'static str,
    application: Option<String>,
    options: &'a str,
    comment: &'a str,
    body: &'a str,
}

fn parse_auth_entry(line: &str) -> Result<AuthEntry<'_>, OpenSshError> {
    let line = line.trim();
    let (ed, sk) = parse_authorized_keys_all(line)?;
    let (key, algorithm, application, fingerprint) = if let Some(sk) = sk.into_iter().next() {
        let fp = format_openssh_sk_fingerprint_sha256(&sk.pub_key, &sk.application)?;
        (sk.pub_key, SK_ED25519_ALGO, Some(sk.application), fp)
    } else {
        let key = *ed.first().ok_or(OpenSshError::MalformedKey)?;
        (
            key,
            "ssh-ed25519",
            None,
            format_openssh_fingerprint_sha256(&key),
        )
    };
    if ed25519_dalek::VerifyingKey::from_bytes(&key)
        .map_err(|_| OpenSshError::MalformedKey)?
        .is_weak()
    {
        return Err(OpenSshError::MalformedKey);
    }
    let (options, fields) = if line.starts_with(algorithm) || line.len() == 64 {
        ("", line)
    } else {
        let raw = line.as_bytes();
        let mut i = 0usize;
        let mut in_quotes = false;
        while i < raw.len() {
            match raw[i] {
                b'"' => {
                    in_quotes = !in_quotes;
                    i += 1;
                }
                b'\\' if in_quotes && i + 1 < raw.len() => i += 2,
                b' ' | b'\t' if !in_quotes => break,
                _ => i += 1,
            }
        }
        if i >= raw.len() || in_quotes {
            return Err(OpenSshError::MalformedKey);
        }
        (&line[..i], &line[i..])
    };
    let fields = fields.trim_start_matches([' ', '\t']);
    let blob = fields
        .strip_prefix(algorithm)
        .unwrap_or(fields)
        .trim_start_matches([' ', '\t']);
    let comment = blob.find([' ', '\t']).map_or("", |i| &blob[i..]);
    let body = &line[..line.len() - comment.len()];
    Ok(AuthEntry {
        fingerprint,
        algorithm,
        application,
        options,
        comment: comment.trim(),
        body,
    })
}

fn auth_entries(text: &str) -> Result<Vec<(usize, AuthEntry<'_>)>, String> {
    let mut entries = Vec::new();
    for (index, line) in text.lines().enumerate() {
        if line.trim().is_empty() || line.trim_start().starts_with('#') {
            continue;
        }
        if line.chars().any(|c| c.is_control() && c != '\t') {
            return Err(format!(
                "control character in authorized_keys line {}",
                index + 1
            ));
        }
        let entry = parse_auth_entry(line)
            .map_err(|e| format!("invalid authorized_keys line {}: {e}", index + 1))?;
        entries.push((index, entry));
    }
    Ok(entries)
}

pub fn list_authorized_keys(path: &std::path::Path) -> Result<String, String> {
    let text = read_trust_file(path, "authorized_keys")?;
    let mut out = String::new();
    for (_, entry) in auth_entries(&text)? {
        out.push_str(&entry.fingerprint);
        out.push(' ');
        out.push_str(entry.algorithm);
        if let Some(app) = entry.application {
            out.push_str(" application=");
            out.push_str(&app);
        }
        if !entry.options.is_empty() {
            out.push_str(" options=");
            out.push_str(entry.options);
        }
        if !entry.comment.is_empty() {
            out.push_str(" comment=");
            out.push_str(entry.comment);
        }
        out.push('\n');
    }
    Ok(out)
}

fn check_public_input(value: &str) -> Result<(), String> {
    if value.chars().any(char::is_control) || value.contains("PRIVATE KEY") {
        return Err(
            "expected one public key line without private material or control characters".into(),
        );
    }
    Ok(())
}

/// Accept one public line or a .pub file with at most one final LF/CRLF.
pub fn add_authorized_key(
    path: &std::path::Path,
    input: &str,
    comment: Option<&str>,
) -> Result<bool, String> {
    check_public_input(input)?;
    let file;
    let line = if input.ends_with(".pub")
        && !input
            .split_whitespace()
            .take(2)
            .any(|s| matches!(s, "ssh-ed25519" | SK_ED25519_ALGO))
    {
        file = read_trust_file(std::path::Path::new(input), "public key")?;
        file.strip_suffix("\r\n")
            .or_else(|| file.strip_suffix('\n'))
            .unwrap_or(&file)
    } else {
        input
    };
    check_public_input(line)?;
    if !line.trim().contains(' ') {
        return Err("expected an OpenSSH Ed25519 or SK public key line or .pub file".into());
    }
    let entry = parse_auth_entry(line).map_err(|e| format!("invalid public key: {e}"))?;
    let mut new_line = entry.body.to_owned();
    let label = comment.unwrap_or(entry.comment);
    check_public_input(label)?;
    if !label.trim().is_empty() {
        new_line.push(' ');
        new_line.push_str(label.trim());
    }
    // An override must still parse with the daemon's quote-aware lexer.
    parse_auth_entry(&new_line).map_err(|e| format!("invalid public key comment: {e}"))?;
    edit_trust_file(path, "authorized_keys", |existing| {
        if auth_entries(existing)?
            .iter()
            .any(|(_, k)| k.fingerprint == entry.fingerprint)
        {
            return Ok(None);
        }
        let mut updated = existing.to_owned();
        if !updated.is_empty() && !updated.ends_with('\n') {
            updated.push('\n');
        }
        updated.push_str(&new_line);
        updated.push('\n');
        Ok(Some(updated))
    })
}

/// Remove all copies of one distinct identity, including old duplicate lines.
/// A prefix must identify exactly one identity even with --force.
pub fn revoke_authorized_key(
    path: &std::path::Path,
    selector: &str,
    force: bool,
) -> Result<bool, String> {
    check_public_input(selector)?;
    let fp = if let Some(prefix) = selector.strip_prefix("SHA256:") {
        if prefix.is_empty()
            || !prefix
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/'))
        {
            return Err("expected a nonempty SHA256: fingerprint prefix".into());
        }
        selector.to_owned()
    } else if let Ok(entry) = parse_auth_entry(selector) {
        entry.fingerprint
    } else if let Ok(key) = parse_openssh_ed25519_algo_b64("ssh-ed25519", selector) {
        // Also accept the raw base64 field copied from an OpenSSH public line.
        format_openssh_fingerprint_sha256(&key)
    } else {
        let sk = base64_decode(selector)
            .and_then(|blob| parse_openssh_sk_ed25519_blob(&blob))
            .map_err(|_| "expected SHA256: fingerprint or public key")?;
        format_openssh_sk_fingerprint_sha256(&sk.pub_key, &sk.application)
            .map_err(|e| e.to_string())?
    };
    let mut emptied = false;
    edit_trust_file(path, "authorized_keys", |existing| {
        let entries = auth_entries(existing)?;
        let mut matches = entries
            .iter()
            .filter(|(_, k)| k.fingerprint.starts_with(&fp))
            .peekable();
        let first = matches
            .peek()
            .ok_or("no matching authorized key")?
            .1
            .fingerprint
            .as_str();
        let mut updated = String::new();
        let mut removed = 0;
        for (index, line) in existing.split_inclusive('\n').enumerate() {
            if let Some((_, key)) = matches.next_if(|(n, _)| *n == index) {
                if key.fingerprint != first {
                    return Err("ambiguous fingerprint prefix; use the full fingerprint".into());
                }
                removed += 1;
            } else {
                updated.push_str(line);
            }
        }
        emptied = entries.len() == removed;
        if emptied && !force {
            return Err("refusing to remove the last key without --force".into());
        }
        Ok(Some(updated))
    })?;
    Ok(emptied)
}

/// Append a trusted Ed25519 host key entry to `known_hosts` (0600 file, 0700 parent dir on Unix).
#[inline(never)]
pub fn append_known_host_ed25519(
    path: &std::path::Path,
    host: &str,
    port: u16,
    pub_key: &[u8; 32],
) -> Result<(), String> {
    append_known_hosts_ed25519_atomic(path, host, &[port], pub_key)
}

// ============================================================================
// R19: Strict Target Spec Parser + DNS Resolution
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedTarget {
    pub user: String,
    pub host: String,
    pub port: u16,
}

fn parse_decimal_port(s: &str) -> Result<u16, OpenSshError> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(OpenSshError::BadTargetSpec);
    }
    let p = s.parse::<u16>().map_err(|_| OpenSshError::BadTargetSpec)?;
    if p == 0 {
        return Err(OpenSshError::BadTargetSpec);
    }
    Ok(p)
}

#[cold]
#[inline(never)]
pub fn parse_target_spec(spec: &str, default_port: u16) -> Result<ParsedTarget, OpenSshError> {
    let t = spec.trim();
    if t.is_empty() {
        return Err(OpenSshError::BadTargetSpec);
    }
    let (user, rest) = if let Some((u, r)) = t.split_once('@') {
        if u.is_empty() {
            return Err(OpenSshError::BadTargetSpec);
        }
        (u.to_owned(), r)
    } else {
        (String::new(), t)
    };
    let (host, port) = if let Some(after_open) = rest.strip_prefix('[') {
        let (h, tail) = after_open.split_once(']').ok_or(OpenSshError::BadTargetSpec)?;
        let p = if tail.is_empty() {
            default_port
        } else if let Some(ps) = tail.strip_prefix(':') {
            parse_decimal_port(ps)?
        } else {
            return Err(OpenSshError::BadTargetSpec);
        };
        (h.to_owned(), p)
    } else if let Some((h, ps)) = rest.split_once(':') {
        (h.to_owned(), parse_decimal_port(ps)?)
    } else {
        (rest.to_owned(), default_port)
    };
    if host.is_empty()
        || port == 0
        || host.bytes().any(|b| b <= 0x20 || b == 0x7F)
        || user.bytes().any(|b| b <= 0x20 || b == 0x7F)
    {
        return Err(OpenSshError::BadTargetSpec);
    }
    Ok(ParsedTarget { user, host, port })
}

/// Parse an OpenSSH-style `-L`/`-R` forward specification (`[bind_ip:]port:dst_host:dst_port`),
/// supporting bracketed IPv6 addresses for `bind_ip` and `dst_host` (e.g. `8080:[::1]:6379`,
/// `[::1]:8080:[::1]:6379`, `127.0.0.1:8080:[::1]:6379`) and stripping enclosing `[` `]`.
#[cold]
#[inline(never)]
pub fn parse_fwd_spec(spec: &str) -> Result<(String, u16, String, u16), &'static str> {
    let mut parts: Vec<(&str, bool)> = Vec::with_capacity(4);
    let bytes = spec.as_bytes();
    let mut i = 0usize;
    loop {
        if parts.len() >= 4 {
            return Err("forward spec must be [bind_ip:]port:dst_host:dst_port");
        }
        if i < bytes.len() && bytes[i] == b'[' {
            let inner_start = i + 1;
            let mut j = inner_start;
            while j < bytes.len() && bytes[j] != b']' {
                if bytes[j] == b'[' {
                    return Err("malformed bracketed IPv6 address in forward spec");
                }
                j += 1;
            }
            if j >= bytes.len() || j == inner_start {
                return Err("malformed bracketed IPv6 address in forward spec");
            }
            let inner = &spec[inner_start..j];
            if inner.parse::<std::net::Ipv6Addr>().is_err() {
                return Err("invalid bracketed IPv6 address in forward spec");
            }
            parts.push((inner, true));
            i = j + 1;
            if i == bytes.len() {
                break;
            }
            if bytes[i] != b':' {
                return Err("malformed bracketed IPv6 address in forward spec");
            }
            i += 1;
        } else {
            let start = i;
            while i < bytes.len() && bytes[i] != b':' {
                if bytes[i] == b'[' || bytes[i] == b']' {
                    return Err("malformed bracket in forward spec");
                }
                i += 1;
            }
            parts.push((&spec[start..i], false));
            if i == bytes.len() {
                break;
            }
            i += 1;
        }
    }

    let (bind_ip, bind_p_tok, dst_h, dst_p_tok) = match parts.as_slice() {
        [a, b, c] => (("127.0.0.1", false), *a, *b, *c),
        [a, b, c, d] => (*a, *b, *c, *d),
        _ => return Err("forward spec must be [bind_ip:]port:dst_host:dst_port"),
    };
    if bind_p_tok.1 || dst_p_tok.1 {
        return Err("invalid port");
    }
    let bind_p = bind_p_tok.0.parse::<u16>().map_err(|_| "invalid port")?;
    let dst_p = dst_p_tok.0.parse::<u16>().map_err(|_| "invalid port")?;
    if bind_ip.0.is_empty() || dst_h.0.is_empty() || dst_p == 0 {
        return Err("invalid forward spec");
    }
    let canon_host = |tok: (&str, bool)| -> String {
        if tok.1 {
            tok.0
                .parse::<std::net::Ipv6Addr>()
                .map(|v6| v6.to_string())
                .unwrap_or_else(|_| tok.0.to_owned())
        } else {
            tok.0.to_owned()
        }
    };
    Ok((canon_host(bind_ip), bind_p, canon_host(dst_h), dst_p))
}

#[cold]
#[inline(never)]
pub fn resolve_host_addr(host: &str, port: u16) -> Result<SocketAddr, OpenSshError> {
    (host, port)
        .to_socket_addrs()
        .map_err(|_| OpenSshError::DnsResolutionFailed)?
        .next()
        .ok_or(OpenSshError::DnsResolutionFailed)
}

// ============================================================================
// R20: Strict RFC 9987 `SSH_AUTH_SOCK` (`ssh-agent`) Client
// ============================================================================

#[cfg(unix)]
mod agent_imp {
    use super::*;
    use std::io::{Read, Write};
    use std::os::unix::net::UnixStream;
    use std::time::Duration;

    const SSH_AGENTC_REQUEST_IDENTITIES: u8 = 11;
    const SSH_AGENT_IDENTITIES_ANSWER: u8 = 12;
    const SSH_AGENTC_SIGN_REQUEST: u8 = 13;
    const SSH_AGENT_SIGN_RESPONSE: u8 = 14;
    const SSH_AGENT_READ_TIMEOUT: Duration = Duration::from_secs(15);
    const SSH_AGENT_WRITE_TIMEOUT: Duration = Duration::from_secs(5);

    #[cold]
    #[inline(never)]
    fn agent_roundtrip(sock_path: &str, req_body: &[u8]) -> Result<Vec<u8>, OpenSshError> {
        if req_body.is_empty() || req_body.len() > 262_144 {
            return Err(OpenSshError::AgentProtocolError);
        }
        let mut stream =
            UnixStream::connect(sock_path).map_err(|_| OpenSshError::AgentUnavailable)?;
        let _ = stream.set_read_timeout(Some(SSH_AGENT_READ_TIMEOUT));
        let _ = stream.set_write_timeout(Some(SSH_AGENT_WRITE_TIMEOUT));
        let mut frame = Vec::with_capacity(4 + req_body.len());
        frame.extend_from_slice(&(req_body.len() as u32).to_be_bytes());
        frame.extend_from_slice(req_body);
        stream
            .write_all(&frame)
            .map_err(|_| OpenSshError::AgentProtocolError)?;
        let mut hdr = [0u8; 4];
        stream
            .read_exact(&mut hdr)
            .map_err(|_| OpenSshError::AgentProtocolError)?;
        let rlen = u32::from_be_bytes(hdr) as usize;
        if rlen == 0 || rlen > 262_144 {
            return Err(OpenSshError::AgentProtocolError);
        }
        let mut resp = vec![0u8; rlen];
        stream
            .read_exact(&mut resp)
            .map_err(|_| OpenSshError::AgentProtocolError)?;
        Ok(resp)
    }

    #[cold]
    #[inline(never)]
    pub fn ssh_agent_list_identities(sock_path: &str) -> Result<Vec<AgentIdentity>, OpenSshError> {
        let resp = agent_roundtrip(sock_path, &[SSH_AGENTC_REQUEST_IDENTITIES])?;
        if resp.len() < 5 || resp[0] != SSH_AGENT_IDENTITIES_ANSWER {
            return Err(OpenSshError::AgentProtocolError);
        }
        let nkeys = u32::from_be_bytes(resp[1..5].try_into().unwrap()) as usize;
        if nkeys > 256 {
            return Err(OpenSshError::AgentProtocolError);
        }
        let mut pos = 5;
        let mut keys = Vec::new();
        for _ in 0..nkeys {
            let blob =
                read_ssh_string(&resp, &mut pos).map_err(|_| OpenSshError::AgentProtocolError)?;
            let _comment =
                read_ssh_string(&resp, &mut pos).map_err(|_| OpenSshError::AgentProtocolError)?;
            let mut bpos = 0;
            let algo = core::str::from_utf8(
                read_ssh_string(blob, &mut bpos).map_err(|_| OpenSshError::AgentProtocolError)?,
            )
            .map_err(|_| OpenSshError::AgentProtocolError)?;
            if algo == "ssh-ed25519" {
                let pk = read_ssh_string(blob, &mut bpos)
                    .map_err(|_| OpenSshError::AgentProtocolError)?;
                if pk.len() != 32 || bpos != blob.len() {
                    return Err(OpenSshError::AgentProtocolError);
                }
                keys.push(AgentIdentity::Ed25519(pk.try_into().unwrap()));
            } else if algo == SK_ED25519_ALGO {
                let sk = parse_openssh_sk_ed25519_blob(blob)
                    .map_err(|_| OpenSshError::AgentProtocolError)?;
                keys.push(AgentIdentity::SkEd25519(sk));
            }
        }
        if pos != resp.len() {
            return Err(OpenSshError::AgentProtocolError);
        }
        Ok(keys)
    }

    #[cold]
    #[inline(never)]
    pub fn ssh_agent_list_ed25519(sock_path: &str) -> Result<Vec<[u8; 32]>, OpenSshError> {
        let mut keys = Vec::new();
        for id in ssh_agent_list_identities(sock_path)? {
            if let AgentIdentity::Ed25519(pk) = id {
                keys.push(pk);
            }
        }
        Ok(keys)
    }

    #[cold]
    #[inline(never)]
    pub fn ssh_agent_sign_sk_ed25519(
        sock_path: &str,
        key: &SkEd25519PubKey,
        data: &[u8],
    ) -> Result<SkSignature, OpenSshError> {
        let key_blob = encode_openssh_sk_ed25519_blob(&key.pub_key, &key.application)?;
        let mut req = Vec::with_capacity(16 + key_blob.len() + data.len());
        req.push(SSH_AGENTC_SIGN_REQUEST);
        push_ssh_string(&mut req, &key_blob);
        push_ssh_string(&mut req, data);
        req.extend_from_slice(&0u32.to_be_bytes());
        let resp = agent_roundtrip(sock_path, &req)?;
        if resp.len() < 5 || resp[0] != SSH_AGENT_SIGN_RESPONSE {
            return Err(OpenSshError::AgentKeyNotFound);
        }
        let mut pos = 1;
        let sig_blob =
            read_ssh_string(&resp, &mut pos).map_err(|_| OpenSshError::AgentProtocolError)?;
        if pos != resp.len() {
            return Err(OpenSshError::AgentProtocolError);
        }
        let mut spos = 0;
        let algo = core::str::from_utf8(
            read_ssh_string(sig_blob, &mut spos).map_err(|_| OpenSshError::AgentProtocolError)?,
        )
        .map_err(|_| OpenSshError::AgentProtocolError)?;
        if algo != SK_ED25519_ALGO {
            return Err(OpenSshError::AgentProtocolError);
        }
        let sig = read_ssh_string(sig_blob, &mut spos)
            .map_err(|_| OpenSshError::AgentProtocolError)?;
        if sig.len() != 64 || spos + 5 != sig_blob.len() {
            return Err(OpenSshError::AgentProtocolError);
        }
        let flags = sig_blob[spos];
        let counter = u32::from_be_bytes(sig_blob[spos + 1..spos + 5].try_into().unwrap());
        Ok(SkSignature {
            signature: sig.try_into().unwrap(),
            flags,
            counter,
        })
    }

    #[cold]
    #[inline(never)]
    pub fn ssh_agent_sign_ed25519(
        sock_path: &str,
        pub_key: &[u8; 32],
        data: &[u8],
    ) -> Result<[u8; 64], OpenSshError> {
        let key_blob = encode_openssh_ed25519_blob(pub_key);
        let mut req = Vec::with_capacity(16 + key_blob.len() + data.len());
        req.push(SSH_AGENTC_SIGN_REQUEST);
        push_ssh_string(&mut req, &key_blob);
        push_ssh_string(&mut req, data);
        req.extend_from_slice(&0u32.to_be_bytes());
        let resp = agent_roundtrip(sock_path, &req)?;
        if resp.len() < 5 || resp[0] != SSH_AGENT_SIGN_RESPONSE {
            return Err(OpenSshError::AgentKeyNotFound);
        }
        let mut pos = 1;
        let sig_blob =
            read_ssh_string(&resp, &mut pos).map_err(|_| OpenSshError::AgentProtocolError)?;
        if pos != resp.len() {
            return Err(OpenSshError::AgentProtocolError);
        }
        let mut spos = 0;
        let algo = core::str::from_utf8(
            read_ssh_string(sig_blob, &mut spos).map_err(|_| OpenSshError::AgentProtocolError)?,
        )
        .map_err(|_| OpenSshError::AgentProtocolError)?;
        if algo != "ssh-ed25519" {
            return Err(OpenSshError::AgentProtocolError);
        }
        let sig = read_ssh_string(sig_blob, &mut spos)
            .map_err(|_| OpenSshError::AgentProtocolError)?;
        if sig.len() != 64 || spos != sig_blob.len() {
            return Err(OpenSshError::AgentProtocolError);
        }
        Ok(sig.try_into().unwrap())
    }
}

#[cfg(not(unix))]
mod agent_imp {
    use super::{AgentIdentity, OpenSshError, SkEd25519PubKey, SkSignature};
    pub fn ssh_agent_list_identities(_sock_path: &str) -> Result<Vec<AgentIdentity>, OpenSshError> {
        Err(OpenSshError::AgentUnavailable)
    }
    pub fn ssh_agent_list_ed25519(_sock_path: &str) -> Result<Vec<[u8; 32]>, OpenSshError> {
        Err(OpenSshError::AgentUnavailable)
    }
    #[cold]
    #[inline(never)]
    pub fn ssh_agent_sign_ed25519(
        _sock_path: &str,
        _pub_key: &[u8; 32],
        _data: &[u8],
    ) -> Result<[u8; 64], OpenSshError> {
        Err(OpenSshError::AgentUnavailable)
    }
    #[cold]
    #[inline(never)]
    pub fn ssh_agent_sign_sk_ed25519(
        _sock_path: &str,
        _key: &SkEd25519PubKey,
        _data: &[u8],
    ) -> Result<SkSignature, OpenSshError> {
        Err(OpenSshError::AgentUnavailable)
    }
}

pub use agent_imp::{
    ssh_agent_list_ed25519, ssh_agent_list_identities, ssh_agent_sign_ed25519,
    ssh_agent_sign_sk_ed25519,
};
