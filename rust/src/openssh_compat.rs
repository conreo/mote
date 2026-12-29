//! Hardened OpenSSH Retro-Compatibility Layer (Modern Ed25519 Only, Zero Legacy Footguns).
//! Matches Blood `src/openssh_compat.blood` semantics (R10, R16, R17, R18, R19, R20, R22).

use std::net::{SocketAddr, ToSocketAddrs};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

use crate::crypto::IdentityKey;
use crate::mote2_crypto::ct_eq_32;
use crate::varint::hex_decode_32;

const MAX_OPENSSH_PRIV_PEM_LEN: usize = 16_384;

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
#[inline(never)]
pub fn base64_decode(text: &str) -> Result<Vec<u8>, OpenSshError> {
    let s = text.as_bytes();
    if s.is_empty() {
        return Ok(Vec::new());
    }
    if s.len() % 4 != 0 {
        return Err(OpenSshError::MalformedBase64);
    }
    let mut out = Vec::with_capacity((s.len() / 4) * 3);
    for (idx, chunk) in s.chunks_exact(4).enumerate() {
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

pub fn format_openssh_ed25519_pub(pub_key: &[u8; 32], comment: &str) -> String {
    let b64 = base64_encode(&encode_openssh_ed25519_blob(pub_key));
    if comment.is_empty() {
        format!("ssh-ed25519 {b64}")
    } else {
        format!("ssh-ed25519 {b64} {comment}")
    }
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

pub fn parse_openssh_ed25519_pub(line: &str) -> Result<[u8; 32], OpenSshError> {
    let toks = split_horiz_quote_aware(line.trim())?;
    if toks.len() < 2 {
        return Err(OpenSshError::MalformedKey);
    }
    let algo_idx = if !is_known_key_type(toks[0]) {
        if toks.len() >= 3 && is_known_key_type(toks[1]) {
            if toks[0] != "restrict" {
                return Err(OpenSshError::UnsupportedAuthorizedKeyOption);
            }
            1
        } else {
            return Err(OpenSshError::UnsupportedLegacyAlgorithm);
        }
    } else {
        0
    };
    if algo_idx + 1 >= toks.len() {
        return Err(OpenSshError::MalformedKey);
    }
    parse_openssh_ed25519_algo_b64(toks[algo_idx], toks[algo_idx + 1])
}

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

/// R16: Strict OpenSSH `PROTOCOL.key` parser.
pub fn parse_openssh_ed25519_private_key(pem: &str) -> Result<IdentityKey, OpenSshError> {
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
    let mut raw = decoded?;
    let res = parse_openssh_key_raw(&raw);
    raw.zeroize();
    res
}

fn parse_openssh_key_raw(raw: &[u8]) -> Result<IdentityKey, OpenSshError> {
    if raw.len() < 16 || &raw[..15] != b"openssh-key-v1\0" {
        return Err(OpenSshError::MalformedKey);
    }
    let mut pos = 15;
    let cipher = core::str::from_utf8(read_ssh_string(raw, &mut pos)?)
        .map_err(|_| OpenSshError::MalformedKey)?;
    let kdf = core::str::from_utf8(read_ssh_string(raw, &mut pos)?)
        .map_err(|_| OpenSshError::MalformedKey)?;
    let kdf_opts = read_ssh_string(raw, &mut pos)?;
    if cipher != "none" || kdf != "none" {
        return Err(OpenSshError::EncryptedKeyRequiresAgent);
    }
    if !kdf_opts.is_empty() || pos + 4 > raw.len() {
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

    let priv_sec = read_ssh_string(raw, &mut pos)?;
    if pos != raw.len() || priv_sec.len() < 8 || priv_sec.len() % 8 != 0 {
        return Err(OpenSshError::MalformedKey);
    }
    if priv_sec[0..4] != priv_sec[4..8] {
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
    if pad.len() >= 8 || pad.iter().enumerate().any(|(i, &b)| b != (i + 1) as u8) {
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
}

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
            if wildcard_match_bytes(neg.as_bytes(), tb, ascii_case_insensitive) {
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

pub fn resolve_ssh_config(config_text: &str, alias: &str) -> SshHostConfig {
    let mut res = SshHostConfig {
        host_alias: alias.to_owned(),
        hostname: String::new(),
        user: String::new(),
        port: 0,
        identity_file: String::new(),
        identity_files: Vec::new(),
        proxy_jump: String::new(),
    };
    let mut active = true;
    for line in config_text.lines() {
        let Some((key, args)) = parse_ssh_config_line(line) else {
            continue;
        };
        if key == "host" {
            active = match_pattern_iter(args.iter().map(String::as_str), alias, false);
            continue;
        }
        if key == "match" {
            active = false;
            continue;
        }
        if !active {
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
            _ => {}
        }
    }
    if res.hostname.is_empty() {
        res.hostname = alias.to_owned();
    }
    if res.port == 0 {
        res.port = 4242;
    }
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

fn known_host_targets(host: &str, port: u16) -> Result<(String, String), OpenSshError> {
    if host.is_empty() || port == 0 || host.bytes().any(|b| b <= 0x20 || b == 0x7F) {
        return Err(OpenSshError::BadTargetSpec);
    }
    let host_lc = host.to_ascii_lowercase();
    let port_target = if port == 22 {
        host_lc.clone()
    } else {
        format!("[{host_lc}]:{port}")
    };
    Ok((host_lc, port_target))
}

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

    pub fn ssh_agent_list_ed25519(sock_path: &str) -> Result<Vec<[u8; 32]>, OpenSshError> {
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
            let blob = read_ssh_string(&resp, &mut pos).map_err(|_| OpenSshError::AgentProtocolError)?;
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
                keys.push(pk.try_into().unwrap());
            }
        }
        if pos != resp.len() {
            return Err(OpenSshError::AgentProtocolError);
        }
        Ok(keys)
    }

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
    use super::OpenSshError;
    pub fn ssh_agent_list_ed25519(_sock_path: &str) -> Result<Vec<[u8; 32]>, OpenSshError> {
        Err(OpenSshError::AgentUnavailable)
    }
    pub fn ssh_agent_sign_ed25519(
        _sock_path: &str,
        _pub_key: &[u8; 32],
        _data: &[u8],
    ) -> Result<[u8; 64], OpenSshError> {
        Err(OpenSshError::AgentUnavailable)
    }
}

pub use agent_imp::{ssh_agent_list_ed25519, ssh_agent_sign_ed25519};
