//! Modern, Post-Quantum Key Ceremonies for Humans (Desktop / Mobile / Server) & LLM Agents:
//!
//! 1. **Device Pairing (`mote pair` <-> `mote join`):**
//!    - Private keys NEVER leave the device that generated them.
//!    - Server displays a Unicode QR code (`mote://pair?h=<host:port>&p=<pub>&c=<1x-token>&e=<exp>`)
//!      with a 128-bit single-use token and bounded TTL (`10..=300s`, default 60s).
//!    - Client generates/uses its own local `0600` Ed25519 key, establishes a full
//!      `ML-KEM-768 + X25519 + ChaCha20-Poly1305` encrypted channel pinned to `server_pub` from
//!      the QR code (eliminating MITM), and sends `(token, client_pub, PoP_sig, device_label)`.
//!    - Server verifies token in constant time, enforces single-use + max 3 attempts + expiry,
//!      verifies Proof-of-Possession, requests human approval (unless `--yes`), appends
//!      `ssh-ed25519` to `authorized_keys`, and replies with daemon ports so the client pins
//!      `known_hosts` automatically.
//!
//! 2. **Ephemeral LLM / AI Agent Delegation (`mote grant` / `MOTE_GRANT`):**
//!    - Generates a fresh ephemeral Ed25519 keypair in RAM (never written to disk) + signs a
//!      short-lived capability-scoped `MoteCert` (default least-privilege `CAP_READ_ONLY`,
//!      bounded TTL `10..=86400s`).
//!    - Encodes as a single portable `mote-grant-v1:<base64url>` bundle (`MOTE_GRANT`) that
//!      auto-expires and never exposes the human's CA private key or permanent credentials.

use std::fs::{self, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use ml_kem::kem::{Decapsulate, KeyExport};
use ml_kem::{DecapsulationKey, MlKem768};
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519Secret};
use zeroize::{Zeroize, Zeroizing};

use crate::crypto::{random_bytes, IdentityKey};
use crate::mote2_crypto::{
    ct_eq_16, ct_eq_32, derive_v2_session_keys, mlkem768_encaps_deterministic, verify_ed25519,
    Mote2CryptoError, MoteCert, SealV2Flags, SessionKeysV2, MLKEM768_CT_LEN, MLKEM768_EK_LEN,
};
use crate::mote2_runtime::{
    fmt_rt_err, load_identity_any, read_text_bounded, wall_unix_seconds, write_tcp_frame, RtErr,
    MAX_AUTH_FILE_BYTES,
};
use crate::openssh_compat::{
    append_known_hosts_ed25519_atomic, base64_decode, base64_encode, format_openssh_ed25519_pub,
    format_openssh_fingerprint_sha256, parse_authorized_keys_all, parse_target_spec,
    read_known_hosts_strict, resolve_host_addr,
};
use crate::qr::QrCode;
use crate::runtime::generate_identity_file;

pub const PAIR_DEFAULT_TTL_SECS: u64 = 60;
pub const PAIR_MIN_TTL_SECS: u64 = 10;
pub const PAIR_MAX_TTL_SECS: u64 = 300;
pub const MAX_PAIR_ATTEMPTS: u32 = 3;

pub const GRANT_DEFAULT_TTL_SECS: u64 = 900;
pub const GRANT_MIN_TTL_SECS: u64 = 10;
pub const GRANT_MAX_TTL_SECS: u64 = 86_400;
pub const GRANT_PREFIX: &str = "mote-grant-v1:";

const PAIR_IO_TIMEOUT: Duration = Duration::from_secs(10);
const PAIR_CH_LEN: usize = 4 + 32 + MLKEM768_EK_LEN + 16;
const PAIR_SH_UNSIGNED_LEN: usize = 4 + 32 + 32 + MLKEM768_CT_LEN + 16;
const PAIR_SH_LEN: usize = PAIR_SH_UNSIGNED_LEN + 64;

fn b64url_encode(src: &[u8]) -> String {
    let mut s = base64_encode(src);
    while s.ends_with('=') {
        s.pop();
    }
    let bytes = unsafe { s.as_bytes_mut() };
    for b in bytes {
        if *b == b'+' {
            *b = b'-';
        } else if *b == b'/' {
            *b = b'_';
        }
    }
    s
}

fn b64url_decode(src: &str) -> Result<Vec<u8>, RtErr> {
    if src.is_empty()
        || src.len() > 8192
        || src.bytes().any(|b| {
            !(b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        })
    {
        return Err(RtErr::Msg("invalid base64url encoding"));
    }
    let mut std_b64 = String::with_capacity(src.len() + 3);
    for b in src.bytes() {
        std_b64.push(match b {
            b'-' => '+',
            b'_' => '/',
            _ => b as char,
        });
    }
    while std_b64.len() % 4 != 0 {
        std_b64.push('=');
    }
    let res = base64_decode(&std_b64).map_err(RtErr::Ssh);
    std_b64.zeroize();
    res
}

pub fn sanitize_device_label(raw: &str) -> Result<String, String> {
    let t = raw.trim();
    if t.is_empty() || t.len() > 48 {
        return Err("device label must be 1..=48 characters".into());
    }
    if !t
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'@'))
    {
        return Err(
            "device label may only contain ASCII letters, digits, '.', '_', '-', '@'".into(),
        );
    }
    Ok(t.to_owned())
}

// ============================================================================
// 1. Pairing URI (`mote://pair?h=...&p=...&c=...&e=...`)
// ============================================================================

#[derive(Clone)]
pub struct PairInvite {
    pub host_port: String,
    pub server_pub: [u8; 32],
    pub token: Zeroizing<[u8; 16]>,
    pub expires_unix: u64,
    pub daemon_udp_port: u16,
    pub daemon_tcp_port: u16,
}

impl PairInvite {
    pub fn encode_uri(&self) -> Result<String, String> {
        let pt = parse_target_spec(&self.host_port, 4449).map_err(|e| e.to_string())?;
        if !self.host_port.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':' | b'[' | b']')
        }) || pt.host.is_empty()
        {
            return Err("invalid host for pairing URI".into());
        }
        let pub_b64 = b64url_encode(&self.server_pub);
        let tok_b64 = b64url_encode(&*self.token);
        let mut uri = format!(
            "mote://pair?h={}&p={pub_b64}&c={tok_b64}&e={}",
            self.host_port, self.expires_unix
        );
        if self.daemon_udp_port != 4242 {
            uri.push_str(&format!("&u={}", self.daemon_udp_port));
        }
        if self.daemon_tcp_port != 4443 {
            uri.push_str(&format!("&t={}", self.daemon_tcp_port));
        }
        Ok(uri)
    }

    pub fn parse_uri(uri: &str) -> Result<Self, String> {
        let mut s = uri.trim();
        if let Some(after) = s.strip_prefix("mote join") {
            s = after.trim();
        }
        if (s.starts_with('\'') && s.ends_with('\'')) || (s.starts_with('"') && s.ends_with('"')) {
            s = &s[1..s.len() - 1];
        }
        let rest = s
            .strip_prefix("mote://pair?")
            .ok_or("pairing URI must start with mote://pair?")?;
        let mut host_port: Option<String> = None;
        let mut server_pub: Option<[u8; 32]> = None;
        let mut token: Option<Zeroizing<[u8; 16]>> = None;
        let mut expires_unix: Option<u64> = None;
        let mut daemon_udp_port: Option<u16> = None;
        let mut daemon_tcp_port: Option<u16> = None;

        for kv in rest.split('&') {
            let (k, v) = kv.split_once('=').ok_or("malformed pairing URI parameter")?;
            match k {
                "h" if host_port.is_none() => {
                    let _ = parse_target_spec(v, 4449).map_err(|e| e.to_string())?;
                    host_port = Some(v.to_owned());
                }
                "p" if server_pub.is_none() => {
                    let b = b64url_decode(v).map_err(fmt_rt_err)?;
                    if b.len() != 32 {
                        return Err("invalid server pubkey length in pairing URI".into());
                    }
                    server_pub = Some(b.try_into().unwrap());
                }
                "c" if token.is_none() => {
                    let mut b = b64url_decode(v).map_err(fmt_rt_err)?;
                    if b.len() != 16 {
                        b.zeroize();
                        return Err("invalid token length in pairing URI".into());
                    }
                    let mut arr = [0u8; 16];
                    arr.copy_from_slice(&b);
                    b.zeroize();
                    token = Some(Zeroizing::new(arr));
                }
                "e" if expires_unix.is_none() => {
                    let e = v
                        .parse::<u64>()
                        .map_err(|_| "invalid expiry in pairing URI".to_owned())?;
                    expires_unix = Some(e);
                }
                "u" if daemon_udp_port.is_none() => {
                    let p = v
                        .parse::<u16>()
                        .map_err(|_| "invalid UDP port in pairing URI".to_owned())?;
                    daemon_udp_port = Some(p);
                }
                "t" if daemon_tcp_port.is_none() => {
                    let p = v
                        .parse::<u16>()
                        .map_err(|_| "invalid TCP port in pairing URI".to_owned())?;
                    daemon_tcp_port = Some(p);
                }
                _ => return Err("unknown or duplicate pairing URI parameter".into()),
            }
        }
        Ok(Self {
            host_port: host_port.ok_or("missing host in pairing URI")?,
            server_pub: server_pub.ok_or("missing server pubkey in pairing URI")?,
            token: token.ok_or("missing token in pairing URI")?,
            expires_unix: expires_unix.ok_or("missing expiry in pairing URI")?,
            daemon_udp_port: daemon_udp_port.unwrap_or(4242),
            daemon_tcp_port: daemon_tcp_port.unwrap_or(4443),
        })
    }
}

/// Detect the local machine's outbound LAN IP without transmitting any packets.
pub fn detect_lan_ip() -> String {
    if let Ok(sock) = UdpSocket::bind("0.0.0.0:0") {
        if sock.connect("1.1.1.1:80").is_ok() {
            if let Ok(SocketAddr::V4(v4)) = sock.local_addr() {
                if !v4.ip().is_loopback() && !v4.ip().is_unspecified() {
                    return v4.ip().to_string();
                }
            }
        }
    }
    "127.0.0.1".to_owned()
}

// ============================================================================
// 2. Post-Quantum Encrypted Single-Use Pairing Handshake (Server & Client)
// ============================================================================

fn read_tcp_frame_exact(conn: &mut TcpStream, max_len: usize) -> Result<Vec<u8>, RtErr> {
    let mut hdr = [0u8; 2];
    conn.read_exact(&mut hdr)
        .map_err(|e| RtErr::Io("pair recv", e))?;
    let len = u16::from_be_bytes(hdr) as usize;
    if len == 0 || len > max_len {
        return Err(RtErr::Msg("invalid pairing frame length"));
    }
    let mut buf = vec![0u8; len];
    conn.read_exact(&mut buf)
        .map_err(|e| RtErr::Io("pair recv", e))?;
    Ok(buf)
}

fn build_pair_pop_msg(
    transcript_hash: &[u8; 32],
    token: &[u8; 16],
    client_pub: &[u8; 32],
    label: &str,
) -> Vec<u8> {
    let mut m = Vec::with_capacity(14 + 32 + 16 + 32 + 1 + label.len());
    m.extend_from_slice(b"MOTE2-PAIR-POP");
    m.extend_from_slice(transcript_hash);
    m.extend_from_slice(token);
    m.extend_from_slice(client_pub);
    m.push(label.len() as u8);
    m.extend_from_slice(label.as_bytes());
    m
}

fn append_authorized_ed25519_key(
    auth_path: &Path,
    client_pub: &[u8; 32],
    label: &str,
) -> Result<bool, RtErr> {
    if let Ok(meta) = fs::symlink_metadata(auth_path) {
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return Err(RtErr::Msg("refusing to write non-regular/symlink authorized_keys"));
        }
    }
    if let Ok(existing) = read_text_bounded(
        auth_path.to_str().ok_or("non-UTF-8 auth path")?,
        MAX_AUTH_FILE_BYTES,
        "read auth keys",
    ) {
        if let Ok((eds, _)) = parse_authorized_keys_all(&existing) {
            if eds.iter().any(|k| ct_eq_32(k, client_pub)) {
                return Ok(false); // already authorized
            }
        }
    }
    if let Some(parent) = auth_path.parent() {
        if !parent.as_os_str().is_empty() && !parent.exists() {
            crate::v03_ops::create_dir_all_mode(parent, 0o700)
                .map_err(|e| RtErr::Io("create auth dir", e))?;
        }
    }
    let mut opts = OpenOptions::new();
    opts.read(true).create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts
        .open(auth_path)
        .map_err(|e| RtErr::Io("open authorized_keys", e))?;
    let mut need_nl = false;
    if let Ok(len) = f.seek(SeekFrom::End(0)) {
        if len > 0 && f.seek(SeekFrom::End(-1)).is_ok() {
            let mut last = [0u8; 1];
            if f.read_exact(&mut last).is_ok() && last[0] != b'\n' {
                need_nl = true;
            }
        }
    }
    let line = format_openssh_ed25519_pub(client_pub, label);
    let mut out = String::with_capacity(line.len() + 2);
    if need_nl {
        out.push('\n');
    }
    out.push_str(&line);
    out.push('\n');
    f.write_all(out.as_bytes())
        .map_err(|e| RtErr::Io("write authorized_keys", e))?;
    f.sync_all()
        .map_err(|e| RtErr::Io("sync authorized_keys", e))?;
    Ok(true)
}

pub struct PairServerOptions {
    pub bind_addr: SocketAddr,
    pub advertise_host: Option<String>,
    pub server_id: IdentityKey,
    pub auth_path: std::path::PathBuf,
    pub ttl_secs: u64,
    pub daemon_udp_port: u16,
    pub daemon_tcp_port: u16,
    pub auto_approve: bool,
    pub print_qr: bool,
}

#[derive(Debug, Clone)]
pub struct PairSuccess {
    pub client_pub: [u8; 32],
    pub label: String,
    pub added_new: bool,
}

/// Bind a one-shot PQ pairing listener, return `(listener, PairInvite)` so callers/tests can
/// inspect or display the QR URI before waiting for the joining device.
pub fn prepare_pair_session(
    bind_addr: SocketAddr,
    advertise_host: Option<&str>,
    server_pub: [u8; 32],
    ttl_secs: u64,
) -> Result<(TcpListener, PairInvite), String> {
    if !(PAIR_MIN_TTL_SECS..=PAIR_MAX_TTL_SECS).contains(&ttl_secs) {
        return Err("pairing TTL must be between 10 and 300 seconds".into());
    }
    let listener = TcpListener::bind(bind_addr).map_err(|e| format!("pair bind: {e}"))?;
    let local = listener
        .local_addr()
        .map_err(|e| format!("pair local_addr: {e}"))?;
    listener
        .set_nonblocking(true)
        .map_err(|e| format!("pair nonblocking: {e}"))?;
    let host_port = match advertise_host {
        Some(h) if h.contains(':') => h.to_owned(),
        Some(h) => format!("{h}:{}", local.port()),
        None => {
            let ip = if local.ip().is_unspecified() {
                detect_lan_ip()
            } else {
                local.ip().to_string()
            };
            format!("{ip}:{}", local.port())
        }
    };
    let token = Zeroizing::new(random_bytes::<16>().map_err(|e| e.to_string())?);
    let expires_unix = wall_unix_seconds().saturating_add(ttl_secs);
    Ok((
        listener,
        PairInvite {
            host_port,
            server_pub,
            token,
            expires_unix,
            daemon_udp_port: 4242,
            daemon_tcp_port: 4443,
        },
    ))
}

/// Serve one single-use pairing invite on an already-bound listener (burning the token on first
/// valid match, capping failed attempts at `MAX_PAIR_ATTEMPTS`, and enforcing hard TTL expiry).
pub fn serve_pair_once(
    listener: TcpListener,
    invite: PairInvite,
    server_id: IdentityKey,
    auth_path: &Path,
    daemon_udp_port: u16,
    daemon_tcp_port: u16,
    auto_approve: bool,
    stop: Option<&AtomicBool>,
) -> Result<PairSuccess, String> {
    serve_pair_once_inner(
        listener,
        invite,
        server_id,
        auth_path,
        daemon_udp_port,
        daemon_tcp_port,
        auto_approve,
        stop,
    )
    .map_err(fmt_rt_err)
}

#[cold]
#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn serve_pair_once_inner(
    listener: TcpListener,
    invite: PairInvite,
    server_id: IdentityKey,
    auth_path: &Path,
    daemon_udp_port: u16,
    daemon_tcp_port: u16,
    auto_approve: bool,
    stop: Option<&AtomicBool>,
) -> Result<PairSuccess, RtErr> {
    let mut attempts: u32 = 0;
    let mut token_burned = false;

    loop {
        if stop.is_some_and(|s| s.load(Ordering::Relaxed)) {
            return Err(RtErr::Msg("pairing cancelled"));
        }
        if wall_unix_seconds() >= invite.expires_unix {
            return Err(RtErr::Msg("pairing invite expired"));
        }
        if attempts >= MAX_PAIR_ATTEMPTS {
            return Err(RtErr::Msg("pairing aborted: maximum failed attempts reached"));
        }
        match listener.accept() {
            Ok((mut conn, _)) => {
                attempts += 1;
                let _ = conn.set_nonblocking(false);
                let _ = conn.set_nodelay(true);
                let _ = conn.set_read_timeout(Some(PAIR_IO_TIMEOUT));
                let _ = conn.set_write_timeout(Some(PAIR_IO_TIMEOUT));

                let res = handle_pair_connection(
                    &mut conn,
                    &invite,
                    &server_id,
                    auth_path,
                    daemon_udp_port,
                    daemon_tcp_port,
                    auto_approve,
                    &mut token_burned,
                );
                match res {
                    Ok(success) => return Ok(success),
                    Err(e) => {
                        if token_burned || attempts >= MAX_PAIR_ATTEMPTS {
                            return Err(e);
                        }
                        eprintln!("mote-pair: rejected attempt {attempts}/{MAX_PAIR_ATTEMPTS}: {}", fmt_rt_err(e));
                    }
                }
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(e) => return Err(RtErr::Io("pair accept", e)),
        }
    }
}

#[cold]
#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn handle_pair_connection(
    conn: &mut TcpStream,
    invite: &PairInvite,
    server_id: &IdentityKey,
    auth_path: &Path,
    daemon_udp_port: u16,
    daemon_tcp_port: u16,
    auto_approve: bool,
    token_burned: &mut bool,
) -> Result<PairSuccess, RtErr> {
    if *token_burned || wall_unix_seconds() >= invite.expires_unix {
        return Err(RtErr::Msg("pairing token expired or already used"));
    }

    // 1. Receive PairClientHello: "MP2C" || client_x25519[32] || mlkem_ek[1184] || nonce[16]
    let ch = read_tcp_frame_exact(conn, PAIR_CH_LEN)?;
    if ch.len() != PAIR_CH_LEN || &ch[..4] != b"MP2C" {
        return Err(RtErr::Msg("malformed PairClientHello"));
    }
    let client_x: [u8; 32] = ch[4..36].try_into().unwrap();
    let ek_slice = &ch[36..36 + MLKEM768_EK_LEN];

    // 2. Establish PQ hybrid keypair (X25519 + ML-KEM-768) & sign PairServerHello
    let srv_x_seed = Zeroizing::new(random_bytes::<32>()?);
    let srv_x = X25519Secret::from(*srv_x_seed);
    drop(srv_x_seed);
    let srv_x_pub = *X25519PublicKey::from(&srv_x).as_bytes();
    let x_shared = srv_x.diffie_hellman(&X25519PublicKey::from(client_x));
    if !x_shared.was_contributory() {
        return Err(RtErr::V2(Mote2CryptoError::KeyExchangeFailed));
    }
    let x_ss = Zeroizing::new(*x_shared.as_bytes());
    let mlkem_m = Zeroizing::new(random_bytes::<32>()?);
    let (kem_ss_raw, kem_ct) = mlkem768_encaps_deterministic(ek_slice, &mlkem_m)?;
    let kem_ss = Zeroizing::new(kem_ss_raw);
    drop(mlkem_m);
    let srv_nonce = random_bytes::<16>()?;

    let mut sh = Vec::with_capacity(PAIR_SH_LEN);
    sh.extend_from_slice(b"MP2S");
    sh.extend_from_slice(&server_id.public);
    sh.extend_from_slice(&srv_x_pub);
    sh.extend_from_slice(&kem_ct);
    sh.extend_from_slice(&srv_nonce);

    let ch_hash: [u8; 32] = Sha256::digest(&ch).into();
    let mut sh_sign_in = Vec::with_capacity(10 + 32 + sh.len());
    sh_sign_in.extend_from_slice(b"MOTE2-P-SH");
    sh_sign_in.extend_from_slice(&ch_hash);
    sh_sign_in.extend_from_slice(&sh);
    let sig = server_id.sign(&sh_sign_in);
    sh.extend_from_slice(&sig);
    write_tcp_frame(conn, &sh)?;
    let _ = conn.flush();

    let (mut keys, _) = derive_v2_session_keys(&x_ss, &kem_ss, &ch, &sh, 0x5041_4952, 0)?;
    drop(x_ss);
    drop(kem_ss);

    let mut th_h = Sha256::new();
    th_h.update(b"MOTE2-P-TH");
    th_h.update(&ch);
    th_h.update(&sh);
    let transcript_hash: [u8; 32] = th_h.finalize().into();

    // 3. Receive AEAD-encrypted PairRequest:
    //    token[16] || client_pub[32] || pop_sig[64] || label_len[1] || label
    let enc_req = read_tcp_frame_exact(conn, 1024)?;
    let mut plain_req = Vec::new();
    keys.open_tcp_packet_into(true, &enc_req, 0, &mut plain_req)?;
    if plain_req.len() < 16 + 32 + 64 + 1 {
        return Err(RtErr::Msg("truncated PairRequest"));
    }
    let rx_tok: [u8; 16] = plain_req[..16].try_into().unwrap();
    let client_pub: [u8; 32] = plain_req[16..48].try_into().unwrap();
    let pop_sig: [u8; 64] = plain_req[48..112].try_into().unwrap();
    let lbl_len = plain_req[112] as usize;
    if 113 + lbl_len != plain_req.len() {
        return Err(RtErr::Msg("malformed PairRequest label"));
    }
    let raw_label = core::str::from_utf8(&plain_req[113..])
        .map_err(|_| RtErr::Msg("non-UTF-8 device label"))?;
    let label = sanitize_device_label(raw_label)?;
    plain_req.zeroize();

    if wall_unix_seconds() >= invite.expires_unix {
        return Err(RtErr::Msg("pairing invite expired"));
    }
    if !ct_eq_16(&rx_tok, &*invite.token) {
        send_pair_resp(conn, &mut keys, 0, 0, 0)?;
        return Err(RtErr::Msg("invalid pairing token"));
    }

    // Token matched — burn it immediately so it can NEVER be reused even if approval fails!
    *token_burned = true;

    // 4. Verify Proof-of-Possession binding client_pub to this PQ transcript + token
    let pop_msg = build_pair_pop_msg(&transcript_hash, &rx_tok, &client_pub, &label);
    if !verify_ed25519(&client_pub, &pop_msg, &pop_sig) {
        send_pair_resp(conn, &mut keys, 0, 0, 0)?;
        return Err(RtErr::Msg("invalid client proof-of-possession signature"));
    }

    // 5. Explicit human confirmation (unless --yes)
    if !auto_approve {
        let fp = format_openssh_fingerprint_sha256(&client_pub);
        eprint!("Approve device '{label}' ({fp})? [y/N]: ");
        let _ = io::stderr().flush();
        let mut ans = String::new();
        io::stdin()
            .read_line(&mut ans)
            .map_err(|e| RtErr::Io("read approval", e))?;
        let trimmed = ans.trim();
        if !trimmed.eq_ignore_ascii_case("y") && !trimmed.eq_ignore_ascii_case("yes") {
            send_pair_resp(conn, &mut keys, 0, 0, 0)?;
            return Err(RtErr::Msg("pairing rejected by operator"));
        }
    }

    let added_new = append_authorized_ed25519_key(auth_path, &client_pub, &label)?;
    send_pair_resp(conn, &mut keys, 1, daemon_udp_port, daemon_tcp_port)?;
    Ok(PairSuccess {
        client_pub,
        label,
        added_new,
    })
}

fn send_pair_resp(
    conn: &mut TcpStream,
    keys: &mut SessionKeysV2,
    approved: u8,
    udp_port: u16,
    tcp_port: u16,
) -> Result<(), RtErr> {
    let mut body = [0u8; 5];
    body[0] = approved;
    body[1..3].copy_from_slice(&udp_port.to_le_bytes());
    body[3..5].copy_from_slice(&tcp_port.to_le_bytes());
    let mut pkt = Vec::new();
    keys.seal_tcp_packet_policy_into(
        SealV2Flags {
            is_server: true,
            compressed: false,
        },
        &body,
        0,
        &mut pkt,
    )?;
    write_tcp_frame(conn, &pkt)?;
    let _ = conn.flush();
    Ok(())
}

/// Interactive CLI helper: starts pairing listener, prints Unicode QR code + URI, waits for one device.
pub fn run_pair_server(opts: PairServerOptions) -> Result<PairSuccess, String> {
    let server_pub = opts.server_id.public;
    let (listener, mut invite) = prepare_pair_session(
        opts.bind_addr,
        opts.advertise_host.as_deref(),
        server_pub,
        opts.ttl_secs,
    )?;
    invite.daemon_udp_port = opts.daemon_udp_port;
    invite.daemon_tcp_port = opts.daemon_tcp_port;
    let uri = invite.encode_uri()?;
    let join_cmd = format!("mote join '{uri}'");
    let fp = format_openssh_fingerprint_sha256(&server_pub);
    let t = crate::cli_ui::Theme::stderr();
    eprintln!(
        "\n{a}mote pair{r} {d}— single-use PQ invite ({ttl}s, ML-KEM-768 + X25519){r}",
        a = t.accent(),
        d = t.dim(),
        r = t.reset(),
        ttl = opts.ttl_secs,
    );
    if opts.print_qr {
        let qr = QrCode::encode_bytes(join_cmd.as_bytes()).map_err(str::to_owned)?;
        eprintln!("\n{}", qr.render_terminal_unicode());
    }
    eprintln!(
        "{b}Scan the QR code{r} or run on the new device {d}(valid for {}s, single-use):{r}",
        opts.ttl_secs,
        b = t.bold(),
        d = t.dim(),
        r = t.reset(),
    );
    eprintln!("  {c}{join_cmd}{r}", c = t.cyan(), r = t.reset());
    eprintln!(
        "  {d}Server fingerprint:{r} {fp}",
        d = t.dim(),
        r = t.reset()
    );
    let started = Instant::now();
    let res = serve_pair_once(
        listener,
        invite,
        opts.server_id,
        &opts.auth_path,
        opts.daemon_udp_port,
        opts.daemon_tcp_port,
        opts.auto_approve,
        None,
    )?;
    eprintln!(
        "{g}✓{r} {b}Paired device '{lbl}'{r} {d}({cfp}, {:.1}s · {}){r}",
        started.elapsed().as_secs_f64(),
        if res.added_new {
            "added to authorized_keys"
        } else {
            "already authorized"
        },
        g = t.green(),
        b = t.bold(),
        d = t.dim(),
        r = t.reset(),
        lbl = res.label,
        cfp = format_openssh_fingerprint_sha256(&res.client_pub),
    );
    eprintln!(
        "  {d}Next:{r} reload/restart moted if running {d}(sudo systemctl reload-or-restart moted){r}",
        d = t.dim(),
        r = t.reset()
    );
    Ok(res)
}

#[derive(Debug, Clone)]
pub struct JoinResult {
    pub host: String,
    pub daemon_udp_port: u16,
    pub daemon_tcp_port: u16,
    pub server_pub: [u8; 32],
    pub client_pub: [u8; 32],
}

/// Join a server using a `mote://pair?...` URI (generates local `0600` key if absent, never
/// sends the private key, verifies server pubkey pin from QR over ML-KEM-768 + X25519, and
/// saves host pin into `known_hosts`).
pub fn run_pair_join(
    uri: &str,
    key_path: &Path,
    known_hosts_path: Option<&Path>,
    device_label: &str,
) -> Result<JoinResult, String> {
    run_pair_join_inner(uri, key_path, known_hosts_path, device_label).map_err(fmt_rt_err)
}

#[cold]
#[inline(never)]
fn run_pair_join_inner(
    uri: &str,
    key_path: &Path,
    known_hosts_path: Option<&Path>,
    device_label: &str,
) -> Result<JoinResult, RtErr> {
    let label = sanitize_device_label(device_label)?;
    let invite = PairInvite::parse_uri(uri)?;
    if wall_unix_seconds() >= invite.expires_unix {
        return Err(RtErr::Msg("pairing URI has already expired"));
    }
    let pt = parse_target_spec(&invite.host_port, 4449)?;
    let addr = resolve_host_addr(&pt.host, pt.port)?;

    // Pre-check local known_hosts for the ACTUAL advertised daemon ports BEFORE contacting
    // the server so we never leave the server authorized while the client fails on a conflict,
    // directory path, oversized file, or permission error.
    if let Some(kh_path) = known_hosts_path {
        let existing = read_known_hosts_strict(kh_path).map_err(RtErr::Owned)?;
        for p in [invite.daemon_udp_port, invite.daemon_tcp_port] {
            if p == 0 {
                continue;
            }
            match crate::openssh_compat::verify_known_hosts_unique(
                &existing,
                &pt.host,
                p,
                &invite.server_pub,
            ) {
                Ok(()) | Err(crate::openssh_compat::OpenSshError::UnknownHostKey) => {}
                Err(e) => return Err(RtErr::Ssh(e)),
            }
        }
    }

    // Generate a brand-new local 0600 Ed25519 key if missing (private key NEVER leaves this device)
    let key_str = key_path.to_str().ok_or("non-UTF-8 key path")?;
    if !key_path.exists() {
        if let Some(parent) = key_path.parent() {
            if !parent.as_os_str().is_empty() && !parent.exists() {
                crate::v03_ops::create_dir_all_mode(parent, 0o700)
                    .map_err(|e| RtErr::Io("create key dir", e))?;
            }
        }
        crate::cli_ui::animate_os_csprng_keygen();
        let _ = generate_identity_file(key_str).map_err(RtErr::Owned)?;
    }
    let client_id = load_identity_any(key_str).map_err(RtErr::Owned)?;

    // 1. Connect & send PairClientHello
    let x_seed = Zeroizing::new(random_bytes::<32>()?);
    let x_priv = X25519Secret::from(*x_seed);
    drop(x_seed);
    let x_pub = *X25519PublicKey::from(&x_priv).as_bytes();

    let mut kem_seed = Zeroizing::new([0u8; 64]);
    let d = Zeroizing::new(random_bytes::<32>()?);
    let z = Zeroizing::new(random_bytes::<32>()?);
    kem_seed[..32].copy_from_slice(&*d);
    kem_seed[32..].copy_from_slice(&*z);
    let mlkem_dk = DecapsulationKey::<MlKem768>::from_seed((*kem_seed).into());
    drop(kem_seed);
    let ek_bytes = mlkem_dk.encapsulation_key().to_bytes();
    let cli_nonce = random_bytes::<16>()?;

    let mut ch = Vec::with_capacity(PAIR_CH_LEN);
    ch.extend_from_slice(b"MP2C");
    ch.extend_from_slice(&x_pub);
    ch.extend_from_slice(&ek_bytes);
    ch.extend_from_slice(&cli_nonce);

    let mut conn = TcpStream::connect_timeout(&addr, PAIR_IO_TIMEOUT)
        .map_err(|e| RtErr::Io("pair connect", e))?;
    let _ = conn.set_nodelay(true);
    let _ = conn.set_read_timeout(Some(PAIR_IO_TIMEOUT));
    let _ = conn.set_write_timeout(Some(PAIR_IO_TIMEOUT));
    write_tcp_frame(&mut conn, &ch)?;
    let _ = conn.flush();

    // 2. Receive PairServerHello & verify server_pub pinned in QR + signature
    let sh = read_tcp_frame_exact(&mut conn, PAIR_SH_LEN)?;
    if sh.len() != PAIR_SH_LEN || &sh[..4] != b"MP2S" {
        return Err(RtErr::Msg("malformed PairServerHello"));
    }
    let srv_pub: [u8; 32] = sh[4..36].try_into().unwrap();
    if !ct_eq_32(&srv_pub, &invite.server_pub) {
        return Err(RtErr::V2(Mote2CryptoError::ServerIdentityMismatch));
    }
    let srv_x_pub: [u8; 32] = sh[36..68].try_into().unwrap();
    let mlkem_ct: [u8; MLKEM768_CT_LEN] = sh[68..68 + MLKEM768_CT_LEN].try_into().unwrap();
    let srv_sig: [u8; 64] = sh[PAIR_SH_UNSIGNED_LEN..].try_into().unwrap();

    let ch_hash: [u8; 32] = Sha256::digest(&ch).into();
    let mut sh_sign_in = Vec::with_capacity(10 + 32 + PAIR_SH_UNSIGNED_LEN);
    sh_sign_in.extend_from_slice(b"MOTE2-P-SH");
    sh_sign_in.extend_from_slice(&ch_hash);
    sh_sign_in.extend_from_slice(&sh[..PAIR_SH_UNSIGNED_LEN]);
    if !verify_ed25519(&srv_pub, &sh_sign_in, &srv_sig) {
        return Err(RtErr::V2(Mote2CryptoError::InvalidSignature));
    }

    let x_shared = x_priv.diffie_hellman(&X25519PublicKey::from(srv_x_pub));
    if !x_shared.was_contributory() {
        return Err(RtErr::V2(Mote2CryptoError::KeyExchangeFailed));
    }
    let x_ss = Zeroizing::new(*x_shared.as_bytes());
    let mut kem_shared = mlkem_dk.decapsulate(&mlkem_ct.into());
    let mut kem_ss = Zeroizing::new([0u8; 32]);
    kem_ss.copy_from_slice(&kem_shared);
    kem_shared.zeroize();

    let (mut keys, _) = derive_v2_session_keys(&x_ss, &kem_ss, &ch, &sh, 0x5041_4952, 0)?;
    drop(x_ss);
    drop(kem_ss);

    let mut th_h = Sha256::new();
    th_h.update(b"MOTE2-P-TH");
    th_h.update(&ch);
    th_h.update(&sh);
    let transcript_hash: [u8; 32] = th_h.finalize().into();

    // 3. Send AEAD-encrypted PairRequest with Proof-of-Possession
    let pop_msg = build_pair_pop_msg(&transcript_hash, &*invite.token, &client_id.public, &label);
    let pop_sig = client_id.sign(&pop_msg);
    let mut plain_req = Zeroizing::new(Vec::with_capacity(113 + label.len()));
    plain_req.extend_from_slice(&*invite.token);
    plain_req.extend_from_slice(&client_id.public);
    plain_req.extend_from_slice(&pop_sig);
    plain_req.push(label.len() as u8);
    plain_req.extend_from_slice(label.as_bytes());

    let mut enc_req = Vec::new();
    keys.seal_tcp_packet_policy_into(
        SealV2Flags {
            is_server: false,
            compressed: false,
        },
        &plain_req,
        0,
        &mut enc_req,
    )?;
    drop(plain_req);
    write_tcp_frame(&mut conn, &enc_req)?;
    let _ = conn.flush();

    // 4. Receive AEAD-encrypted PairApproved (allow extra time for human interactive prompt!)
    let _ = conn.set_read_timeout(Some(Duration::from_secs(60)));
    let enc_resp = read_tcp_frame_exact(&mut conn, 512)?;
    let mut plain_resp = Vec::new();
    keys.open_tcp_packet_into(false, &enc_resp, 0, &mut plain_resp)?;
    if plain_resp.len() != 5 {
        return Err(RtErr::Msg("malformed pairing response"));
    }
    if plain_resp[0] != 1 {
        return Err(RtErr::Msg("pairing denied by server"));
    }
    let daemon_udp_port = u16::from_le_bytes(plain_resp[1..3].try_into().unwrap());
    let daemon_tcp_port = u16::from_le_bytes(plain_resp[3..5].try_into().unwrap());

    // 5. Under an exclusive directory lock, re-validate BOTH advertised ports against the latest
    //    known_hosts and commit all missing pins in one atomic file replacement.
    //    Any failure after server approval includes explicit recovery guidance.
    if let Some(kh_path) = known_hosts_path {
        let recovery = "(note: server already authorized this key; remove the server entry or fix local known_hosts before retrying)";
        let ports: Vec<u16> = [daemon_udp_port, daemon_tcp_port]
            .into_iter()
            .filter(|&p| p != 0)
            .collect();
        if !ports.is_empty() {
            append_known_hosts_ed25519_atomic(kh_path, &pt.host, &ports, &invite.server_pub)
                .map_err(|e| RtErr::Owned(format!("{e} {recovery}")))?;
        }
    }

    Ok(JoinResult {
        host: pt.host,
        daemon_udp_port,
        daemon_tcp_port,
        server_pub: invite.server_pub,
        client_pub: client_id.public,
    })
}

// ============================================================================
// 3. Ephemeral LLM / AI Agent Delegation (`mote grant` / `MOTE_GRANT`)
// ============================================================================

pub struct DecodedGrant {
    pub ephemeral_id: IdentityKey,
    pub cert_bytes: Vec<u8>,
    pub cert: MoteCert,
}

/// Mint a self-contained ephemeral LLM / AI Agent delegation grant (`mote-grant-v1:...`).
/// The ephemeral private key is generated in RAM, never written to disk, and bounded by `ttl_secs`.
#[cold]
#[inline(never)]
pub fn mint_ephemeral_grant(
    ca_key: &IdentityKey,
    ttl_secs: u64,
    caps_mask: u32,
    allowed_cmd_prefix: &str,
) -> Result<(Zeroizing<String>, MoteCert), String> {
    if !(GRANT_MIN_TTL_SECS..=GRANT_MAX_TTL_SECS).contains(&ttl_secs) {
        return Err("grant TTL must be between 10 and 86400 seconds".into());
    }
    if caps_mask == 0 {
        return Err("grant requires at least one capability".into());
    }
    if !allowed_cmd_prefix.is_empty()
        && crate::mote2_crypto::authorize_capability(
            crate::mote2_crypto::CAP_EXEC,
            crate::mote2_crypto::CAP_EXEC,
            allowed_cmd_prefix,
            allowed_cmd_prefix,
        )
        .is_err()
    {
        return Err(
            "invalid --cmd-prefix: contains disallowed shell metacharacters or control bytes"
                .into(),
        );
    }
    let eph_seed = Zeroizing::new(random_bytes::<32>().map_err(|e| e.to_string())?);
    let eph_id = IdentityKey::from_seed(*eph_seed);
    let serial_b = random_bytes::<8>().map_err(|e| e.to_string())?;
    let serial = u64::from_le_bytes(serial_b);
    let now_s = wall_unix_seconds();
    let cert = MoteCert::issue(
        ca_key,
        eph_id.public,
        serial,
        now_s,
        now_s.saturating_add(ttl_secs),
        caps_mask,
        allowed_cmd_prefix,
    )
    .map_err(|e| e.to_string())?;
    let cert_bytes = cert.encode().map_err(|e| e.to_string())?;
    if cert_bytes.len() > 2048 {
        return Err("encoded certificate exceeds 2048 bytes".into());
    }
    let mut raw = Zeroizing::new(Vec::with_capacity(4 + 32 + 2 + cert_bytes.len()));
    raw.extend_from_slice(b"MG1\0");
    raw.extend_from_slice(&*eph_seed);
    raw.extend_from_slice(&(cert_bytes.len() as u16).to_le_bytes());
    raw.extend_from_slice(&cert_bytes);
    let b64 = Zeroizing::new(b64url_encode(&raw));
    let mut out = Zeroizing::new(String::with_capacity(GRANT_PREFIX.len() + b64.len()));
    out.push_str(GRANT_PREFIX);
    out.push_str(&b64);
    Ok((out, cert))
}

/// Decode and validate a `mote-grant-v1:...` ephemeral grant bundle (checking structural integrity,
/// subject pubkey binding, and local expiry before returning the RAM-only key + cert).
#[cold]
#[inline(never)]
pub fn decode_ephemeral_grant(token: &str, now_s: u64) -> Result<DecodedGrant, String> {
    let body = token
        .trim()
        .strip_prefix(GRANT_PREFIX)
        .ok_or("grant must start with mote-grant-v1:")?;
    let mut raw = Zeroizing::new(b64url_decode(body).map_err(fmt_rt_err)?);
    if raw.len() < 38 || &raw[..4] != b"MG1\0" {
        return Err("malformed mote grant".into());
    }
    let mut seed = Zeroizing::new([0u8; 32]);
    seed.copy_from_slice(&raw[4..36]);
    let clen = u16::from_le_bytes(raw[36..38].try_into().unwrap()) as usize;
    if clen == 0 || clen > 2048 || 38 + clen != raw.len() {
        return Err("malformed grant certificate length".into());
    }
    let cert_bytes = raw[38..].to_vec();
    raw.zeroize();

    let ephemeral_id = IdentityKey::from_seed(*seed);
    let cert = MoteCert::decode(&cert_bytes).map_err(|e| e.to_string())?;
    if !ct_eq_32(&cert.subject_pub, &ephemeral_id.public) {
        return Err("grant ephemeral key does not match certificate subject".into());
    }
    if now_s < cert.valid_after_s || now_s >= cert.valid_before_s {
        return Err("ephemeral grant has expired".into());
    }
    // Verify cryptographic signature integrity against embedded issuer_pub (server still verifies
    // issuer_pub against its trusted_cas list on connect!).
    cert.verify(&[cert.issuer_pub], now_s)
        .map_err(|e| format!("invalid grant certificate signature: {e}"))?;
    Ok(DecodedGrant {
        ephemeral_id,
        cert_bytes,
        cert,
    })
}
