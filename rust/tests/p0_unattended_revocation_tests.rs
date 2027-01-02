//! P0.2 + P1.1 End-to-End Proof Tests:
//! 1. Unattended CLI flags (`--batch`, `-o BatchMode=yes|no`, `--connect-timeout`, `-o ConnectTimeout`,
//!    `-n`/`--stdin-null`, `-q`/`--quiet`, `-N`, `-o StrictHostKeyChecking`, `-o IdentityFile`,
//!    `-o Port`, unknown `-o` fail-closed, and `--help` docs).
//! 2. Fast-path & revocation unit matrix for `SessionAuthIdentity` (`Ed25519`, `SkEd25519`, `CaCert`).
//! 3. Live E2E active session revocation on `SIGHUP` under BOTH `--sandbox` AND `--privsep`:
//!    - Active `--raw` PTY, active UDP interactive PTY, active `-L` TCP forward, detached `-s work` PTY,
//!      active long-running `exec`, and active collab observer for Client A all terminate immediately (< 1s)
//!      while Client B's active tunnel & new commands continue uninterrupted, and `audit.jsonl` records
//!      cryptographically verified `"session_revoked"` entries.
//! 4. Live E2E CA certificate revocation on `SIGHUP` (removing CA from `--trusted-ca`).

use std::fs;
use std::io::{Read, Write};
#[cfg(unix)]
use std::net::SocketAddr;
use std::net::{TcpListener, TcpStream, UdpSocket};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::{
    atomic::{AtomicBool, AtomicU64, Ordering},
    Arc, RwLock,
};
use std::thread;
use std::time::{Duration, Instant};

use aes::Aes256Enc;
use ctr::cipher::{BlockEncrypt, KeyInit};
use mote::crypto::IdentityKey;
use mote::openssh_compat::{
    base64_encode, format_openssh_ed25519_pub, SkAuthorizedKey, SK_FLAG_USER_PRESENCE,
    SK_FLAG_USER_VERIFIED,
};
use mote::v03_ops::{
    current_reload_epoch, is_session_still_authorized, reload_auth_store_now, request_auth_reload,
    AuthStore, SessionAuthIdentity, SharedAuthStore,
};
use mote::varint::hex_encode;

static TMP_SEQ: AtomicU64 = AtomicU64::new(1);

fn unique_tmp_dir(tag: &str) -> PathBuf {
    let n = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let d = std::env::temp_dir().join(format!("mote_p0_{tag}_{}_{n}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).expect("create tmp dir");
    d
}

fn free_tcp_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .expect("bind ephemeral tcp")
        .local_addr()
        .unwrap()
        .port()
}

#[cfg(unix)]
fn free_udp_port() -> u16 {
    UdpSocket::bind("127.0.0.1:0")
        .expect("bind ephemeral udp")
        .local_addr()
        .unwrap()
        .port()
}

fn wait_tcp_ready(port: u16) {
    let dl = Instant::now() + Duration::from_secs(8);
    while Instant::now() < dl {
        if TcpStream::connect(("127.0.0.1", port)).is_ok() {
            return;
        }
        thread::sleep(Duration::from_millis(20));
    }
    panic!("daemon tcp port {port} did not become ready");
}

struct ChildGuard(Option<Child>);

impl ChildGuard {
    fn new(c: Child) -> Self {
        Self(Some(c))
    }

    #[cfg(unix)]
    fn id(&self) -> u32 {
        self.0.as_ref().expect("child present").id()
    }

    #[cfg(unix)]
    fn try_wait(&mut self) -> std::io::Result<Option<std::process::ExitStatus>> {
        self.0.as_mut().expect("child present").try_wait()
    }

    fn kill_and_wait(&mut self) {
        if let Some(mut c) = self.0.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        self.kill_and_wait();
    }
}

fn push_ssh_str(out: &mut Vec<u8>, data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(data);
}

/// Build a real OpenSSH `aes256-ctr` + `bcrypt` passphrase-encrypted Ed25519 private key PEM
/// in pure Rust (zero external `ssh-keygen` dependency; works identically on Unix and Windows).
fn build_encrypted_openssh_ed25519_pem(seed: [u8; 32], passphrase: &str) -> String {
    let id = IdentityKey::from_seed(seed);
    let mut pub_blob = Vec::new();
    push_ssh_str(&mut pub_blob, b"ssh-ed25519");
    push_ssh_str(&mut pub_blob, &id.public);

    let mut priv_plain = Vec::new();
    priv_plain.extend_from_slice(&0x1234_5678u32.to_be_bytes());
    priv_plain.extend_from_slice(&0x1234_5678u32.to_be_bytes());
    push_ssh_str(&mut priv_plain, b"ssh-ed25519");
    push_ssh_str(&mut priv_plain, &id.public);
    let mut sk64 = [0u8; 64];
    sk64[..32].copy_from_slice(&seed);
    sk64[32..].copy_from_slice(&id.public);
    push_ssh_str(&mut priv_plain, &sk64);
    push_ssh_str(&mut priv_plain, b"enc-test");
    let mut pad = 1u8;
    while !priv_plain.len().is_multiple_of(16) {
        priv_plain.push(pad);
        pad += 1;
    }

    let salt = b"0123456789abcdef";
    let rounds: u32 = 4;
    let mut kdf_opts = Vec::new();
    push_ssh_str(&mut kdf_opts, salt);
    kdf_opts.extend_from_slice(&rounds.to_be_bytes());

    let mut key_iv = [0u8; 48];
    bcrypt_pbkdf::bcrypt_pbkdf(passphrase.as_bytes(), salt, rounds, &mut key_iv)
        .expect("bcrypt_pbkdf");
    let cipher = Aes256Enc::new_from_slice(&key_iv[..32]).expect("aes256");
    let mut ctr = u128::from_be_bytes(key_iv[32..48].try_into().unwrap());
    let mut blk = aes::Block::default();
    let mut priv_enc = priv_plain;
    for chunk in priv_enc.chunks_mut(16) {
        blk.copy_from_slice(&ctr.to_be_bytes());
        cipher.encrypt_block(&mut blk);
        for (dst, &k) in chunk.iter_mut().zip(blk.iter()) {
            *dst ^= k;
        }
        ctr = ctr.wrapping_add(1);
    }

    let mut raw = Vec::new();
    raw.extend_from_slice(b"openssh-key-v1\0");
    push_ssh_str(&mut raw, b"aes256-ctr");
    push_ssh_str(&mut raw, b"bcrypt");
    push_ssh_str(&mut raw, &kdf_opts);
    raw.extend_from_slice(&1u32.to_be_bytes());
    push_ssh_str(&mut raw, &pub_blob);
    push_ssh_str(&mut raw, &priv_enc);

    let b64 = base64_encode(&raw);
    format!("-----BEGIN OPENSSH PRIVATE KEY-----\n{b64}\n-----END OPENSSH PRIVATE KEY-----\n")
}

/// Spawn a simple multi-client TCP echo server returning `(port, stop, handle)`.
fn spawn_echo_server() -> (u16, Arc<AtomicBool>, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind echo server");
    let port = listener.local_addr().unwrap().port();
    let _ = listener.set_nonblocking(true);
    let stop = Arc::new(AtomicBool::new(false));
    let st = stop.clone();
    let h = thread::spawn(move || {
        while !st.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut conn, _)) => {
                    let st2 = st.clone();
                    thread::spawn(move || {
                        let _ = conn.set_read_timeout(Some(Duration::from_millis(100)));
                        let mut buf = [0u8; 4096];
                        while !st2.load(Ordering::Relaxed) {
                            match conn.read(&mut buf) {
                                Ok(0) => break,
                                Ok(n) => {
                                    if conn.write_all(&buf[..n]).is_err() {
                                        break;
                                    }
                                    let _ = conn.flush();
                                }
                                Err(e)
                                    if matches!(
                                        e.kind(),
                                        std::io::ErrorKind::WouldBlock
                                            | std::io::ErrorKind::TimedOut
                                            | std::io::ErrorKind::Interrupted
                                    ) => {}
                                Err(_) => break,
                            }
                        }
                    });
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });
    (port, stop, h)
}

// ============================================================================
// 1. Unit Proof: Fast-Path + Constant-Time `is_session_still_authorized` Matrix
// ============================================================================

#[test]
fn session_auth_identity_fast_path_and_revocation_matrix() {
    let dir = unique_tmp_dir("auth_matrix");
    let auth_path = dir.join("authorized_keys");
    let ca_path = dir.join("ca.pub");

    let k_a = IdentityKey::from_seed([0xA1; 32]).public;
    let k_b = IdentityKey::from_seed([0xA2; 32]).public;
    let sk_pub = IdentityKey::from_seed([0xA3; 32]).public;
    let ca_a = IdentityKey::from_seed([0xA4; 32]).public;
    let ca_b = IdentityKey::from_seed([0xA5; 32]).public;

    let sk_line_up = mote::openssh_compat::format_openssh_sk_ed25519_pub(&sk_pub, "ssh:mote", "sk")
        .expect("format sk");

    fs::write(
        &auth_path,
        format!(
            "{}\n{}\n{sk_line_up}\n",
            format_openssh_ed25519_pub(&k_a, "a"),
            format_openssh_ed25519_pub(&k_b, "b"),
        ),
    )
    .unwrap();
    fs::write(
        &ca_path,
        format!(
            "{}\n{}\n",
            format_openssh_ed25519_pub(&ca_a, "ca_a"),
            format_openssh_ed25519_pub(&ca_b, "ca_b"),
        ),
    )
    .unwrap();

    let init_ep = current_reload_epoch();
    let store: SharedAuthStore = Arc::new(RwLock::new(AuthStore {
        authorized_clients: vec![k_a, k_b],
        authorized_sk_clients: vec![SkAuthorizedKey {
            pub_key: sk_pub,
            application: "ssh:mote".to_owned(),
            require_up: true,
            require_uv: false,
        }],
        trusted_cas: vec![ca_a, ca_b],
        key_users: Vec::new(),
        allow_root_users: false,
        auth_path: Some(auth_path.clone()),
        ca_path: Some(ca_path.clone()),
        reloaded_epoch: init_ep,
        ..AuthStore::default()
    }));

    let id_a = SessionAuthIdentity::Ed25519(k_a);
    let id_b = SessionAuthIdentity::Ed25519(k_b);
    let id_sk_up_only = SessionAuthIdentity::SkEd25519 {
        pub_key: sk_pub,
        application: "ssh:mote".to_owned(),
        flags: SK_FLAG_USER_PRESENCE,
    };
    let id_sk_uv = SessionAuthIdentity::SkEd25519 {
        pub_key: sk_pub,
        application: "ssh:mote".to_owned(),
        flags: SK_FLAG_USER_PRESENCE | SK_FLAG_USER_VERIFIED,
    };
    let id_ca_a = SessionAuthIdentity::CaCert { issuer_pub: ca_a };
    let id_ca_b = SessionAuthIdentity::CaCert { issuer_pub: ca_b };

    let mut ep_a = init_ep;
    let mut ep_b = init_ep;
    let mut ep_sk_up = init_ep;
    let mut ep_sk_uv = init_ep;
    let mut ep_ca_a = init_ep;
    let mut ep_ca_b = init_ep;

    // Fast path: no SIGHUP yet
    assert!(is_session_still_authorized(&store, &id_a, &mut ep_a));
    assert!(is_session_still_authorized(&store, &id_b, &mut ep_b));
    assert!(is_session_still_authorized(&store, &id_sk_up_only, &mut ep_sk_up));
    assert!(is_session_still_authorized(&store, &id_sk_uv, &mut ep_sk_uv));
    assert!(is_session_still_authorized(&store, &id_ca_a, &mut ep_ca_a));
    assert!(is_session_still_authorized(&store, &id_ca_b, &mut ep_ca_b));

    // Simulate race: SIGHUP increments epoch BEFORE AuthStore is reloaded from disk.
    // `is_session_still_authorized` must NOT advance last_epoch past store.reloaded_epoch!
    request_auth_reload();
    assert!(is_session_still_authorized(&store, &id_a, &mut ep_a));
    assert_eq!(ep_a, init_ep, "last_epoch must not skip an unapplied SIGHUP");

    // Now remove k_a, tighten SK key to verify-required, and remove ca_a!
    fs::write(
        &auth_path,
        format!(
            "{}\nverify-required {sk_line_up}\n",
            format_openssh_ed25519_pub(&k_b, "b"),
        ),
    )
    .unwrap();
    fs::write(&ca_path, format!("{}\n", format_openssh_ed25519_pub(&ca_b, "ca_b"))).unwrap();
    reload_auth_store_now(&store).expect("reload store");

    // Revoked identities fail immediately; surviving identities remain authorized!
    assert!(!is_session_still_authorized(&store, &id_a, &mut ep_a));
    assert!(is_session_still_authorized(&store, &id_b, &mut ep_b));
    assert!(
        !is_session_still_authorized(&store, &id_sk_up_only, &mut ep_sk_up),
        "SK session without UV must be revoked after verify-required is added"
    );
    assert!(
        is_session_still_authorized(&store, &id_sk_uv, &mut ep_sk_uv),
        "SK session with UV must remain authorized"
    );
    assert!(!is_session_still_authorized(&store, &id_ca_a, &mut ep_ca_a));
    assert!(is_session_still_authorized(&store, &id_ca_b, &mut ep_ca_b));

    // Fast path resumes on new epoch for surviving sessions
    let new_ep = current_reload_epoch();
    assert_eq!(ep_b, new_ep);
    assert_eq!(ep_sk_uv, new_ep);
    assert_eq!(ep_ca_b, new_ep);

    let _ = fs::remove_dir_all(&dir);
}

// ============================================================================
// 2. P0.2 E2E: Unattended CLI Flags & Selective SSH-Style Options
// ============================================================================

#[test]
fn unattended_cli_flags_batch_timeout_stdin_null_tunnel_quiet_and_options_e2e() {
    let bin = env!("CARGO_BIN_EXE_mote");
    let dir = unique_tmp_dir("cli_flags");

    // 0. Help documentation check
    let help_out = Command::new(bin)
        .arg("--help")
        .env("NO_COLOR", "1")
        .output()
        .expect("mote --help");
    assert!(help_out.status.success());
    let help_txt = String::from_utf8_lossy(&help_out.stdout);
    for needle in [
        "--batch",
        "--connect-timeout",
        "-n, --stdin-null",
        "-q, --quiet",
        "-N",
        "-o <Key=Value>",
        "BatchMode",
        "StrictHostKeyChecking",
    ] {
        assert!(
            help_txt.contains(needle),
            "mote --help missing documentation for {needle}"
        );
    }

    // Set up a live daemon + keys for real E2E invocations
    let srv_seed = [0x41; 32];
    let cli_seed = [0x42; 32];
    let enc_seed = [0x43; 32];
    let srv_pub = IdentityKey::from_seed(srv_seed).public;
    let cli_pub = IdentityKey::from_seed(cli_seed).public;
    let srv_pub_hex = hex_encode(&srv_pub);

    let srv_key = dir.join("host.key");
    let cli_key = dir.join("client.key");
    let enc_key = dir.join("encrypted_id_ed25519");
    let auth_file = dir.join("authorized_keys");
    let kh_empty = dir.join("known_hosts_empty");
    let kh_accept = dir.join("known_hosts_accept");
    let kh_revoked = dir.join("known_hosts_revoked");
    let kh_mismatch = dir.join("known_hosts_mismatch");

    fs::write(&srv_key, hex_encode(&srv_seed)).unwrap();
    fs::write(&cli_key, hex_encode(&cli_seed)).unwrap();
    fs::write(
        &enc_key,
        build_encrypted_openssh_ed25519_pem(enc_seed, "super-secret-pass"),
    )
    .unwrap();
    fs::write(
        &auth_file,
        format!("{}\n", format_openssh_ed25519_pub(&cli_pub, "cli")),
    )
    .unwrap();
    fs::write(&kh_empty, "").unwrap();

    let tcp_port = free_tcp_port();
    let _daemon = ChildGuard::new(
        Command::new(bin)
            .args([
                "daemon",
                "--host-key",
                srv_key.to_str().unwrap(),
                "--auth",
                auth_file.to_str().unwrap(),
                "--no-udp",
                "--listen-tcp",
                &format!("127.0.0.1:{tcp_port}"),
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn daemon"),
    );
    wait_tcp_ready(tcp_port);
    let target = format!("127.0.0.1:{tcp_port}");

    // 1. `--batch` & `-o BatchMode=yes` fail fast (no TTY hang!) on unknown host key
    for args in [
        vec![
            "--batch",
            "-i",
            cli_key.to_str().unwrap(),
            &target,
            "--",
            "echo hi",
        ],
        vec![
            "-o",
            "BatchMode=yes",
            "-i",
            cli_key.to_str().unwrap(),
            &target,
            "--",
            "echo hi",
        ],
        vec![
            "--batch",
            "--tofu",
            "-i",
            cli_key.to_str().unwrap(),
            &target,
            "--",
            "echo hi",
        ],
        vec![
            "-oBatchMode=yes",
            "--tofu",
            "-i",
            cli_key.to_str().unwrap(),
            &target,
            "--",
            "echo hi",
        ],
        vec![
            "-o",
            "BatchMode=yes",
            "-o",
            "StrictHostKeyChecking=ask",
            "-i",
            cli_key.to_str().unwrap(),
            &target,
            "--",
            "echo hi",
        ],
        // Non-TTY stdin with `--tofu` (even without `--batch`) must also fail fast without TTY hang!
        vec![
            "--tofu",
            "-i",
            cli_key.to_str().unwrap(),
            &target,
            "--",
            "echo hi",
        ],
    ] {
        let t0 = Instant::now();
        let out = Command::new(bin)
            .args(&args)
            .env("MOTE_KNOWN_HOSTS", &kh_empty)
            .env_remove("MOTE_GRANT")
            .stdin(Stdio::null())
            .output()
            .expect("run batch unknown host");
        assert!(
            !out.status.success(),
            "args={args:?} must fail closed on unknown host"
        );
        assert!(
            t0.elapsed() < Duration::from_secs(2),
            "args={args:?} hung instead of failing fast: {:?}",
            t0.elapsed()
        );
    }

    // 2. `--batch` & non-TTY stdin fail fast on encrypted OpenSSH private key (no TTY hang!)
    for extra in [vec!["--batch"], vec!["-o", "BatchMode=yes"], vec![]] {
        let t0 = Instant::now();
        let mut cmd = Command::new(bin);
        cmd.args(&extra)
            .args([
                "-i",
                enc_key.to_str().unwrap(),
                "--server-pub",
                &srv_pub_hex,
                &target,
                "--",
                "echo hi",
            ])
            .env_remove("MOTE_KEY_PASSPHRASE")
            .env_remove("MOTE_GRANT")
            .stdin(Stdio::null());
        let out = cmd.output().expect("run encrypted key batch");
        assert!(
            !out.status.success(),
            "encrypted key without passphrase must fail closed (extra={extra:?})"
        );
        assert!(
            t0.elapsed() < Duration::from_secs(2),
            "encrypted key prompt hung (extra={extra:?}): {:?}",
            t0.elapsed()
        );
        let err_s = String::from_utf8_lossy(&out.stderr);
        assert!(
            err_s.contains("passphrase") || err_s.contains("batch") || err_s.contains("TTY"),
            "expected clear passphrase error, got: {err_s}"
        );
    }

    // 3. `-o StrictHostKeyChecking=no` MUST fail closed explicitly
    let shkc_no = Command::new(bin)
        .args([
            "-o",
            "StrictHostKeyChecking=no",
            "-i",
            cli_key.to_str().unwrap(),
            &target,
            "--",
            "echo hi",
        ])
        .stdin(Stdio::null())
        .output()
        .expect("StrictHostKeyChecking=no");
    assert!(!shkc_no.status.success());
    let shkc_err = String::from_utf8_lossy(&shkc_no.stderr);
    assert!(
        shkc_err.contains("never disables host-key verification"),
        "expected explicit fail-closed explanation, got: {shkc_err}"
    );

    // 4. Unknown `-o` options and invalid values fail closed clearly
    for bad in [
        vec!["-o", "ForwardAgent=yes", &target],
        vec!["-o", "NoEquals", &target],
        vec!["-o", "BatchMode=maybe", &target],
        vec!["-o", "ConnectTimeout=0", &target],
        vec!["-o", "ConnectTimeout=3601", &target],
        vec!["-o", "ConnectTimeout=abc", &target],
        vec!["--connect-timeout", "0", &target],
        vec!["--connect-timeout=9999", &target],
        vec!["-o", "Port=0", &target],
        vec!["-o", "StrictHostKeyChecking=invalid", &target],
    ] {
        let out = Command::new(bin)
            .args(&bad)
            .stdin(Stdio::null())
            .output()
            .expect("run invalid -o");
        assert!(
            !out.status.success(),
            "expected failure for invalid option {bad:?}"
        );
        let err_s = String::from_utf8_lossy(&out.stderr);
        assert!(!err_s.trim().is_empty(), "expected clear error for {bad:?}");
        if bad[1] == "ForwardAgent=yes" {
            assert!(
                err_s.contains("BatchMode") && err_s.contains("ConnectTimeout"),
                "unknown -o must list supported options, got: {err_s}"
            );
        }
    }

    // 5. `-o StrictHostKeyChecking=accept-new` with case-insensitive keys + `-o IdentityFile` + `-o Port`
    //    auto-pins a brand-new host in BatchMode, then rejects @revoked & mismatches fail-closed!
    let accept_out = Command::new(bin)
        .args([
            "-o",
            "batchmode=YES",
            "-o",
            "stricthostkeychecking=ACCEPT-NEW",
            "-o",
            &format!("identityfile={}", cli_key.to_str().unwrap()),
            "-o",
            &format!("port={tcp_port}"),
            "-q",
            "127.0.0.1",
            "--",
            "echo ACCEPT_NEW_OK",
        ])
        .env("MOTE_KNOWN_HOSTS", &kh_accept)
        .env_remove("MOTE_GRANT")
        .stdin(Stdio::null())
        .output()
        .expect("accept-new");
    assert!(
        accept_out.status.success(),
        "accept-new failed: stderr={}",
        String::from_utf8_lossy(&accept_out.stderr)
    );
    assert!(String::from_utf8_lossy(&accept_out.stdout).contains("ACCEPT_NEW_OK"));
    assert!(
        accept_out.stderr.is_empty(),
        "-q should suppress TOFU pin banner, got stderr={:?}",
        String::from_utf8_lossy(&accept_out.stderr)
    );
    let pinned_txt = fs::read_to_string(&kh_accept).expect("read known_hosts_accept");
    assert!(pinned_txt.contains("ssh-ed25519"));

    // `@revoked` MUST still be rejected under `StrictHostKeyChecking=accept-new`
    fs::write(
        &kh_revoked,
        format!(
            "@revoked [127.0.0.1]:{tcp_port} {}\n",
            format_openssh_ed25519_pub(&srv_pub, "")
        ),
    )
    .unwrap();
    let rev_out = Command::new(bin)
        .args([
            "--batch",
            "-o",
            "StrictHostKeyChecking=accept-new",
            "-i",
            cli_key.to_str().unwrap(),
            &target,
            "--",
            "echo nope",
        ])
        .env("MOTE_KNOWN_HOSTS", &kh_revoked)
        .env_remove("MOTE_GRANT")
        .stdin(Stdio::null())
        .output()
        .expect("revoked accept-new");
    assert!(
        !rev_out.status.success(),
        "@revoked host key MUST be rejected even with accept-new"
    );

    // Mismatched key MUST still be rejected under `StrictHostKeyChecking=accept-new`
    let wrong_pub = IdentityKey::from_seed([0x99; 32]).public;
    fs::write(
        &kh_mismatch,
        format!(
            "[127.0.0.1]:{tcp_port} {}\n",
            format_openssh_ed25519_pub(&wrong_pub, "")
        ),
    )
    .unwrap();
    let mis_out = Command::new(bin)
        .args([
            "--batch",
            "-o",
            "StrictHostKeyChecking=accept-new",
            "-i",
            cli_key.to_str().unwrap(),
            &target,
            "--",
            "echo nope",
        ])
        .env("MOTE_KNOWN_HOSTS", &kh_mismatch)
        .env_remove("MOTE_GRANT")
        .stdin(Stdio::null())
        .output()
        .expect("mismatch accept-new");
    assert!(
        !mis_out.status.success(),
        "mismatched host key MUST be rejected even with accept-new"
    );

    // 6. `--connect-timeout 1` and `-o ConnectTimeout=1` abort cleanly against a stalled TCP listener (~1-2s)
    let stall_listener = TcpListener::bind("127.0.0.1:0").expect("bind stall listener");
    let stall_port = stall_listener.local_addr().unwrap().port();
    let stall_stop = Arc::new(AtomicBool::new(false));
    let ss = stall_stop.clone();
    let _ = stall_listener.set_nonblocking(true);
    let stall_h = thread::spawn(move || {
        let mut held = Vec::new();
        while !ss.load(Ordering::Relaxed) {
            if let Ok((conn, _)) = stall_listener.accept() {
                held.push(conn); // accept and never respond!
            } else {
                thread::sleep(Duration::from_millis(10));
            }
        }
        drop(held);
    });
    let stall_target = format!("127.0.0.1:{stall_port}");

    for timeout_args in [
        vec!["--connect-timeout", "1"],
        vec!["-o", "ConnectTimeout=1"],
        vec!["-oConnectTimeout=1"],
    ] {
        let t0 = Instant::now();
        let out = Command::new(bin)
            .args(&timeout_args)
            .args([
                "--batch",
                "-i",
                cli_key.to_str().unwrap(),
                "--server-pub",
                &srv_pub_hex,
                &stall_target,
                "--",
                "echo timeout",
            ])
            .stdin(Stdio::null())
            .output()
            .expect("stalled connect timeout");
        let elapsed = t0.elapsed();
        assert!(!out.status.success(), "stalled listener must time out");
        assert!(
            elapsed >= Duration::from_millis(800) && elapsed < Duration::from_secs(3),
            "expected ~1s timeout for {timeout_args:?}, got {elapsed:?}"
        );
    }

    // Also test UDP handshake connect-timeout against a silent blackhole UDP socket
    let bh_udp = UdpSocket::bind("127.0.0.1:0").expect("bind blackhole udp");
    let bh_udp_port = bh_udp.local_addr().unwrap().port();
    let t0 = Instant::now();
    let udp_to = Command::new(bin)
        .args([
            "--connect-timeout",
            "1",
            "--batch",
            "-i",
            cli_key.to_str().unwrap(),
            "--server-pub",
            &srv_pub_hex,
            "--tcp-port",
            &stall_port.to_string(),
            &format!("127.0.0.1:{bh_udp_port}"),
        ])
        .stdin(Stdio::null())
        .output()
        .expect("blackhole udp timeout");
    let udp_elapsed = t0.elapsed();
    assert!(!udp_to.status.success());
    assert!(
        udp_elapsed < Duration::from_secs(3),
        "UDP+TCP fallback with --connect-timeout 1 should abort within ~1-2s, got {udp_elapsed:?}"
    );
    drop(bh_udp);

    stall_stop.store(true, Ordering::Relaxed);
    let _ = stall_h.join();

    // 7. `-n` / `--stdin-null` leaves caller stdin completely untouched (tested in a real `while read` loop on Unix!)
    #[cfg(unix)]
    {
        let hosts_txt = dir.join("hosts.txt");
        fs::write(&hosts_txt, "alpha\nbeta\ngamma\n").unwrap();
        let script = format!(
            "while IFS= read -r item; do \
               \"$BIN\" -n --batch -i \"$KEY\" --server-pub \"$PUB\" \"$TGT\" -- \"cat; printf '%s\\n' '$item'\"; \
             done < \"{}\"",
            hosts_txt.display()
        );
        // Note: use double-quoted $item inside sh so the outer sh expands $item cleanly
        let script_expanded = format!(
            "while IFS= read -r item; do \
               \"$BIN\" -n --batch -i \"$KEY\" --server-pub \"$PUB\" \"$TGT\" -- \"cat; printf '[%s]\\n' \\\"$item\\\"\"; \
             done < \"{}\"",
            hosts_txt.display()
        );
        let _ = script;
        let loop_out = Command::new("/bin/sh")
            .args(["-c", &script_expanded])
            .env("BIN", bin)
            .env("KEY", cli_key.to_str().unwrap())
            .env("PUB", &srv_pub_hex)
            .env("TGT", &target)
            .output()
            .expect("run while-read loop with -n");
        assert!(
            loop_out.status.success(),
            "while-read loop failed: stderr={}",
            String::from_utf8_lossy(&loop_out.stderr)
        );
        assert_eq!(
            String::from_utf8_lossy(&loop_out.stdout),
            "[alpha]\n[beta]\n[gamma]\n",
            "-n must leave caller's stdin completely untouched across all loop iterations!"
        );
    }

    // 8. `-N` tunnel-only mode + `-q` quiet banner suppression
    // Reject `-N` without forward flag and `-N` with remote command
    let bad_n_nofwd = Command::new(bin)
        .args([
            "-N",
            "-i",
            cli_key.to_str().unwrap(),
            "--server-pub",
            &srv_pub_hex,
            &target,
        ])
        .stdin(Stdio::null())
        .output()
        .expect("-N without forward");
    assert!(!bad_n_nofwd.status.success());

    let bad_n_cmd = Command::new(bin)
        .args([
            "-N",
            "-L",
            "127.0.0.1:0:127.0.0.1:9",
            "-i",
            cli_key.to_str().unwrap(),
            "--server-pub",
            &srv_pub_hex,
            &target,
            "--",
            "echo nope",
        ])
        .stdin(Stdio::null())
        .output()
        .expect("-N with remote cmd");
    assert!(!bad_n_cmd.status.success());

    // Valid `-N -q -L` tunnel works end-to-end AND emits zero informational stderr banners!
    let (echo_port, echo_stop, echo_h) = spawn_echo_server();
    let fwd_port = free_tcp_port();
    let mut fwd_child = ChildGuard::new(
        Command::new(bin)
            .args([
                "-N",
                "-q",
                "--batch",
                "-L",
                &format!("127.0.0.1:{fwd_port}:127.0.0.1:{echo_port}"),
                "-i",
                cli_key.to_str().unwrap(),
                "--server-pub",
                &srv_pub_hex,
                &target,
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn -N -q -L tunnel"),
    );
    wait_tcp_ready(fwd_port);
    {
        let mut s = TcpStream::connect(("127.0.0.1", fwd_port)).expect("connect -N -L tunnel");
        let _ = s.set_read_timeout(Some(Duration::from_secs(3)));
        s.write_all(b"TUNNEL_N_OK\n").unwrap();
        let mut got = [0u8; 12];
        s.read_exact(&mut got).expect("read echoed bytes");
        assert_eq!(&got, b"TUNNEL_N_OK\n");
    }
    let mut fwd_stderr = fwd_child.0.as_mut().unwrap().stderr.take().unwrap();
    fwd_child.kill_and_wait();
    let mut err_buf = String::new();
    let _ = fwd_stderr.read_to_string(&mut err_buf);
    assert!(
        err_buf.trim().is_empty(),
        "-q must suppress mote-forward banner on stderr, got: {err_buf:?}"
    );

    // `-q` on `mote cp` suppresses transfer banner while still copying cleanly; errors still print with `-q`!
    let src_f = dir.join("cp_src.txt");
    let dst_f = dir.join("cp_dst.txt");
    fs::write(&src_f, b"quiet copy payload").unwrap();
    let cp_q = Command::new(bin)
        .args([
            "cp",
            "-q",
            "--batch",
            "-i",
            cli_key.to_str().unwrap(),
            "--server-pub",
            &srv_pub_hex,
            src_f.to_str().unwrap(),
            &format!("{target}:{}", dst_f.to_str().unwrap()),
        ])
        .stdin(Stdio::null())
        .output()
        .expect("mote cp -q");
    assert!(
        cp_q.status.success(),
        "cp -q failed: stderr={}",
        String::from_utf8_lossy(&cp_q.stderr)
    );
    assert!(
        cp_q.stderr.is_empty(),
        "cp -q must suppress stderr summary, got: {:?}",
        String::from_utf8_lossy(&cp_q.stderr)
    );
    assert_eq!(fs::read(&dst_f).unwrap(), b"quiet copy payload");

    // Errors still print cleanly even with `-q`!
    let q_err = Command::new(bin)
        .args(["-q", "-o", "StrictHostKeyChecking=no", &target])
        .stdin(Stdio::null())
        .output()
        .expect("-q error");
    assert!(!q_err.status.success());
    assert!(
        !String::from_utf8_lossy(&q_err.stderr).trim().is_empty(),
        "errors must still print cleanly even with -q"
    );

    echo_stop.store(true, Ordering::Relaxed);
    let _ = echo_h.join();
    let _ = fs::remove_dir_all(&dir);
}

// ============================================================================
// 3. P1.1 Live E2E: Active Session Revocation on `SIGHUP` (`--sandbox` & `--privsep`)
// ============================================================================

#[cfg(unix)]
fn write_tcp_v2_frame(conn: &mut TcpStream, pkt: &[u8]) {
    let hdr = (pkt.len() as u16).to_be_bytes();
    conn.write_all(&hdr).unwrap();
    conn.write_all(pkt).unwrap();
}

#[cfg(unix)]
fn open_named_tcp_pty_and_detach(
    tcp_port: u16,
    cli_id: &IdentityKey,
    srv_pub: [u8; 32],
    session_name: &str,
    marker_cmd: &str,
    wait_needle: &str,
) -> String {
    use mote::mote2_crypto::{
        ClientHandshakeV2, HandshakeReassembler, CAP_ALL_INTERACTIVE, HS2_MSG_SERVER_HELLO,
        PKT_V2_HANDSHAKE_FRAG,
    };
    use mote::mote2_features::TcpFrameBuffer;
    use mote::session::ClientSession;

    let mut conn = TcpStream::connect(("127.0.0.1", tcp_port)).expect("connect tcp pty");
    let _ = conn.set_nodelay(true);
    let _ = conn.set_read_timeout(Some(Duration::from_secs(5)));

    let nonce = mote::crypto::random_bytes::<16>().unwrap();
    let x_sk = mote::crypto::random_bytes::<32>().unwrap();
    let kem_d = mote::crypto::random_bytes::<32>().unwrap();
    let kem_z = mote::crypto::random_bytes::<32>().unwrap();
    let (hs, ch_frags) = ClientHandshakeV2::start(
        cli_id,
        srv_pub,
        x_sk,
        kem_d,
        kem_z,
        nonce,
        [0u8; 16],
        CAP_ALL_INTERACTIVE,
        session_name,
        &[],
    )
    .expect("start hs");
    for f in &ch_frags {
        write_tcp_v2_frame(&mut conn, f);
    }
    let _ = conn.flush();

    let epoch = Instant::now();
    let mut tb = TcpFrameBuffer::new();
    let mut reasm = HandshakeReassembler::new();
    let mut rx = [0u8; 4096];
    let sh_body = loop {
        let n = conn.read(&mut rx).expect("read sh");
        assert!(n > 0, "unexpected EOF during handshake");
        let now_us = epoch.elapsed().as_micros() as u64;
        let mut found = None;
        for p in tb.push_and_drain(&rx[..n]).unwrap() {
            if p[0] == PKT_V2_HANDSHAKE_FRAG {
                if let Ok(Some((HS2_MSG_SERVER_HELLO, _, body))) = reasm.push(1, &p, now_us) {
                    found = Some(body);
                    break;
                }
            }
        }
        if let Some(b) = found {
            break b;
        }
    };
    let now_est = epoch.elapsed().as_micros() as u64;
    let (keys, _, cc_frags) = hs.finish(&sh_body, now_est).expect("finish hs");
    for f in &cc_frags {
        write_tcp_v2_frame(&mut conn, f);
    }
    let _ = conn.flush();

    let mut cli = ClientSession::from_v2(
        keys,
        srv_pub,
        cc_frags.into_iter().next().unwrap_or_default(),
        24,
        80,
        now_est,
    );
    cli.confirmed_by_server = true;
    cli.send_resize(24, 80, now_est);
    cli.send_input(marker_cmd.as_bytes().to_vec(), now_est + 100);

    let _ = conn.set_nonblocking(true);
    let dl = Instant::now() + Duration::from_secs(5);
    let mut captured = String::new();
    while Instant::now() < dl {
        let now = epoch.elapsed().as_micros() as u64;
        if let Ok(pkts) = cli.poll_tx(now) {
            let _ = conn.set_nonblocking(false);
            for p in pkts {
                write_tcp_v2_frame(&mut conn, &p);
            }
            let _ = conn.flush();
            let _ = conn.set_nonblocking(true);
        }
        match conn.read(&mut rx) {
            Ok(0) => break,
            Ok(n) => {
                for p in tb.push_and_drain(&rx[..n]).unwrap() {
                    let _ = cli.on_packet(&p, now);
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
            Err(_) => break,
        }
        captured.clear();
        for r in 0..cli.viewport.rows {
            captured.push_str(&cli.viewport.row_text(r));
            captured.push('\n');
        }
        if captured.contains(wait_needle) {
            break;
        }
        thread::sleep(Duration::from_millis(8));
    }
    // Drop TCP socket WITHOUT closing/HUPing the remote shell -> daemon detaches `-s <name>`!
    drop(conn);
    // Give daemon loop a brief moment to detect TCP EOF and move PTY into `detached`.
    thread::sleep(Duration::from_millis(80));
    captured
}

#[cfg(unix)]
fn wait_child_exit_within(child: &mut ChildGuard, limit: Duration) -> Option<std::process::ExitStatus> {
    let dl = Instant::now() + limit;
    while Instant::now() < dl {
        if let Ok(Some(st)) = child.try_wait() {
            return Some(st);
        }
        thread::sleep(Duration::from_millis(10));
    }
    None
}

#[cfg(unix)]
fn run_live_sighup_revocation_scenario(mode_flag: &str) {
    let bin = env!("CARGO_BIN_EXE_mote");
    let tag = mode_flag.trim_start_matches('-');
    let dir = unique_tmp_dir(&format!("revoke_{tag}"));

    let srv_seed = [0x51; 32];
    let cli_a_seed = [0x52; 32];
    let cli_b_seed = [0x53; 32];
    let srv_pub = IdentityKey::from_seed(srv_seed).public;
    let cli_a_id = IdentityKey::from_seed(cli_a_seed);
    let cli_a_pub = cli_a_id.public;
    let cli_b_pub = IdentityKey::from_seed(cli_b_seed).public;
    let srv_pub_hex = hex_encode(&srv_pub);

    let srv_key = dir.join("host.key");
    let key_a = dir.join("client_a.key");
    let key_b = dir.join("client_b.key");
    let auth_file = dir.join("authorized_keys");
    let audit_file = dir.join("audit.jsonl");

    fs::write(&srv_key, hex_encode(&srv_seed)).unwrap();
    fs::write(&key_a, hex_encode(&cli_a_seed)).unwrap();
    fs::write(&key_b, hex_encode(&cli_b_seed)).unwrap();

    let pub_a_line = format_openssh_ed25519_pub(&cli_a_pub, "client-a");
    let pub_b_line = format_openssh_ed25519_pub(&cli_b_pub, "client-b");
    fs::write(&auth_file, format!("{pub_a_line}\n{pub_b_line}\n")).unwrap();

    let udp_port = free_udp_port();
    let tcp_port = free_tcp_port();
    let mut daemon = ChildGuard::new(
        Command::new(bin)
            .args([
                "daemon",
                "--host-key",
                srv_key.to_str().unwrap(),
                "--auth",
                auth_file.to_str().unwrap(),
                "--listen-udp",
                &format!("127.0.0.1:{udp_port}"),
                "--listen-tcp",
                &format!("127.0.0.1:{tcp_port}"),
                "--audit-log",
                audit_file.to_str().unwrap(),
                "--shell",
                "/bin/sh",
                mode_flag,
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn daemon"),
    );
    wait_tcp_ready(tcp_port);

    let tcp_target = format!("127.0.0.1:{tcp_port}");
    let udp_target = format!("127.0.0.1:{udp_port}");
    let (echo_port, echo_stop, echo_h) = spawn_echo_server();

    // A1. Client A opens & detaches named session `-s work`, exporting a marker var and reporting its PID.
    let detached_screen = open_named_tcp_pty_and_detach(
        tcp_port,
        &cli_a_id,
        srv_pub,
        "work",
        "export MOTE_DETACHED=still_here; printf 'DET''_PID=%d:END''PID\\n' \"$$\"\n",
        ":ENDPID",
    );
    let detached_pid: i32 = detached_screen
        .split("DET_PID=")
        .nth(1)
        .and_then(|rest| rest.split(":ENDPID").next())
        .and_then(|num| num.trim().parse::<i32>().ok())
        .unwrap_or_else(|| panic!("[{mode_flag}] failed to parse detached PID from {detached_screen:?}"));
    assert!(
        unsafe { libc::kill(detached_pid, 0) } == 0,
        "[{mode_flag}] detached -s work shell pid={detached_pid} must be alive before SIGHUP"
    );

    // A2. Client A opens an active `--raw` interactive PTY staying alive (`sleep 60`)
    let mut raw_child = ChildGuard::new(
        Command::new(bin)
            .args([
                "--raw",
                "--batch",
                "-i",
                key_a.to_str().unwrap(),
                "--server-pub",
                &srv_pub_hex,
                &tcp_target,
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn client A --raw"),
    );
    let mut raw_in = raw_child.0.as_mut().unwrap().stdin.take().unwrap();
    let mut raw_out = raw_child.0.as_mut().unwrap().stdout.take().unwrap();
    let raw_ready = Arc::new(AtomicBool::new(false));
    let raw_ready_bg = raw_ready.clone();
    let raw_reader = thread::spawn(move || {
        let mut acc = Vec::new();
        let mut buf = [0u8; 512];
        while let Ok(n) = raw_out.read(&mut buf) {
            if n == 0 {
                break;
            }
            acc.extend_from_slice(&buf[..n]);
            if String::from_utf8_lossy(&acc).contains("RAW_LIVE_A") {
                raw_ready_bg.store(true, Ordering::Release);
            }
        }
    });
    raw_in.write_all(b"printf 'RAW''_LIVE_A\\n'; sleep 60\n").unwrap();
    raw_in.flush().unwrap();
    let dl = Instant::now() + Duration::from_secs(5);
    while !raw_ready.load(Ordering::Acquire) && Instant::now() < dl {
        thread::sleep(Duration::from_millis(15));
    }
    assert!(
        raw_ready.load(Ordering::Acquire),
        "[{mode_flag}] Client A --raw PTY did not become live"
    );

    // A3. Client A opens an active UDP interactive PTY staying alive (`sleep 60`)
    let mut udp_child = ChildGuard::new(
        Command::new(bin)
            .args([
                "--batch",
                "-i",
                key_a.to_str().unwrap(),
                "--server-pub",
                &srv_pub_hex,
                &udp_target,
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn client A UDP PTY"),
    );
    let mut udp_in = udp_child.0.as_mut().unwrap().stdin.take().unwrap();
    let mut udp_out = udp_child.0.as_mut().unwrap().stdout.take().unwrap();
    let udp_ready = Arc::new(AtomicBool::new(false));
    let udp_ready_bg = udp_ready.clone();
    let udp_reader = thread::spawn(move || {
        let mut acc = Vec::new();
        let mut buf = [0u8; 512];
        while let Ok(n) = udp_out.read(&mut buf) {
            if n == 0 {
                break;
            }
            acc.extend_from_slice(&buf[..n]);
            if String::from_utf8_lossy(&acc).contains("UDP_LIVE_A") {
                udp_ready_bg.store(true, Ordering::Release);
            }
        }
    });
    udp_in.write_all(b"printf 'UDP''_LIVE_A\\n'; sleep 60\n").unwrap();
    udp_in.flush().unwrap();
    let dl = Instant::now() + Duration::from_secs(5);
    while !udp_ready.load(Ordering::Acquire) && Instant::now() < dl {
        thread::sleep(Duration::from_millis(15));
    }
    assert!(
        udp_ready.load(Ordering::Acquire),
        "[{mode_flag}] Client A UDP PTY did not become live"
    );

    // A3b. Client A opens an active TCP interactive PTY (`--tcp -s active_tcp`) staying alive (`sleep 60`)
    let mut tcp_pty_child = ChildGuard::new(
        Command::new(bin)
            .args([
                "--tcp",
                "-s",
                "active_tcp",
                "--batch",
                "-i",
                key_a.to_str().unwrap(),
                "--server-pub",
                &srv_pub_hex,
                &tcp_target,
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn client A TCP PTY"),
    );
    let mut tcp_pty_in = tcp_pty_child.0.as_mut().unwrap().stdin.take().unwrap();
    let mut tcp_pty_out = tcp_pty_child.0.as_mut().unwrap().stdout.take().unwrap();
    let tcp_pty_ready = Arc::new(AtomicBool::new(false));
    let tcp_pty_ready_bg = tcp_pty_ready.clone();
    let tcp_pty_reader = thread::spawn(move || {
        let mut acc = Vec::new();
        let mut buf = [0u8; 512];
        while let Ok(n) = tcp_pty_out.read(&mut buf) {
            if n == 0 {
                break;
            }
            acc.extend_from_slice(&buf[..n]);
            if String::from_utf8_lossy(&acc).contains("TCP_LIVE_A") {
                tcp_pty_ready_bg.store(true, Ordering::Release);
            }
        }
    });
    tcp_pty_in
        .write_all(b"export MOTE_TCP_REV=alive; printf 'TCP''_LIVE_A\\n'; sleep 60\n")
        .unwrap();
    tcp_pty_in.flush().unwrap();
    let dl = Instant::now() + Duration::from_secs(5);
    while !tcp_pty_ready.load(Ordering::Acquire) && Instant::now() < dl {
        thread::sleep(Duration::from_millis(15));
    }
    assert!(
        tcp_pty_ready.load(Ordering::Acquire),
        "[{mode_flag}] Client A TCP PTY did not become live"
    );

    // A4. Client A opens an active `-L` TCP port forward with an established live stream
    let fwd_a_port = free_tcp_port();
    let _fwd_a_proc = ChildGuard::new(
        Command::new(bin)
            .args([
                "-N",
                "-q",
                "--batch",
                "-L",
                &format!("127.0.0.1:{fwd_a_port}:127.0.0.1:{echo_port}"),
                "-i",
                key_a.to_str().unwrap(),
                "--server-pub",
                &srv_pub_hex,
                &tcp_target,
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn client A -L"),
    );
    wait_tcp_ready(fwd_a_port);
    let mut stream_a = TcpStream::connect(("127.0.0.1", fwd_a_port)).expect("connect stream A");
    let _ = stream_a.set_read_timeout(Some(Duration::from_secs(3)));
    stream_a.write_all(b"A_PRE\n").unwrap();
    let mut got_a = [0u8; 6];
    stream_a.read_exact(&mut got_a).expect("echo A_PRE");
    assert_eq!(&got_a, b"A_PRE\n");

    // A5. Client A opens a long-running `exec` (`sleep 60`)
    let exec_marker = dir.join("exec_started");
    let mut exec_a = ChildGuard::new(
        Command::new(bin)
            .args([
                "-n",
                "--batch",
                "-i",
                key_a.to_str().unwrap(),
                "--server-pub",
                &srv_pub_hex,
                &tcp_target,
                "--",
                &format!("touch {}; sleep 60", exec_marker.display()),
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn client A exec"),
    );
    let dl = Instant::now() + Duration::from_secs(5);
    while !exec_marker.exists() && Instant::now() < dl {
        thread::sleep(Duration::from_millis(15));
    }
    assert!(
        exec_marker.exists(),
        "[{mode_flag}] Client A exec did not start before SIGHUP"
    );

    // A6. Client A opens a live collab observer (`mote attach -s work --json`)
    let mut collab_a = ChildGuard::new(
        Command::new(bin)
            .args([
                "attach",
                "-s",
                "work",
                "--json",
                "--batch",
                "-i",
                key_a.to_str().unwrap(),
                "--server-pub",
                &srv_pub_hex,
                &tcp_target,
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn client A collab observer"),
    );
    // Wait briefly so observer receives initial snapshot
    thread::sleep(Duration::from_millis(120));
    assert!(
        collab_a.try_wait().unwrap().is_none(),
        "[{mode_flag}] Client A collab observer should be active before SIGHUP"
    );

    // B1. Client B opens an active `-L` TCP port forward with an established live stream
    let fwd_b_port = free_tcp_port();
    let _fwd_b_proc = ChildGuard::new(
        Command::new(bin)
            .args([
                "-N",
                "-q",
                "--batch",
                "-L",
                &format!("127.0.0.1:{fwd_b_port}:127.0.0.1:{echo_port}"),
                "-i",
                key_b.to_str().unwrap(),
                "--server-pub",
                &srv_pub_hex,
                &tcp_target,
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn client B -L"),
    );
    wait_tcp_ready(fwd_b_port);
    let mut stream_b = TcpStream::connect(("127.0.0.1", fwd_b_port)).expect("connect stream B");
    let _ = stream_b.set_read_timeout(Some(Duration::from_secs(3)));
    stream_b.write_all(b"B_PRE\n").unwrap();
    let mut got_b = [0u8; 6];
    stream_b.read_exact(&mut got_b).expect("echo B_PRE");
    assert_eq!(&got_b, b"B_PRE\n");

    // === REVOKE CLIENT A (leaving Client B) AND SEND SIGHUP! ===
    fs::write(&auth_file, format!("{pub_b_line}\n")).unwrap();
    let hup_at = Instant::now();
    unsafe {
        assert_eq!(
            libc::kill(daemon.id() as libc::pid_t, libc::SIGHUP),
            0,
            "[{mode_flag}] failed to send SIGHUP"
        );
    }

    // 1. Client A's active `-L` TCP stream MUST terminate immediately (< 1s)
    let _ = stream_a.set_read_timeout(Some(Duration::from_millis(950)));
    let mut eof_buf = [0u8; 64];
    let read_res = stream_a.read(&mut eof_buf);
    let fwd_elapsed = hup_at.elapsed();
    assert!(
        matches!(read_res, Ok(0) | Err(_)) && fwd_elapsed < Duration::from_secs(1),
        "[{mode_flag}] Client A -L tunnel must terminate < 1s after SIGHUP (res={read_res:?}, elapsed={fwd_elapsed:?})"
    );

    // 2. Client A's active `--raw` PTY MUST terminate immediately (< 1s)
    let raw_st = wait_child_exit_within(&mut raw_child, Duration::from_secs(1).saturating_sub(hup_at.elapsed()).max(Duration::from_millis(100)));
    assert!(
        raw_st.is_some() && hup_at.elapsed() < Duration::from_secs(1),
        "[{mode_flag}] Client A --raw PTY must terminate < 1s after SIGHUP (status={raw_st:?}, elapsed={:?})",
        hup_at.elapsed()
    );

    // 3. Client A's active UDP PTY MUST terminate immediately (< 1s)
    let udp_st = wait_child_exit_within(&mut udp_child, Duration::from_secs(1).saturating_sub(hup_at.elapsed()).max(Duration::from_millis(100)));
    assert!(
        udp_st.is_some() && hup_at.elapsed() < Duration::from_secs(1),
        "[{mode_flag}] Client A UDP PTY must terminate < 1s after SIGHUP (status={udp_st:?}, elapsed={:?})",
        hup_at.elapsed()
    );

    // 3b. Client A's active `--tcp -s active_tcp` PTY MUST terminate immediately (< 1s)
    let tcp_pty_st = wait_child_exit_within(
        &mut tcp_pty_child,
        Duration::from_secs(1)
            .saturating_sub(hup_at.elapsed())
            .max(Duration::from_millis(100)),
    );
    assert!(
        tcp_pty_st.is_some() && hup_at.elapsed() < Duration::from_secs(1),
        "[{mode_flag}] Client A TCP PTY must terminate < 1s after SIGHUP (status={tcp_pty_st:?}, elapsed={:?})",
        hup_at.elapsed()
    );

    // 4. Client A's active `exec` (`sleep 60`) MUST terminate immediately (< 1s)
    let exec_st = wait_child_exit_within(&mut exec_a, Duration::from_secs(1).saturating_sub(hup_at.elapsed()).max(Duration::from_millis(100)));
    assert!(
        exec_st.is_some() && hup_at.elapsed() < Duration::from_secs(1),
        "[{mode_flag}] Client A exec must terminate < 1s after SIGHUP (status={exec_st:?}, elapsed={:?})",
        hup_at.elapsed()
    );

    // 5. Client A's active collab observer MUST terminate immediately (< 1s)
    let collab_st = wait_child_exit_within(&mut collab_a, Duration::from_secs(1).saturating_sub(hup_at.elapsed()).max(Duration::from_millis(100)));
    assert!(
        collab_st.is_some() && hup_at.elapsed() < Duration::from_secs(1),
        "[{mode_flag}] Client A collab observer must terminate < 1s after SIGHUP (status={collab_st:?}, elapsed={:?})",
        hup_at.elapsed()
    );

    // 6. Client A's detached `-s work` shell PID MUST be killed & reaped (< 1s)
    let mut detached_dead = false;
    while hup_at.elapsed() < Duration::from_secs(1) {
        if unsafe { libc::kill(detached_pid, 0) } != 0 {
            detached_dead = true;
            break;
        }
        thread::sleep(Duration::from_millis(15));
    }
    assert!(
        detached_dead,
        "[{mode_flag}] Client A detached -s work shell pid={detached_pid} must be purged < 1s after SIGHUP"
    );

    // 7. Client B's ALREADY-ESTABLISHED `-L` tunnel continues working uninterrupted!
    stream_b.write_all(b"B_POST\n").unwrap();
    let mut got_b2 = [0u8; 7];
    stream_b
        .read_exact(&mut got_b2)
        .expect("Client B existing -L tunnel must survive Client A's revocation");
    assert_eq!(&got_b2, b"B_POST\n");

    // 8. Client B new exec continues working, while Client A new exec is rejected!
    let b_exec = Command::new(bin)
        .args([
            "-n",
            "--batch",
            "-i",
            key_b.to_str().unwrap(),
            "--server-pub",
            &srv_pub_hex,
            &tcp_target,
            "--",
            "printf CLIENT_B_OK",
        ])
        .stdin(Stdio::null())
        .output()
        .expect("Client B exec after SIGHUP");
    assert!(b_exec.status.success());
    assert_eq!(String::from_utf8_lossy(&b_exec.stdout), "CLIENT_B_OK");

    let a_new = Command::new(bin)
        .args([
            "-n",
            "--batch",
            "-i",
            key_a.to_str().unwrap(),
            "--server-pub",
            &srv_pub_hex,
            &tcp_target,
            "--",
            "printf SHOULD_FAIL",
        ])
        .stdin(Stdio::null())
        .output()
        .expect("Client A new exec after SIGHUP");
    assert!(
        !a_new.status.success(),
        "[{mode_flag}] revoked Client A must be rejected on new connections"
    );

    // 9. Re-authorize Client A, send SIGHUP, reconnect `-s work`, and prove old detached shell was truly purged!
    fs::write(&auth_file, format!("{pub_a_line}\n{pub_b_line}\n")).unwrap();
    unsafe {
        assert_eq!(libc::kill(daemon.id() as libc::pid_t, libc::SIGHUP), 0);
    }
    thread::sleep(Duration::from_millis(80));
    let fresh_screen = open_named_tcp_pty_and_detach(
        tcp_port,
        &cli_a_id,
        srv_pub,
        "work",
        "printf 'CHECK''_VAR=[%s]:END''VAR\\n' \"$MOTE_DETACHED\"\n",
        ":ENDVAR",
    );
    assert!(
        fresh_screen.contains("CHECK_VAR=[]:ENDVAR"),
        "[{mode_flag}] re-authorized Client A should get a fresh -s work shell (old detached session purged), got: {fresh_screen:?}"
    );
    // Also prove the revoked active `--tcp -s active_tcp` PTY was NOT stored into `detached`!
    let fresh_tcp = open_named_tcp_pty_and_detach(
        tcp_port,
        &cli_a_id,
        srv_pub,
        "active_tcp",
        "printf 'TCP''_VAR=[%s]:END''TCP\\n' \"$MOTE_TCP_REV\"\n",
        ":ENDTCP",
    );
    assert!(
        fresh_tcp.contains("TCP_VAR=[]:ENDTCP"),
        "[{mode_flag}] revoked active --tcp -s active_tcp must NOT be stored into detached, got: {fresh_tcp:?}"
    );

    drop(raw_in);
    drop(udp_in);
    drop(tcp_pty_in);
    let _ = raw_reader.join();
    let _ = udp_reader.join();
    let _ = tcp_pty_reader.join();
    daemon.kill_and_wait();
    echo_stop.store(true, Ordering::Relaxed);
    let _ = echo_h.join();

    // 10. Verify `audit.jsonl` Ed25519 hash chain AND `"session_revoked"` entries!
    let audit_txt = fs::read_to_string(&audit_file).expect("read audit.jsonl");
    let verified = mote::v03_ops::verify_audit_jsonl(&audit_txt, &srv_pub)
        .expect("audit.jsonl Ed25519 hash chain must verify cleanly");
    assert!(verified >= 7, "[{mode_flag}] expected >=7 audit entries, got {verified}");
    let revoked_count = audit_txt.matches("\"event\":\"session_revoked\"").count();
    assert!(
        revoked_count >= 6,
        "[{mode_flag}] expected >=6 session_revoked audit entries (raw/udp/tcp/fwd/detached/exec/collab), got {revoked_count} in:\n{audit_txt}"
    );
    assert!(audit_txt.contains("raw_pty:"));
    assert!(audit_txt.contains("udp_pty:"));
    assert!(audit_txt.contains("tcp_pty:active_tcp"));
    assert!(audit_txt.contains("tcp_fwd:"));
    assert!(audit_txt.contains("detached_pty:work"));

    let _ = fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn live_sighup_active_revocation_sandbox_e2e() {
    run_live_sighup_revocation_scenario("--sandbox");
}

#[cfg(unix)]
#[test]
fn live_sighup_active_revocation_privsep_e2e() {
    run_live_sighup_revocation_scenario("--privsep");
}

#[cfg(unix)]
#[test]
fn live_sighup_ca_cert_revocation_e2e() {
    let bin = env!("CARGO_BIN_EXE_mote");
    let dir = unique_tmp_dir("revoke_ca");

    let srv_seed = [0x61; 32];
    let ca_seed = [0x62; 32];
    let cli_a_seed = [0x63; 32];
    let cli_b_seed = [0x64; 32];
    let srv_pub = IdentityKey::from_seed(srv_seed).public;
    let ca_id = IdentityKey::from_seed(ca_seed);
    let cli_a_pub = IdentityKey::from_seed(cli_a_seed).public;
    let cli_b_pub = IdentityKey::from_seed(cli_b_seed).public;
    let srv_pub_hex = hex_encode(&srv_pub);

    let srv_key = dir.join("host.key");
    let key_a = dir.join("cli_a.key");
    let key_b = dir.join("cli_b.key");
    let cert_a = dir.join("cli_a.cert");
    let auth_file = dir.join("authorized_keys");
    let ca_file = dir.join("ca.pub");
    let audit_file = dir.join("audit.jsonl");

    fs::write(&srv_key, hex_encode(&srv_seed)).unwrap();
    fs::write(&key_a, hex_encode(&cli_a_seed)).unwrap();
    fs::write(&key_b, hex_encode(&cli_b_seed)).unwrap();
    fs::write(
        &auth_file,
        format!("{}\n", format_openssh_ed25519_pub(&cli_b_pub, "cli-b")),
    )
    .unwrap();
    fs::write(
        &ca_file,
        format!("{}\n", format_openssh_ed25519_pub(&ca_id.public, "ca-a")),
    )
    .unwrap();

    mote::v03_ops::issue_cert_to_file(
        &ca_id,
        cli_a_pub,
        42,
        600,
        mote::mote2_crypto::CAP_ALL_INTERACTIVE,
        "",
        &cert_a,
    )
    .expect("issue CA cert");

    let tcp_port = free_tcp_port();
    let mut daemon = ChildGuard::new(
        Command::new(bin)
            .args([
                "daemon",
                "--host-key",
                srv_key.to_str().unwrap(),
                "--auth",
                auth_file.to_str().unwrap(),
                "--trusted-ca",
                ca_file.to_str().unwrap(),
                "--no-udp",
                "--listen-tcp",
                &format!("127.0.0.1:{tcp_port}"),
                "--audit-log",
                audit_file.to_str().unwrap(),
                "--shell",
                "/bin/sh",
                "--sandbox",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn CA daemon"),
    );
    wait_tcp_ready(tcp_port);
    let tcp_target: SocketAddr = SocketAddr::from(([127, 0, 0, 1], tcp_port));
    let tcp_target_s = tcp_target.to_string();

    // Client A connects using CA-signed cert in `--raw` PTY
    let mut raw_a = ChildGuard::new(
        Command::new(bin)
            .args([
                "--raw",
                "--batch",
                "-i",
                key_a.to_str().unwrap(),
                "--cert",
                cert_a.to_str().unwrap(),
                "--server-pub",
                &srv_pub_hex,
                &tcp_target_s,
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn CA raw PTY"),
    );
    let mut raw_in = raw_a.0.as_mut().unwrap().stdin.take().unwrap();
    let mut raw_out = raw_a.0.as_mut().unwrap().stdout.take().unwrap();
    let ready = Arc::new(AtomicBool::new(false));
    let ready_bg = ready.clone();
    let r_h = thread::spawn(move || {
        let mut acc = Vec::new();
        let mut buf = [0u8; 512];
        while let Ok(n) = raw_out.read(&mut buf) {
            if n == 0 {
                break;
            }
            acc.extend_from_slice(&buf[..n]);
            if String::from_utf8_lossy(&acc).contains("CA_RAW_LIVE") {
                ready_bg.store(true, Ordering::Release);
            }
        }
    });
    raw_in.write_all(b"echo CA_RAW_LIVE; sleep 60\n").unwrap();
    raw_in.flush().unwrap();
    let dl = Instant::now() + Duration::from_secs(5);
    while !ready.load(Ordering::Acquire) && Instant::now() < dl {
        thread::sleep(Duration::from_millis(15));
    }
    assert!(ready.load(Ordering::Acquire));

    // Remove CA from ca.pub (Client B remains in authorized_keys so reload succeeds) & send SIGHUP!
    fs::write(&ca_file, "# CA revoked\n").unwrap();
    let hup_at = Instant::now();
    unsafe {
        assert_eq!(libc::kill(daemon.id() as libc::pid_t, libc::SIGHUP), 0);
    }

    let st = wait_child_exit_within(&mut raw_a, Duration::from_secs(1));
    assert!(
        st.is_some() && hup_at.elapsed() < Duration::from_secs(1),
        "CA-cert session must terminate < 1s after CA removed + SIGHUP (status={st:?})"
    );

    // Client B still works!
    let b_out = Command::new(bin)
        .args([
            "-n",
            "--batch",
            "-i",
            key_b.to_str().unwrap(),
            "--server-pub",
            &srv_pub_hex,
            &tcp_target_s,
            "--",
            "printf B_ALIVE",
        ])
        .stdin(Stdio::null())
        .output()
        .expect("Client B after CA revoke");
    assert!(b_out.status.success());
    assert_eq!(String::from_utf8_lossy(&b_out.stdout), "B_ALIVE");

    drop(raw_in);
    let _ = r_h.join();
    daemon.kill_and_wait();

    let audit_txt = fs::read_to_string(&audit_file).expect("read audit.jsonl");
    mote::v03_ops::verify_audit_jsonl(&audit_txt, &srv_pub).expect("verify CA audit log");
    assert!(
        audit_txt.contains("\"event\":\"session_revoked\""),
        "expected session_revoked audit entry for revoked CA session, got:\n{audit_txt}"
    );

    let _ = fs::remove_dir_all(&dir);
}
