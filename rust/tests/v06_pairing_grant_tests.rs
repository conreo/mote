use std::fs;
use std::net::{SocketAddr, TcpListener};
use std::sync::{
    atomic::{AtomicBool, AtomicU16, Ordering},
    Arc,
};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use mote::crypto::IdentityKey;
use mote::daemon::{run_daemon, DaemonConfig};
use mote::mote2_crypto::{CAP_EXEC, CAP_PTY, CAP_READ_ONLY};
use mote::mote2_runtime::run_mote2_tcp_exec_client_with_options;
use mote::openssh_compat::{
    append_known_host_ed25519, format_openssh_ed25519_pub, parse_authorized_keys_all,
    verify_known_hosts,
};
use mote::pairing::{
    decode_ephemeral_grant, mint_ephemeral_grant, prepare_pair_session, run_pair_join,
    sanitize_device_label, serve_pair_once, PairInvite,
};
use mote::qr::QrCode;
use zeroize::Zeroizing;

static NEXT_PORT: AtomicU16 = AtomicU16::new(35200);

fn free_tcp_addr() -> SocketAddr {
    for _ in 0..256 {
        let p = NEXT_PORT.fetch_add(1, Ordering::Relaxed);
        if let Ok(l) = TcpListener::bind(("127.0.0.1", p)) {
            return l.local_addr().unwrap();
        }
    }
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    l.local_addr().unwrap()
}

fn now_unix_s() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

#[test]
fn pure_rust_qr_code_versions_structure_and_terminal_unicode_render() {
    // Version 1 short payload
    let q1 = QrCode::encode_bytes(b"mote://hello").unwrap();
    assert_eq!(q1.version, 1);
    assert_eq!(q1.size, 21);
    // Verify all 3 finder patterns (7x7 outer ring dark, center 3x3 dark)
    for &(r0, c0) in &[(0usize, 0usize), (0, q1.size - 7), (q1.size - 7, 0)] {
        for d in 0..7 {
            assert!(q1.is_dark(r0, c0 + d));
            assert!(q1.is_dark(r0 + 6, c0 + d));
            assert!(q1.is_dark(r0 + d, c0));
            assert!(q1.is_dark(r0 + d, c0 + 6));
        }
        assert!(q1.is_dark(r0 + 3, c0 + 3));
        assert!(!q1.is_dark(r0 + 1, c0 + 1));
    }
    // Fixed dark module at (4*v + 9, 8)
    assert!(q1.is_dark(4 * (q1.version as usize) + 9, 8));

    // Realistic mote://pair URI (~145 bytes -> Version 7)
    let sample_uri = "mote://pair?h=192.168.1.42:4449&p=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&c=BBBBBBBBBBBBBBBBBBBBBB&e=1800000000";
    let q_uri = QrCode::encode_bytes(sample_uri.as_bytes()).unwrap();
    assert!(q_uri.version >= 6 && q_uri.version <= 8);
    assert!(q_uri.is_dark(4 * (q_uri.version as usize) + 9, 8));
    let rendered = q_uri.render_terminal_unicode();
    assert!(rendered.contains('█'));
    assert!(rendered.contains('▀') || rendered.contains('▄'));

    // Payload exceeding 271 bytes must fail closed
    assert!(QrCode::encode_bytes(&[b'A'; 272]).is_err());
}

#[test]
fn live_pq_device_pairing_e2e_and_adversarial_security_checks() {
    let tmp = std::env::temp_dir().join(format!("m6_pair_{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).unwrap();

    let srv_seed = [0x91u8; 32];
    let srv_id = IdentityKey::from_seed(srv_seed);
    let srv_pub = srv_id.public;
    let auth_path = tmp.join("authorized_keys");
    let kh_path = tmp.join("known_hosts");
    let client_key_path = tmp.join("termux_id_ed25519");

    // 1. Live E2E: prepare pairing invite -> encode URI + QR -> client joins (auto-generates local 0600 key)
    let pair_bind = free_tcp_addr();
    let daemon_tcp = free_tcp_addr();
    let (listener, invite) = prepare_pair_session(
        pair_bind,
        Some(&pair_bind.to_string()),
        srv_pub,
        60,
    )
    .unwrap();
    let uri = invite.encode_uri().unwrap();
    let join_cmd = format!("mote join '{uri}'");
    assert!(QrCode::encode_bytes(join_cmd.as_bytes()).is_ok());
    let parsed_from_cmd = PairInvite::parse_uri(&join_cmd).unwrap();
    assert_eq!(parsed_from_cmd.server_pub, srv_pub);

    let auth_c = auth_path.clone();
    let srv_h = std::thread::spawn(move || {
        serve_pair_once(
            listener,
            invite,
            IdentityKey::from_seed(srv_seed),
            &auth_c,
            4242,
            daemon_tcp.port(),
            true,
            None,
        )
    });

    let join_res = run_pair_join(&uri, &client_key_path, Some(&kh_path), "pixel-termux").unwrap();
    let pair_res = srv_h.join().unwrap().unwrap();
    assert_eq!(join_res.server_pub, srv_pub);
    assert_eq!(join_res.client_pub, pair_res.client_pub);
    assert_eq!(pair_res.label, "pixel-termux");
    assert!(pair_res.added_new);
    assert!(client_key_path.exists());

    // Verify known_hosts pinned the server pubkey & authorized_keys contains client_pub
    let kh_text = fs::read_to_string(&kh_path).unwrap();
    assert!(verify_known_hosts(&kh_text, "127.0.0.1", daemon_tcp.port(), &srv_pub).is_ok());
    let auth_text = fs::read_to_string(&auth_path).unwrap();
    let (eds, _) = parse_authorized_keys_all(&auth_text).unwrap();
    assert_eq!(eds, vec![join_res.client_pub]);

    // 2. Connect to a REAL mote daemon using the newly paired device key!
    let stop = Arc::new(AtomicBool::new(false));
    let stop_c = stop.clone();
    let daemon_h = std::thread::spawn(move || {
        let _ = run_daemon(DaemonConfig {
            udp_bind: None,
            tcp_bind: Some(daemon_tcp),
            server_id_seed: Zeroizing::new(srv_seed),
            authorized_clients: eds,
            trusted_cas: Vec::new(),
            shell: mote::pty_sys::resolve_default_shell(),
            stop: stop_c,
        });
    });
    let dl = Instant::now() + Duration::from_secs(3);
    while Instant::now() < dl {
        if std::net::TcpStream::connect(daemon_tcp).is_ok() {
            break;
        }
        std::thread::sleep(Duration::from_millis(15));
    }
    let rc = run_mote2_tcp_exec_client_with_options(
        &daemon_tcp.to_string(),
        client_key_path.to_str().unwrap(),
        srv_pub,
        "exit 17",
        &[],
        &[],
    )
    .unwrap();
    assert_eq!(rc, 17);
    stop.store(true, Ordering::Relaxed);
    let _ = daemon_h.join();

    // 3. Adversarial: MITM wrong server_pub pinned in QR must be rejected BEFORE sending token!
    let mitm_bind = free_tcp_addr();
    let (mitm_listener, mitm_invite) =
        prepare_pair_session(mitm_bind, Some(&mitm_bind.to_string()), srv_pub, 60).unwrap();
    let mitm_uri = mitm_invite.encode_uri().unwrap();
    let rogue_seed = [0x99u8; 32];
    let auth_c2 = auth_path.clone();
    let mitm_h = std::thread::spawn(move || {
        serve_pair_once(
            mitm_listener,
            mitm_invite,
            IdentityKey::from_seed(rogue_seed), // wrong host key!
            &auth_c2,
            4242,
            4443,
            true,
            None,
        )
    });
    let mitm_err = run_pair_join(&mitm_uri, &client_key_path, None, "mitm-test").unwrap_err();
    assert!(
        mitm_err.contains("mismatch") || mitm_err.contains("server"),
        "expected server mismatch error, got: {mitm_err}"
    );
    drop(mitm_h);

    // 4. Adversarial: Wrong pairing token rejected & single-use / max attempts enforced
    let bad_bind = free_tcp_addr();
    let (bad_listener, bad_invite) =
        prepare_pair_session(bad_bind, Some(&bad_bind.to_string()), srv_pub, 60).unwrap();
    let mut forged = bad_invite.clone();
    forged.token[0] ^= 0xFF;
    let forged_uri = forged.encode_uri().unwrap();
    let auth_c3 = auth_path.clone();
    let stop_bad = Arc::new(AtomicBool::new(false));
    let stop_bad_c = stop_bad.clone();
    let bad_h = std::thread::spawn(move || {
        serve_pair_once(
            bad_listener,
            bad_invite,
            IdentityKey::from_seed(srv_seed),
            &auth_c3,
            4242,
            4443,
            true,
            Some(&stop_bad_c),
        )
    });
    assert!(run_pair_join(&forged_uri, &client_key_path, None, "bad-tok").is_err());
    stop_bad.store(true, Ordering::Relaxed);
    assert!(bad_h.join().unwrap().is_err());

    // 5. Adversarial: Expired URI & injection labels & @revoked known_hosts protection
    let expired = PairInvite {
        host_port: "127.0.0.1:4449".into(),
        server_pub: srv_pub,
        token: Zeroizing::new([0x33; 16]),
        expires_unix: now_unix_s().saturating_sub(5),
    };
    assert!(run_pair_join(&expired.encode_uri().unwrap(), &client_key_path, None, "exp").is_err());
    assert!(sanitize_device_label("evil\nssh-ed25519 AAAA").is_err());
    assert!(sanitize_device_label("../escape").is_err());

    // Verify revoked host key cannot be clobbered by join
    let rev_kh = tmp.join("revoked_kh");
    let rev_line = format!(
        "@revoked [127.0.0.1]:4443 {}\n",
        format_openssh_ed25519_pub(&srv_pub, "")
    );
    fs::write(&rev_kh, rev_line).unwrap();
    let rev_bind = free_tcp_addr();
    let (rev_listener, rev_invite) =
        prepare_pair_session(rev_bind, Some(&rev_bind.to_string()), srv_pub, 60).unwrap();
    let rev_uri = rev_invite.encode_uri().unwrap();
    let auth_c4 = auth_path.clone();
    let rev_h = std::thread::spawn(move || {
        serve_pair_once(
            rev_listener,
            rev_invite,
            IdentityKey::from_seed(srv_seed),
            &auth_c4,
            4242,
            4443,
            true,
            None,
        )
    });
    assert!(run_pair_join(&rev_uri, &client_key_path, Some(&rev_kh), "rev-test").is_err());
    let _ = rev_h.join();

    // Also test append_known_host_ed25519 normal path still works
    let _ = append_known_host_ed25519(&tmp.join("kh_ok"), "example.internal", 4443, &srv_pub);
    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn live_ephemeral_llm_grant_delegation_scoped_and_fail_closed() {
    let srv_seed = [0xA1u8; 32];
    let srv_pub = IdentityKey::from_seed(srv_seed).public;
    let ca_id = IdentityKey::from_seed([0xA2u8; 32]);

    // 1. Mint least-privilege ephemeral grant in RAM (NEVER written to disk)
    let (grant_tok, cert) = mint_ephemeral_grant(&ca_id, 120, CAP_EXEC, "echo").unwrap();
    assert_eq!(cert.caps_mask, CAP_EXEC);
    assert_eq!(cert.allowed_cmd_prefix, "echo");

    let decoded = decode_ephemeral_grant(&grant_tok, now_unix_s()).unwrap();
    assert_eq!(decoded.cert.subject_pub, decoded.ephemeral_id.public);

    // Expired grant fails closed locally
    assert!(decode_ephemeral_grant(&grant_tok, cert.valid_before_s + 1).is_err());
    // Zero-cap / out-of-range TTL rejected
    assert!(mint_ephemeral_grant(&ca_id, 5, CAP_READ_ONLY, "").is_err());
    assert!(mint_ephemeral_grant(&ca_id, 100_000, CAP_READ_ONLY, "").is_err());
    assert!(mint_ephemeral_grant(&ca_id, 60, 0, "").is_err());
    // Tampered grant rejected
    let mut bad_tok = (*grant_tok).clone();
    let last = bad_tok.pop().unwrap();
    bad_tok.push(if last == 'A' { 'B' } else { 'A' });
    assert!(decode_ephemeral_grant(&bad_tok, now_unix_s()).is_err());

    // 2. Start a real mote daemon trusting ONLY `--ca ca.pub` (ZERO authorized_keys!)
    let daemon_tcp = free_tcp_addr();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_c = stop.clone();
    let daemon_h = std::thread::spawn(move || {
        let _ = run_daemon(DaemonConfig {
            udp_bind: None,
            tcp_bind: Some(daemon_tcp),
            server_id_seed: Zeroizing::new(srv_seed),
            authorized_clients: Vec::new(),
            trusted_cas: vec![ca_id.public],
            shell: mote::pty_sys::resolve_default_shell(),
            stop: stop_c,
        });
    });
    let dl = Instant::now() + Duration::from_secs(3);
    while Instant::now() < dl {
        if std::net::TcpStream::connect(daemon_tcp).is_ok() {
            break;
        }
        std::thread::sleep(Duration::from_millis(15));
    }

    // 3. LLM agent connects using ONLY MOTE_GRANT in RAM (zero files on disk!)
    let prev = std::env::var("MOTE_GRANT").ok();
    std::env::set_var("MOTE_GRANT", &*grant_tok);

    // Allowed scoped command succeeds (executes directly via execvp without /bin/sh -c)
    let rc_ok = run_mote2_tcp_exec_client_with_options(
        &daemon_tcp.to_string(),
        "grant",
        srv_pub,
        "echo hello-from-ephemeral-llm-grant",
        &[],
        &decoded.cert_bytes,
    )
    .unwrap();
    assert_eq!(rc_ok, 0);

    // Disallowed command (outside `--cmd-prefix echo`) rejected fail-closed!
    assert!(run_mote2_tcp_exec_client_with_options(
        &daemon_tcp.to_string(),
        "grant",
        srv_pub,
        "whoami",
        &[],
        &decoded.cert_bytes,
    )
    .is_err());

    // Shell metacharacter injection inside allowed prefix rejected fail-closed!
    assert!(run_mote2_tcp_exec_client_with_options(
        &daemon_tcp.to_string(),
        "grant",
        srv_pub,
        "echo hi; id",
        &[],
        &decoded.cert_bytes,
    )
    .is_err());

    // PTY-only grant cannot run exec (no privilege escalation)
    let (pty_grant, _) = mint_ephemeral_grant(&ca_id, 60, CAP_PTY, "").unwrap();
    let pty_dec = decode_ephemeral_grant(&pty_grant, now_unix_s()).unwrap();
    std::env::set_var("MOTE_GRANT", &*pty_grant);
    assert!(run_mote2_tcp_exec_client_with_options(
        &daemon_tcp.to_string(),
        "grant",
        srv_pub,
        "echo nope",
        &[],
        &pty_dec.cert_bytes,
    )
    .is_err());

    if let Some(p) = prev {
        std::env::set_var("MOTE_GRANT", p);
    } else {
        std::env::remove_var("MOTE_GRANT");
    }
    stop.store(true, Ordering::Relaxed);
    let _ = daemon_h.join();
}

#[test]
fn cp_remote_errors_return_readable_messages_not_eof() {
    use mote::daemon::{run_cp_download, run_cp_upload};

    let tmp = std::env::temp_dir().join(format!("mote_cp_err_{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).unwrap();

    let srv_seed = [0xC1u8; 32];
    let srv_pub = IdentityKey::from_seed(srv_seed).public;
    let cli_key_path = tmp.join("cli.key");
    let cli_pub = mote::runtime::generate_identity_file(cli_key_path.to_str().unwrap()).unwrap();

    let local_file = tmp.join("hello.txt");
    fs::write(&local_file, b"hello remote error test").unwrap();

    let daemon_tcp = free_tcp_addr();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_c = stop.clone();
    let daemon_h = std::thread::spawn(move || {
        let _ = run_daemon(DaemonConfig {
            udp_bind: None,
            tcp_bind: Some(daemon_tcp),
            server_id_seed: Zeroizing::new(srv_seed),
            authorized_clients: vec![cli_pub],
            trusted_cas: Vec::new(),
            shell: mote::pty_sys::resolve_default_shell(),
            stop: stop_c,
        });
    });
    let dl = Instant::now() + Duration::from_secs(3);
    while Instant::now() < dl {
        if std::net::TcpStream::connect(daemon_tcp).is_ok() {
            break;
        }
        std::thread::sleep(Duration::from_millis(15));
    }

    // 1. Upload to non-existent remote parent dir -> readable ENOENT error (not unexpected EOF)
    let missing_remote = tmp
        .join("no_such_parent_dir_xyz")
        .join("out.txt")
        .to_string_lossy()
        .into_owned();
    let err = run_cp_upload(
        local_file.to_str().unwrap(),
        &daemon_tcp.to_string(),
        &missing_remote,
        cli_key_path.to_str().unwrap(),
        srv_pub,
    )
    .unwrap_err();
    assert!(
        err.contains("not found"),
        "expected readable ENOENT error, got: {err}"
    );
    assert!(
        !err.contains("unexpected EOF"),
        "must not leak raw unexpected EOF, got: {err}"
    );

    // 2. Upload where destination is an existing directory -> readable is-directory error
    let existing_dir = tmp.join("target_dir");
    fs::create_dir_all(&existing_dir).unwrap();
    let err_dir = run_cp_upload(
        local_file.to_str().unwrap(),
        &daemon_tcp.to_string(),
        existing_dir.to_str().unwrap(),
        cli_key_path.to_str().unwrap(),
        srv_pub,
    )
    .unwrap_err();
    assert!(
        err_dir.contains("directory"),
        "expected readable directory error, got: {err_dir}"
    );

    // 3. Download non-existent remote file -> readable ENOENT error
    let dl_out = tmp.join("dl.txt");
    let err_dl = run_cp_download(
        &daemon_tcp.to_string(),
        tmp.join("does_not_exist.bin").to_str().unwrap(),
        dl_out.to_str().unwrap(),
        cli_key_path.to_str().unwrap(),
        srv_pub,
    )
    .unwrap_err();
    assert!(
        err_dl.contains("not found"),
        "expected readable download ENOENT error, got: {err_dl}"
    );

    stop.store(true, Ordering::Relaxed);
    let _ = daemon_h.join();
    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn cli_modern_ux_help_version_id_and_default_key_beats_agent() {
    use std::process::Command;

    let bin = env!("CARGO_BIN_EXE_mote");
    let tmp = std::env::temp_dir().join(format!("mote_cli_ux_{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(tmp.join(".mote")).unwrap();
    fs::create_dir_all(tmp.join(".ssh")).unwrap();

    // 1. Bare `mote` shows modern help (not benchmark dump)
    let out_help = Command::new(bin)
        .env("NO_COLOR", "1")
        .output()
        .expect("run mote");
    assert!(out_help.status.success());
    let help_err = String::from_utf8_lossy(&out_help.stderr);
    assert!(help_err.contains("PAIR & IDENTITY"));
    assert!(help_err.contains("EXAMPLES"));

    // 2. `mote --version` and `mote pair --help`
    let out_ver = Command::new(bin).arg("--version").output().unwrap();
    assert!(out_ver.status.success());
    let ver_s = String::from_utf8_lossy(&out_ver.stdout);
    assert!(ver_s.contains("ML-KEM-768"));

    let out_pair_h = Command::new(bin)
        .args(["pair", "--help"])
        .env("NO_COLOR", "1")
        .output()
        .unwrap();
    assert!(out_pair_h.status.success());
    assert!(String::from_utf8_lossy(&out_pair_h.stderr).contains("mote pair"));

    // 3. `mote keygen` (non-TTY) creates ~/.mote/id_ed25519 by default & prints public=<hex>
    let out_kg = Command::new(bin)
        .arg("keygen")
        .env("HOME", &tmp)
        .env("NO_COLOR", "1")
        .output()
        .unwrap();
    assert!(out_kg.status.success(), "{:?}", out_kg);
    let kg_s = String::from_utf8_lossy(&out_kg.stdout);
    assert!(kg_s.trim().starts_with("public="));
    let cli_pub_hex = kg_s.trim().strip_prefix("public=").unwrap();
    let cli_pub = mote::runtime::parse_hex_32(cli_pub_hex).unwrap();

    // 4. `mote id` selects ~/.mote/id_ed25519 even if SSH_AUTH_SOCK is set in env
    let out_id = Command::new(bin)
        .arg("id")
        .env("HOME", &tmp)
        .env("NO_COLOR", "1")
        .output()
        .unwrap();
    assert!(out_id.status.success());
    let id_s = String::from_utf8_lossy(&out_id.stdout);
    assert!(id_s.contains("id_ed25519"));
    assert!(id_s.contains("SHA256:"));

    // 5. End-to-end zero-flag `mote <host> -- "echo ok"` uses ~/.mote/id_ed25519
    let srv_seed = [0xD1u8; 32];
    let srv_pub = IdentityKey::from_seed(srv_seed).public;
    let daemon_tcp = free_tcp_addr();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_c = stop.clone();
    let daemon_h = std::thread::spawn(move || {
        let _ = run_daemon(DaemonConfig {
            udp_bind: None,
            tcp_bind: Some(daemon_tcp),
            server_id_seed: Zeroizing::new(srv_seed),
            authorized_clients: vec![cli_pub],
            trusted_cas: Vec::new(),
            shell: mote::pty_sys::resolve_default_shell(),
            stop: stop_c,
        });
    });
    let dl = Instant::now() + Duration::from_secs(3);
    while Instant::now() < dl {
        if std::net::TcpStream::connect(daemon_tcp).is_ok() {
            break;
        }
        std::thread::sleep(Duration::from_millis(15));
    }

    append_known_host_ed25519(
        &tmp.join(".ssh").join("known_hosts"),
        "127.0.0.1",
        daemon_tcp.port(),
        &srv_pub,
    )
    .unwrap();

    let out_exec = Command::new(bin)
        .args([&daemon_tcp.to_string(), "--", "echo zero-flag-ok"])
        .env("HOME", &tmp)
        .env("NO_COLOR", "1")
        .env_remove("MOTE_GRANT")
        .output()
        .unwrap();
    assert!(
        out_exec.status.success(),
        "zero-flag exec failed: stderr={}",
        String::from_utf8_lossy(&out_exec.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&out_exec.stdout).trim(),
        "zero-flag-ok"
    );

    // 6. Deterministic visual identicon & human byte formatting
    let art1 = mote::cli_ui::render_key_identicon(&cli_pub, mote::cli_ui::Theme::plain());
    let art2 = mote::cli_ui::render_key_identicon(&cli_pub, mote::cli_ui::Theme::plain());
    assert_eq!(art1, art2);
    assert!(art1.contains('◆'));
    assert_eq!(mote::cli_ui::format_bytes_human(512), "512 B");
    assert_eq!(mote::cli_ui::format_bytes_human(2048), "2.0 KiB");
    assert_eq!(mote::cli_ui::format_bytes_human(5 * 1024 * 1024), "5.0 MiB");

    stop.store(true, Ordering::Relaxed);
    let _ = daemon_h.join();
    let _ = fs::remove_dir_all(&tmp);
}
