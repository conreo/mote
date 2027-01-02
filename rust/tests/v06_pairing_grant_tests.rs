use std::fs;
use std::net::SocketAddr;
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

static NEXT_PORT: AtomicU16 = AtomicU16::new(0);

fn free_tcp_addr() -> SocketAddr {
    // Allocate a unique port below Linux's ephemeral range (32768..60999) without creating a
    // temporary TcpListener that a sibling thread's fork()/Command::new() could briefly inherit
    // before exec() closes FD_CLOEXEC descriptors (which causes transient EADDRINUSE / RST).
    let base = 24200u16 + (((std::process::id() as u64 * 37) % 6000) as u16);
    let off = NEXT_PORT.fetch_add(1, Ordering::Relaxed);
    SocketAddr::from(([127, 0, 0, 1], base + (off % 2000)))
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
    let lo_ephemeral = SocketAddr::from(([127, 0, 0, 1], 0));
    let daemon_tcp = free_tcp_addr();
    let (listener, invite) = prepare_pair_session(
        lo_ephemeral,
        Some("127.0.0.1"),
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
    let (mitm_listener, mitm_invite) =
        prepare_pair_session(lo_ephemeral, Some("127.0.0.1"), srv_pub, 60).unwrap();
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
    let (bad_listener, bad_invite) =
        prepare_pair_session(lo_ephemeral, Some("127.0.0.1"), srv_pub, 60).unwrap();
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
        daemon_udp_port: 4242,
        daemon_tcp_port: 4443,
    };
    assert!(run_pair_join(&expired.encode_uri().unwrap(), &client_key_path, None, "exp").is_err());
    assert!(sanitize_device_label("evil\nssh-ed25519 AAAA").is_err());
    assert!(sanitize_device_label("../escape").is_err());

    // Verify revoked host key fails locally BEFORE contacting server (no partial-success auth)
    let rev_kh = tmp.join("revoked_kh");
    let rev_line = format!(
        "@revoked [127.0.0.1]:4443 {}\n",
        format_openssh_ed25519_pub(&srv_pub, "")
    );
    fs::write(&rev_kh, rev_line).unwrap();
    let (rev_listener, rev_invite) =
        prepare_pair_session(lo_ephemeral, Some("127.0.0.1"), srv_pub, 60).unwrap();
    let rev_uri = rev_invite.encode_uri().unwrap();
    let auth_c4 = tmp.join("rev_auth_untouched");
    let auth_c4_check = auth_c4.clone();
    let stop_rev = Arc::new(AtomicBool::new(false));
    let stop_rev_c = stop_rev.clone();
    let rev_h = std::thread::spawn(move || {
        serve_pair_once(
            rev_listener,
            rev_invite,
            IdentityKey::from_seed(srv_seed),
            &auth_c4,
            4242,
            4443,
            true,
            Some(&stop_rev_c),
        )
    });
    assert!(run_pair_join(&rev_uri, &client_key_path, Some(&rev_kh), "rev-test").is_err());
    stop_rev.store(true, Ordering::Relaxed);
    let _ = rev_h.join();
    assert!(
        !auth_c4_check.exists(),
        "server must not append authorized_keys when client known_hosts rejects host"
    );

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
        if let Err(e) = run_daemon(DaemonConfig {
            udp_bind: None,
            tcp_bind: Some(daemon_tcp),
            server_id_seed: Zeroizing::new(srv_seed),
            authorized_clients: vec![cli_pub],
            trusted_cas: Vec::new(),
            shell: mote::pty_sys::resolve_default_shell(),
            stop: stop_c,
        }) {
            eprintln!("cli_modern_ux daemon failed on {daemon_tcp}: {e}");
        }
    });
    let mut ready = false;
    let dl = Instant::now() + Duration::from_secs(3);
    while Instant::now() < dl {
        if std::net::TcpStream::connect(daemon_tcp).is_ok() {
            ready = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(15));
    }
    assert!(ready, "daemon failed to listen on {daemon_tcp} within 3s");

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
fn coherence_help_routing_stdout_conflicts_and_grant_caps() {
    use std::process::Command;

    let bin = env!("CARGO_BIN_EXE_mote");

    // 1. Every subcommand & nested subcommand --help must exit 0, write to stdout, and have zero side effects
    for argv in [
        vec!["--help"],
        vec!["help", "--help"],
        vec!["help", "-h"],
        vec!["help", "version"],
        vec!["bench", "--help"],
        vec!["bench-v2", "--help"],
        vec!["blob", "--help"],
        vec!["blob", "fetch", "--help"],
        vec!["cert", "issue", "--help"],
        vec!["cert", "inspect", "--help"],
        vec!["grant", "--help"],
        vec!["grant", "inspect", "--help"],
        vec!["audit", "verify", "--help"],
        vec!["id", "--help"],
        vec!["daemon", "--help"],
        vec!["help", "pair"],
    ] {
        let out = Command::new(bin)
            .args(&argv)
            .env("NO_COLOR", "1")
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "help failed for {argv:?}: stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            !stdout.trim().is_empty(),
            "help for {argv:?} must write to stdout"
        );
        assert!(
            !stdout.contains("2,000-line build log burst"),
            "bench --help must not execute benchmark!"
        );
    }

    // 2. Unknown help topic and trailing extra help args exit nonzero
    for bad_h in [
        vec!["help", "nonexistent_topic_xyz"],
        vec!["help", "cert", "nonsense"],
    ] {
        let bad_help = Command::new(bin)
            .args(&bad_h)
            .env("NO_COLOR", "1")
            .output()
            .unwrap();
        assert!(!bad_help.status.success(), "{bad_h:?} must fail");
    }

    // 3. Incompatible daemon & client option combinations must be rejected fail-closed
    for bad_args in [
        vec!["daemon", "--host-key", "/dev/null", "--auth", "/dev/null", "--sandbox", "--privsep"],
        vec!["daemon", "--host-key", "/dev/null", "--auth", "/dev/null", "--no-udp", "--no-tcp"],
        vec!["daemon", "--host-key", "/dev/null", "--auth", "/dev/null", "--privsep", "--run-as", "nobody"],
        vec!["-L", "8080:127.0.0.1:80", "-D", "1080", "127.0.0.1"],
        vec!["-D", "1080", "127.0.0.1", "--", "echo", "hi"],
        vec!["--raw", "-D", "1080", "127.0.0.1"],
        vec!["--raw", "127.0.0.1", "--", "echo", "hi"],
        vec!["-s", "work", "127.0.0.1", "--", "echo", "hi"],
        vec!["-s", "main", "127.0.0.1", "--", "echo", "hi"],
        vec!["-s", "work", "--raw", "127.0.0.1"],
        vec!["-s", "main", "--raw", "127.0.0.1"],
        vec!["-s", "main", "-D", "1080", "127.0.0.1"],
    ] {
        let out = Command::new(bin)
            .args(&bad_args)
            .env("NO_COLOR", "1")
            .output()
            .unwrap();
        assert!(
            !out.status.success(),
            "conflicting args {bad_args:?} must be rejected"
        );
    }

    // 4. `--caps all` includes CAP_READ_ONLY; both grant AND cert issue reject invalid --cmd-prefix
    let all_caps = mote::v03_ops::parse_caps_csv("all").unwrap();
    assert_ne!(all_caps & CAP_READ_ONLY, 0, "`all` must include CAP_READ_ONLY");
    let ca_id = IdentityKey::from_seed([0xE4u8; 32]);
    assert!(
        mint_ephemeral_grant(&ca_id, 60, CAP_EXEC, "echo \"bad\"").is_err(),
        "grant must reject unsafe shell punctuation at issuance"
    );
    assert!(
        mint_ephemeral_grant(&ca_id, 60, CAP_EXEC, "echo hi; id").is_err(),
        "grant must reject shell metacharacters at issuance"
    );
    let cert_tmp = std::env::temp_dir().join(format!("mote_bad_cert_{}.cert", std::process::id()));
    assert!(
        mote::v03_ops::issue_cert_to_file(
            &ca_id,
            ca_id.public,
            1,
            60,
            CAP_EXEC,
            "echo \"bad\"",
            &cert_tmp
        )
        .is_err(),
        "cert issue must also reject unsafe shell punctuation at issuance"
    );
    let _ = fs::remove_file(&cert_tmp);
}

#[test]
fn coherence_proxyjump_env_kh_missing_attach_and_active_cert_expiry() {
    use std::process::Command;

    let bin = env!("CARGO_BIN_EXE_mote");
    let tmp = std::env::temp_dir().join(format!("mote_coh_e2e_{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(tmp.join(".mote")).unwrap();
    fs::create_dir_all(tmp.join(".ssh")).unwrap();

    let bastion_seed = [0xB1u8; 32];
    let bastion_pub = IdentityKey::from_seed(bastion_seed).public;
    let dest_seed = [0xB2u8; 32];
    let dest_pub = IdentityKey::from_seed(dest_seed).public;
    let ca_seed = [0xB3u8; 32];
    let ca_id = IdentityKey::from_seed(ca_seed);

    let cli_key = tmp.join(".mote").join("id_ed25519");
    let cli_pub = mote::runtime::generate_identity_file(cli_key.to_str().unwrap()).unwrap();

    let bastion_tcp = free_tcp_addr();
    let dest_tcp = free_tcp_addr();
    let stop = Arc::new(AtomicBool::new(false));

    let stop_b = stop.clone();
    let bh = std::thread::spawn(move || {
        let _ = run_daemon(DaemonConfig {
            udp_bind: None,
            tcp_bind: Some(bastion_tcp),
            server_id_seed: Zeroizing::new(bastion_seed),
            authorized_clients: vec![cli_pub],
            trusted_cas: Vec::new(),
            shell: mote::pty_sys::resolve_default_shell(),
            stop: stop_b,
        });
    });

    let stop_d = stop.clone();
    let dh = std::thread::spawn(move || {
        let _ = run_daemon(DaemonConfig {
            udp_bind: None,
            tcp_bind: Some(dest_tcp),
            server_id_seed: Zeroizing::new(dest_seed),
            authorized_clients: vec![cli_pub],
            trusted_cas: vec![ca_id.public],
            shell: mote::pty_sys::resolve_default_shell(),
            stop: stop_d,
        });
    });

    for addr in [bastion_tcp, dest_tcp] {
        let dl = Instant::now() + Duration::from_secs(3);
        while Instant::now() < dl {
            if std::net::TcpStream::connect(addr).is_ok() {
                break;
            }
            std::thread::sleep(Duration::from_millis(15));
        }
    }

    // Pin BOTH bastion and dest in an explicit MOTE_KNOWN_HOSTS file (repro of R8)
    let custom_kh = tmp.join("custom_known_hosts");
    append_known_host_ed25519(&custom_kh, "127.0.0.1", bastion_tcp.port(), &bastion_pub).unwrap();
    append_known_host_ed25519(&custom_kh, "127.0.0.1", dest_tcp.port(), &dest_pub).unwrap();

    // 1. ProxyJump (-J) succeeds with MOTE_KNOWN_HOSTS set!
    let out_j = Command::new(bin)
        .args([
            "-J",
            &bastion_tcp.to_string(),
            &dest_tcp.to_string(),
            "--",
            "echo jumped-with-env-kh",
        ])
        .env("HOME", &tmp)
        .env("MOTE_KNOWN_HOSTS", &custom_kh)
        .env("NO_COLOR", "1")
        .env_remove("MOTE_GRANT")
        .output()
        .unwrap();
    assert!(
        out_j.status.success(),
        "ProxyJump with MOTE_KNOWN_HOSTS failed: stderr={}",
        String::from_utf8_lossy(&out_j.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&out_j.stdout).trim(),
        "jumped-with-env-kh"
    );

    // 2. `mote attach -s missing --read-only --json` exits NONZERO with clear error (R15)
    let out_miss = Command::new(bin)
        .args([
            "attach",
            "-s",
            "missing_sess_xyz",
            "--read-only",
            "--json",
            &dest_tcp.to_string(),
        ])
        .env("HOME", &tmp)
        .env("MOTE_KNOWN_HOSTS", &custom_kh)
        .env("NO_COLOR", "1")
        .env_remove("MOTE_GRANT")
        .output()
        .unwrap();
    assert!(
        !out_miss.status.success(),
        "attach to missing session must exit nonzero!"
    );
    let miss_err = String::from_utf8_lossy(&out_miss.stderr);
    assert!(
        miss_err.contains("not found") || miss_err.contains("closed"),
        "expected clear missing-session error, got: {miss_err}"
    );

    // 3. AgentSync JSON renderer includes exit_code when exited (S1)
    let json_with_exit = mote::mote2_features::format_agent_record_json_full(
        "work",
        3,
        0,
        "",
        "done",
        Some(7),
    );
    assert!(json_with_exit.contains("\"exit_code\":7"));

    // 4. Real active-session expiry (S2): spawn a real named PTY session, attach a 2s cert observer,
    //    verify initial snapshot arrives, wait past exact valid_before_s (>= boundary), and prove
    //    the observer actively disconnects with an expiry error (never accepting Ok or not-found!).
    #[cfg(unix)]
    {
        let obs_key = tmp.join("obs.key");
        let obs_pub = mote::runtime::generate_identity_file(obs_key.to_str().unwrap()).unwrap();
        let short_cert_path = tmp.join("short.cert");

        // Spawn a live named TCP PTY session ("exp_work") on dest_tcp via Python pty helper.
        // Wait until the PTY master actually emits initial screen bytes (proving the daemon
        // registered "exp_work" and pushed its first snapshot) before issuing the 2s cert so
        // slower CI runners (e.g. macOS) never race session startup against cert expiry.
        let mut pty_holder = Command::new("python3")
            .args([
                "-c",
                concat!(
                    "import os, pty, select, subprocess, sys, time\n",
                    "m, s = pty.openpty()\n",
                    "p = subprocess.Popen(sys.argv[1:], stdin=s, stdout=s, stderr=s, close_fds=True)\n",
                    "os.close(s)\n",
                    "r, _, _ = select.select([m], [], [], 5.0)\n",
                    "if r:\n",
                    "    os.read(m, 4096)\n",
                    "sys.stdout.write('READY\\n')\n",
                    "sys.stdout.flush()\n",
                    "end = time.time() + 6.0\n",
                    "while time.time() < end:\n",
                    "    rr, _, _ = select.select([m], [], [], 0.2)\n",
                    "    if rr:\n",
                    "        try:\n",
                    "            os.read(m, 4096)\n",
                    "        except OSError:\n",
                    "            break\n",
                    "p.terminate()\n",
                    "p.wait()\n",
                ),
                bin,
                "--tcp",
                "-s",
                "exp_work",
                &dest_tcp.to_string(),
            ])
            .env("HOME", &tmp)
            .env("MOTE_KNOWN_HOSTS", &custom_kh)
            .env("NO_COLOR", "1")
            .env_remove("MOTE_GRANT")
            .stdout(std::process::Stdio::piped())
            .spawn()
            .expect("spawn pty holder");

        {
            use std::io::{BufRead, BufReader};
            let stdout = pty_holder.stdout.take().expect("pty holder stdout");
            let mut line = String::new();
            let _ = BufReader::new(stdout).read_line(&mut line);
        }
        // Small grace for hub registration if initial output was early banner
        std::thread::sleep(Duration::from_millis(150));

        mote::v03_ops::issue_cert_to_file(
            &ca_id,
            obs_pub,
            99,
            2, // 2-second TTL
            CAP_READ_ONLY,
            "",
            &short_cert_path,
        )
        .unwrap();

        let obs_out = Command::new(bin)
            .args([
                "attach",
                "-s",
                "exp_work",
                "--read-only",
                "--json",
                "--cert",
                short_cert_path.to_str().unwrap(),
                "-i",
                obs_key.to_str().unwrap(),
                &dest_tcp.to_string(),
            ])
            .env("HOME", &tmp)
            .env("MOTE_KNOWN_HOSTS", &custom_kh)
            .env("NO_COLOR", "1")
            .env_remove("MOTE_GRANT")
            .output()
            .unwrap();

        let _ = pty_holder.kill();
        let _ = pty_holder.wait();

        let obs_stdout = String::from_utf8_lossy(&obs_out.stdout);
        let obs_stderr = String::from_utf8_lossy(&obs_out.stderr);
        assert!(
            obs_stdout.contains("\"session\":\"exp_work\""),
            "observer must receive initial live snapshot before expiry; stdout={obs_stdout:?} stderr={obs_stderr:?}"
        );
        assert!(
            !obs_out.status.success(),
            "observer must exit nonzero on cert expiry; stdout={obs_stdout:?} stderr={obs_stderr:?}"
        );
        assert!(
            obs_stderr.contains("expired"),
            "observer must report certificate/grant expiry, got stderr={obs_stderr:?}"
        );

        // 5. R3: Existing UDP pin + @revoked companion TCP pin MUST fail closed (no fallback bypass!)
        let rev_home = tmp.join("rev_fallback_home");
        fs::create_dir_all(rev_home.join(".mote")).unwrap();
        fs::create_dir_all(rev_home.join(".ssh")).unwrap();
        fs::copy(&cli_key, rev_home.join(".mote").join("id_ed25519")).unwrap();
        let rev_kh_default = rev_home.join(".ssh").join("known_hosts");
        let fake_udp_port: u16 = 45991;
        append_known_host_ed25519(&rev_kh_default, "127.0.0.1", fake_udp_port, &dest_pub).unwrap();
        let mut rev_txt = fs::read_to_string(&rev_kh_default).unwrap();
        rev_txt.push_str(&format!(
            "@revoked [127.0.0.1]:{} {}\n",
            dest_tcp.port(),
            format_openssh_ed25519_pub(&dest_pub, "")
        ));
        fs::write(&rev_kh_default, rev_txt).unwrap();

        let rev_out = Command::new(bin)
            .args([
                "-p",
                &fake_udp_port.to_string(),
                "--tcp-port",
                &dest_tcp.port().to_string(),
                "127.0.0.1",
            ])
            .env("HOME", &rev_home)
            .env_remove("MOTE_KNOWN_HOSTS")
            .env_remove("MOTE_GRANT")
            .env("NO_COLOR", "1")
            .output()
            .unwrap();
        assert!(
            !rev_out.status.success(),
            "revoked companion TCP key must fail closed even with valid UDP pin!"
        );
        assert!(
            String::from_utf8_lossy(&rev_out.stderr).contains("revoked"),
            "expected revoked error, got: {}",
            String::from_utf8_lossy(&rev_out.stderr)
        );

        // 6. R16: Custom-port pairing precheck prevents partial server authorization on @revoked
        let custom_u: u16 = 46040;
        let custom_t: u16 = 46041;
        let (p_list, mut p_inv) = prepare_pair_session(
            SocketAddr::from(([127, 0, 0, 1], 0)),
            Some("127.0.0.1"),
            dest_pub,
            60,
        )
        .unwrap();
        p_inv.daemon_udp_port = custom_u;
        p_inv.daemon_tcp_port = custom_t;
        let p_uri = p_inv.encode_uri().unwrap();
        assert!(p_uri.contains("&u=46040") && p_uri.contains("&t=46041"));
        let p_kh = tmp.join("custom_pair_rev_kh");
        fs::write(
            &p_kh,
            format!(
                "@revoked [127.0.0.1]:{custom_t} {}\n",
                format_openssh_ed25519_pub(&dest_pub, "")
            ),
        )
        .unwrap();
        let p_auth = tmp.join("custom_pair_auth_untouched");
        let p_auth_c = p_auth.clone();
        let p_stop = Arc::new(AtomicBool::new(false));
        let p_stop_c = p_stop.clone();
        let p_srv = std::thread::spawn(move || {
            serve_pair_once(
                p_list,
                p_inv,
                IdentityKey::from_seed(dest_seed),
                &p_auth_c,
                custom_u,
                custom_t,
                true,
                Some(&p_stop_c),
            )
        });
        assert!(run_pair_join(&p_uri, &cli_key, Some(&p_kh), "custom-port-test").is_err());
        p_stop.store(true, Ordering::Relaxed);
        let _ = p_srv.join();
        assert!(
            !p_auth.exists(),
            "custom-port revoked pin must fail before server writes authorized_keys"
        );
        // And verify no partial UDP pin was added to p_kh
        let kh_after = fs::read_to_string(&p_kh).unwrap();
        assert!(
            !kh_after.contains(&format!(":{custom_u}")),
            "failed custom-port join must not leave partial UDP pin"
        );

        // 7. R3/R16: Oversized (>1 MiB) known_hosts & directory known_hosts fail closed (never empty!)
        let big_kh = tmp.join("oversized_known_hosts");
        let mut big_buf = format!(
            "@revoked [127.0.0.1]:{custom_t} {}\n#",
            format_openssh_ed25519_pub(&dest_pub, "")
        );
        big_buf.extend(std::iter::repeat_n('x', 1_048_600));
        big_buf.push('\n');
        fs::write(&big_kh, big_buf).unwrap();
        assert!(
            mote::openssh_compat::read_known_hosts_strict(&big_kh).is_err(),
            "oversized known_hosts must fail closed"
        );
        assert!(
            run_pair_join(&p_uri, &cli_key, Some(&big_kh), "big-kh").is_err(),
            "pairing must reject oversized known_hosts before contacting server"
        );
        let dir_kh = tmp.join("dir_known_hosts");
        fs::create_dir_all(&dir_kh).unwrap();
        assert!(
            run_pair_join(&p_uri, &cli_key, Some(&dir_kh), "dir-kh").is_err(),
            "pairing must reject directory known_hosts before contacting server"
        );

        // 8. R1: Raw PTY preserves legitimate POSIX exit codes 110 and 126 without false diagnosis
        let (rc110, _) = mote::v03_ops::run_raw_pty_scripted(
            &dest_tcp.to_string(),
            cli_key.to_str().unwrap(),
            dest_pub,
            &[],
            b"exit 110\n",
        )
        .expect("raw PTY exit 110 must succeed cleanly");
        assert_eq!(rc110, 110);
        let (rc126, _) = mote::v03_ops::run_raw_pty_scripted(
            &dest_tcp.to_string(),
            cli_key.to_str().unwrap(),
            dest_pub,
            &[],
            b"exit 126\n",
        )
        .expect("raw PTY exit 126 must succeed cleanly");
        assert_eq!(rc126, 126);
    }

    stop.store(true, Ordering::Relaxed);
    let _ = bh.join();
    let _ = dh.join();
    let _ = fs::remove_dir_all(&tmp);
}

#[cfg(unix)]
#[test]
fn coherence_privsep_monitor_forwards_sighup_without_dying() {
    use std::process::{Command, Stdio};

    let bin = env!("CARGO_BIN_EXE_mote");
    let tmp = std::env::temp_dir().join(format!("mote_privsep_hup_{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).unwrap();

    let srv_key = tmp.join("srv.key");
    let srv_pub = mote::runtime::generate_identity_file(srv_key.to_str().unwrap()).unwrap();
    let cli_key = tmp.join("cli.key");
    let cli_pub = mote::runtime::generate_identity_file(cli_key.to_str().unwrap()).unwrap();
    let auth_path = tmp.join("authorized_keys");
    fs::write(&auth_path, format!("{}\n", format_openssh_ed25519_pub(&cli_pub, "c1"))).unwrap();

    let tcp_addr = free_tcp_addr();
    let mut child = Command::new(bin)
        .args([
            "daemon",
            "--host-key",
            srv_key.to_str().unwrap(),
            "--auth",
            auth_path.to_str().unwrap(),
            "--no-udp",
            "--listen-tcp",
            &tcp_addr.to_string(),
            "--privsep",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn privsep daemon");

    let dl = Instant::now() + Duration::from_secs(4);
    while Instant::now() < dl {
        if std::net::TcpStream::connect(tcp_addr).is_ok() {
            break;
        }
        std::thread::sleep(Duration::from_millis(25));
    }

    // Send SIGHUP directly to the --privsep monitor parent PID
    unsafe {
        libc::kill(child.id() as libc::pid_t, libc::SIGHUP);
    }
    std::thread::sleep(Duration::from_millis(200));
    assert!(
        child.try_wait().unwrap().is_none(),
        "--privsep monitor must NOT die on SIGHUP!"
    );

    // Daemon must still serve authenticated exec after SIGHUP!
    let rc = run_mote2_tcp_exec_client_with_options(
        &tcp_addr.to_string(),
        cli_key.to_str().unwrap(),
        srv_pub,
        "echo after-hup",
        &[],
        &[],
    )
    .expect("exec after SIGHUP must succeed");
    assert_eq!(rc, 0);

    let _ = child.kill();
    let _ = child.wait();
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

    // 1. Bare `mote` shows modern help on stdout (not benchmark dump)
    let out_help = Command::new(bin)
        .env("NO_COLOR", "1")
        .output()
        .expect("run mote");
    assert!(out_help.status.success());
    let help_out = String::from_utf8_lossy(&out_help.stdout);
    assert!(help_out.contains("PAIR & IDENTITY"));
    assert!(help_out.contains("EXAMPLES"));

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
    assert!(String::from_utf8_lossy(&out_pair_h.stdout).contains("mote pair"));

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
        .env_remove("MOTE_GRANT")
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
        if let Err(e) = run_daemon(DaemonConfig {
            udp_bind: None,
            tcp_bind: Some(daemon_tcp),
            server_id_seed: Zeroizing::new(srv_seed),
            authorized_clients: vec![cli_pub],
            trusted_cas: Vec::new(),
            shell: mote::pty_sys::resolve_default_shell(),
            stop: stop_c,
        }) {
            eprintln!("cli_modern_ux daemon failed on {daemon_tcp}: {e}");
        }
    });
    let mut ready = false;
    let dl = Instant::now() + Duration::from_secs(3);
    while Instant::now() < dl {
        if std::net::TcpStream::connect(daemon_tcp).is_ok() {
            ready = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(15));
    }
    assert!(ready, "daemon failed to listen on {daemon_tcp} within 3s");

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

#[test]
fn coherence_known_hosts_symlink_lock_toctou_and_tcp_tofu_port() {
    use mote::openssh_compat::{
        append_known_hosts_ed25519_atomic, read_known_hosts_strict, verify_known_hosts,
    };
    let tmp = std::env::temp_dir().join(format!("mote-r4-kh-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).unwrap();

    let k1 = IdentityKey::generate().unwrap().public;
    let k2 = IdentityKey::generate().unwrap().public;

    // 1. Symlink preservation & dangling symlink rejection (Unix)
    #[cfg(unix)]
    {
        let real_kh = tmp.join("real_known_hosts");
        let link_kh = tmp.join("link_known_hosts");
        fs::write(&real_kh, "").unwrap();
        std::os::unix::fs::symlink(&real_kh, &link_kh).unwrap();

        append_known_hosts_ed25519_atomic(&link_kh, "127.0.0.1", &[46040, 46041], &k1).unwrap();
        // Symlink MUST remain a symlink pointing to real_kh!
        assert!(
            fs::symlink_metadata(&link_kh)
                .unwrap()
                .file_type()
                .is_symlink(),
            "known_hosts symlink must be preserved"
        );
        let content_real = fs::read_to_string(&real_kh).unwrap();
        verify_known_hosts(&content_real, "127.0.0.1", 46040, &k1).unwrap();
        verify_known_hosts(&content_real, "127.0.0.1", 46041, &k1).unwrap();

        // Subsequent revocation in real_kh MUST be observed via link_kh!
        let rev_line = format!(
            "@revoked [127.0.0.1]:46041 {}\n",
            format_openssh_ed25519_pub(&k1, "")
        );
        fs::write(&real_kh, format!("{content_real}{rev_line}")).unwrap();
        let via_link = read_known_hosts_strict(&link_kh).unwrap();
        assert!(verify_known_hosts(&via_link, "127.0.0.1", 46041, &k1).is_err());
        // Under-lock revalidation rejects re-committing a revoked port!
        assert!(append_known_hosts_ed25519_atomic(&link_kh, "127.0.0.1", &[46041], &k1).is_err());

        // Dangling symlink MUST fail closed!
        let dangling = tmp.join("dangling_kh");
        std::os::unix::fs::symlink(tmp.join("does_not_exist"), &dangling).unwrap();
        assert!(read_known_hosts_strict(&dangling).is_err());
        assert!(append_known_hosts_ed25519_atomic(&dangling, "127.0.0.1", &[4443], &k1).is_err());
    }

    // 2. Concurrent multi-writer serialization on an ~800 KB known_hosts file (zero lost updates)
    let conc_kh = tmp.join("concurrent_known_hosts");
    let mut big = String::with_capacity(810_000);
    for _ in 0..800 {
        big.push('#');
        for _ in 0..998 {
            big.push('x');
        }
        big.push('\n');
    }
    fs::write(&conc_kh, &big).unwrap();

    let mut handles = Vec::new();
    for i in 0u16..4 {
        let p_kh = conc_kh.clone();
        let pk = if i % 2 == 0 { k1 } else { k2 };
        let base_port = 47000 + i * 2;
        handles.push(std::thread::spawn(move || {
            append_known_hosts_ed25519_atomic(&p_kh, "127.0.0.1", &[base_port, base_port + 1], &pk)
                .unwrap();
        }));
    }
    for h in handles {
        h.join().unwrap();
    }
    let final_kh = read_known_hosts_strict(&conc_kh).unwrap();
    for i in 0u16..4 {
        let pk = if i % 2 == 0 { k1 } else { k2 };
        let base_port = 47000 + i * 2;
        verify_known_hosts(&final_kh, "127.0.0.1", base_port, &pk)
            .expect("concurrent pin UDP missing");
        verify_known_hosts(&final_kh, "127.0.0.1", base_port + 1, &pk)
            .expect("concurrent pin TCP missing");
    }

    // 3. Mismatch and dual-key conflict revalidation fails closed (both key orderings, R3b)
    assert!(append_known_hosts_ed25519_atomic(&conc_kh, "127.0.0.1", &[47000], &k2).is_err());
    let conflict_kh_a = tmp.join("conflict_a");
    let conflict_kh_b = tmp.join("conflict_b");
    let p1 = format_openssh_ed25519_pub(&k1, "");
    let p2 = format_openssh_ed25519_pub(&k2, "");
    fs::write(
        &conflict_kh_a,
        format!("[127.0.0.1]:46041 {p1}\n[127.0.0.1]:46041 {p2}\n"),
    )
    .unwrap();
    fs::write(
        &conflict_kh_b,
        format!("[127.0.0.1]:46041 {p2}\n[127.0.0.1]:46041 {p1}\n"),
    )
    .unwrap();
    assert!(append_known_hosts_ed25519_atomic(&conflict_kh_a, "127.0.0.1", &[46041], &k1).is_err());
    assert!(append_known_hosts_ed25519_atomic(&conflict_kh_b, "127.0.0.1", &[46041], &k1).is_err());

    // 3b. Required existing pin check fails closed if the prior pin disappeared/truncated (R3a)
    let req_kh = tmp.join("req_existing");
    fs::write(&req_kh, "").unwrap();
    assert!(
        mote::openssh_compat::append_known_hosts_ed25519_atomic_checked(
            &req_kh,
            "127.0.0.1",
            &[46040],
            &[46041],
            &k1,
        )
        .is_err()
    );
    assert_eq!(fs::read_to_string(&req_kh).unwrap(), "");
    let missing_kh = tmp.join("req_deleted");
    assert!(
        mote::openssh_compat::append_known_hosts_ed25519_atomic_checked(
            &missing_kh,
            "127.0.0.1",
            &[46040],
            &[46041],
            &k1,
        )
        .is_err()
    );
    assert!(!missing_kh.exists());

    // 4. Symlink retargeting across directories retries lock onto the new target dir (R16)
    #[cfg(unix)]
    {
        use std::os::unix::io::AsRawFd;
        let dir_a = tmp.join("dir_a");
        let dir_b = tmp.join("dir_b");
        fs::create_dir_all(&dir_a).unwrap();
        fs::create_dir_all(&dir_b).unwrap();
        let real_a = dir_a.join("kh");
        let real_b = dir_b.join("kh");
        let link = tmp.join("retarget_link");
        fs::write(&real_a, "").unwrap();
        fs::write(&real_b, "").unwrap();
        std::os::unix::fs::symlink(&real_a, &link).unwrap();

        // Hold flock on dir_a while writer 1 starts, then retarget link -> real_b and release dir_a!
        let lock_a = fs::File::open(&dir_a).unwrap();
        assert_eq!(unsafe { libc::flock(lock_a.as_raw_fd(), libc::LOCK_EX) }, 0);
        let link1 = link.clone();
        let link2 = link.clone();
        let h1 = std::thread::spawn(move || {
            append_known_hosts_ed25519_atomic(&link1, "127.0.0.1", &[48001, 48002], &k1).unwrap();
        });
        std::thread::sleep(Duration::from_millis(60));
        // Atomically retarget symlink from real_a -> real_b
        let tmp_link = tmp.join("retarget_link.new");
        std::os::unix::fs::symlink(&real_b, &tmp_link).unwrap();
        fs::rename(&tmp_link, &link).unwrap();
        // Start writer 2 targeting the retargeted link concurrently as we release dir_a
        let h2 = std::thread::spawn(move || {
            append_known_hosts_ed25519_atomic(&link2, "127.0.0.1", &[48003, 48004], &k2).unwrap();
        });
        drop(lock_a);
        h1.join().unwrap();
        h2.join().unwrap();
        let final_b = read_known_hosts_strict(&real_b).unwrap();
        verify_known_hosts(&final_b, "127.0.0.1", 48001, &k1).expect("retarget w1 UDP missing");
        verify_known_hosts(&final_b, "127.0.0.1", 48002, &k1).expect("retarget w1 TCP missing");
        verify_known_hosts(&final_b, "127.0.0.1", 48003, &k2).expect("retarget w2 UDP missing");
        verify_known_hosts(&final_b, "127.0.0.1", 48004, &k2).expect("retarget w2 TCP missing");
    }

    let _ = fs::remove_dir_all(&tmp);
}

fn auth_cli(dir: &std::path::Path, args: &[&str]) -> std::process::Output {
    std::process::Command::new(env!("CARGO_BIN_EXE_mote"))
        .env("HOME", dir)
        .env_remove("MOTE_AUTH_KEYS")
        .env("NO_COLOR", "1")
        .current_dir(dir)
        .arg("auth")
        .args(args)
        .output()
        .unwrap()
}

#[test]
fn auth_add_list_and_last_key_guard() {
    let dir = std::env::temp_dir().join(format!("mote-auth-{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    let auth = dir.join(".mote/authorized_keys");
    let key = IdentityKey::generate().unwrap().public;
    let public = format_openssh_ed25519_pub(&key, "old name");
    let fp = mote::openssh_compat::format_openssh_fingerprint_sha256(&key);
    fs::write(dir.join("device key.pub"), format!("{public}\r\n")).unwrap();
    let out = auth_cli(&dir, &["add", "device key.pub", "--comment", "test device"]);
    assert!(out.status.success(), "{out:?}");
    let saved = fs::read_to_string(&auth).unwrap();
    assert_eq!(
        saved,
        format!("{}\n", format_openssh_ed25519_pub(&key, "test device"))
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&auth).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    assert!(auth_cli(&dir, &["add", &public]).status.success());
    assert_eq!(fs::read_to_string(&auth).unwrap(), saved);
    let list = auth_cli(&dir, &["list"]);
    assert!(list.status.success());
    let text = String::from_utf8(list.stdout).unwrap();
    assert!(text.contains(&fp) && text.contains("ssh-ed25519") && text.contains("test device"));
    let out = auth_cli(&dir, &["revoke", &fp]);
    assert!(!out.status.success() && String::from_utf8_lossy(&out.stderr).contains("--force"));
    assert_eq!(fs::read_to_string(&auth).unwrap(), saved);
    assert!(auth_cli(&dir, &["revoke", &fp, "--force"]).status.success());
    assert_eq!(fs::read_to_string(&auth).unwrap(), "");
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn auth_sk_options_prefix_raw_revoke_and_path_precedence() {
    use mote::openssh_compat::{
        format_openssh_fingerprint_sha256, format_openssh_sk_ed25519_pub,
        format_openssh_sk_fingerprint_sha256,
    };
    let dir = std::env::temp_dir().join(format!("mote-auth-sk-{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    let auth = dir.join("keys");
    let key = IdentityKey::generate().unwrap().public;
    let sk = format_openssh_sk_ed25519_pub(&key, "ssh:mote", "hardware key").unwrap();
    let fp = format_openssh_sk_fingerprint_sha256(&key, "ssh:mote").unwrap();
    let restricted = format!("restrict,verify-required {sk}");
    let run = |args: &[&str]| {
        std::process::Command::new(env!("CARGO_BIN_EXE_mote"))
            .env("MOTE_AUTH_KEYS", &auth)
            .current_dir(&dir)
            .arg("auth")
            .args(args)
            .output()
            .unwrap()
    };
    assert!(run(&["add", &restricted]).status.success());
    assert!(run(&["add", &sk]).status.success());
    assert_eq!(
        fs::read_to_string(&auth).unwrap(),
        format!("{restricted}\n")
    );
    let list = String::from_utf8(run(&["list"]).stdout).unwrap();
    for field in [
        &fp[..],
        "sk-ssh-ed25519@openssh.com",
        "ssh:mote",
        "restrict,verify-required",
        "hardware key",
    ] {
        assert!(list.contains(field), "{list}");
    }
    let plain = format_openssh_ed25519_pub(&key, "plain");
    assert!(run(&["add", &plain, "--auth", "other"]).status.success());
    assert!(dir.join("other").is_file());
    assert!(run(&["add", &plain]).status.success());
    assert!(run(&["revoke", &sk]).status.success());
    assert_eq!(fs::read_to_string(&auth).unwrap(), format!("{plain}\n"));

    // Pigeonhole principle: two of 65 distinct fingerprints share the first base64 digit.
    let mut seen = std::collections::HashMap::new();
    let (first, second) = (1..=65u8)
        .find_map(|n| {
            let pk = IdentityKey::from_seed([n; 32]).public;
            let digest = format_openssh_fingerprint_sha256(&pk);
            seen.insert(digest.as_bytes()[7], pk).map(|old| (old, pk))
        })
        .unwrap();
    let first_line = format_openssh_ed25519_pub(&first, "one");
    let second_line = format_openssh_ed25519_pub(&second, "two");
    let before = format!("# keep\r\n{first_line}\n{first_line}\n\n{second_line}");
    fs::write(&auth, &before).unwrap();
    let digest = format_openssh_fingerprint_sha256(&first);
    let out = run(&["revoke", &digest[..8], "--force"]);
    assert!(!out.status.success() && String::from_utf8_lossy(&out.stderr).contains("ambiguous"));
    assert!(!run(&["revoke", &fp, "--force"]).status.success());
    assert_eq!(fs::read_to_string(&auth).unwrap(), before);
    assert!(run(&["revoke", &digest[..24]]).status.success());
    assert_eq!(
        fs::read_to_string(&auth).unwrap(),
        format!("# keep\r\n\n{second_line}")
    );
    let blob = second_line.split_whitespace().nth(1).unwrap();
    assert!(run(&["revoke", blob, "--force"]).status.success());
    assert_eq!(fs::read_to_string(&auth).unwrap(), "# keep\r\n\n");
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn auth_malformed_untrusted_inputs_and_oversize_are_non_destructive() {
    let dir = std::env::temp_dir().join(format!("mote-auth-invalid-{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    let auth = dir.join("keys");
    let pk = IdentityKey::generate().unwrap().public;
    let line = format_openssh_ed25519_pub(&pk, "test");
    let add = |arg: &str| auth_cli(&dir, &["add", arg, "--auth", "keys"]);
    let private = "-----BEGIN OPENSSH PRIVATE KEY-----\nsecret\n-----END OPENSSH PRIVATE KEY-----";
    fs::write(dir.join("private.pub"), private).unwrap();
    fs::write(dir.join("multi.pub"), format!("{line}\n{line}\n")).unwrap();
    for value in [
        private,
        "private.pub",
        "multi.pub",
        "missing.pub",
        "ssh-ed25519 AAAA",
        "ssh-rsa AAAA",
        &"a".repeat(64),
        &format!("{line}\n{line}"),
        &format!("environment=\"FOO=1\" {line}"),
        &format!("{line}\x1b[2J"),
        &format!("{line}\t"),
    ] {
        let out = add(value);
        assert!(!out.status.success());
        assert!(!String::from_utf8_lossy(&out.stderr).contains("secret"));
    }
    for label in ["ok\r\nx", "escape\x1b", "broken\""] {
        assert!(
            !auth_cli(&dir, &["add", &line, "--auth", "keys", "--comment", label])
                .status
                .success()
        );
    }
    assert!(!auth_cli(&dir, &["add", &line, "--auth", "--force"])
        .status
        .success());
    assert!(!dir.join("--force").exists());
    assert!(!auth.exists());
    for bad in [
        b"ssh-ed25519 !!!!".to_vec(),
        vec![0xff],
        vec![b'#'; 1_048_577],
    ] {
        fs::write(&auth, &bad).unwrap();
        assert!(!add(&line).status.success());
        assert!(!auth_cli(&dir, &["list", "--auth", "keys"]).status.success());
        assert!(
            !auth_cli(&dir, &["revoke", &line, "--force", "--auth", "keys"])
                .status
                .success()
        );
        assert_eq!(fs::read(&auth).unwrap(), bad);
    }
    let full = vec![b'#'; 1_048_576];
    fs::write(&auth, &full).unwrap();
    assert!(!add(&line).status.success());
    assert_eq!(fs::read(&auth).unwrap(), full);
    fs::remove_dir_all(dir).unwrap();
}

#[cfg(unix)]
#[test]
fn auth_atomic_symlink_mode_and_concurrent_writers() {
    use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};
    let dir = std::env::temp_dir().join(format!("mote-auth-links-{}", std::process::id()));
    fs::create_dir_all(dir.join("real")).unwrap();
    let auth = dir.join("real/keys");
    let link = dir.join("linked");
    symlink("real/keys", &link).unwrap();
    let keys: Vec<_> = (1..=6)
        .map(|n| format_openssh_ed25519_pub(&IdentityKey::from_seed([n; 32]).public, "client"))
        .collect();
    assert!(!auth_cli(&dir, &["add", &keys[0], "--auth", "linked"])
        .status
        .success());
    assert!(!auth.exists());
    fs::write(&auth, "# original").unwrap();
    fs::set_permissions(&auth, fs::Permissions::from_mode(0o640)).unwrap();
    let old = fs::File::open(&auth).unwrap();
    for action in ["add", "revoke"] {
        let results = std::thread::scope(|scope| {
            let writers: Vec<_> = keys
                .iter()
                .enumerate()
                .map(|(n, key)| {
                    let path = if n % 2 == 0 { "linked" } else { "real/keys" };
                    let dir = &dir;
                    scope.spawn(move || auth_cli(dir, &[action, key, "--auth", path]))
                })
                .collect();
            writers
                .into_iter()
                .filter_map(|h| {
                    let out = h.join().unwrap();
                    if out.status.success() {
                        None
                    } else {
                        Some(out.stderr)
                    }
                })
                .collect::<Vec<_>>()
        });
        let text = fs::read_to_string(&auth).unwrap();
        assert!(text.starts_with("# original\n"));
        let count = parse_authorized_keys_all(&text).unwrap().0.len();
        if action == "add" {
            assert!(results.is_empty(), "{results:?}");
            assert_eq!(count, keys.len());
        } else {
            assert_eq!(results.len(), 1);
            assert!(String::from_utf8_lossy(&results[0]).contains("--force"));
            assert_eq!(count, 1);
        }
        assert_eq!(
            fs::read_link(&link).unwrap(),
            std::path::Path::new("real/keys")
        );
        let meta = fs::metadata(&auth).unwrap();
        assert_ne!(meta.ino(), old.metadata().unwrap().ino());
        assert_eq!(meta.mode() & 0o777, 0o640);
    }
    fs::remove_dir_all(dir).unwrap();
}
