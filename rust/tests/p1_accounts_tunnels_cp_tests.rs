use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::Command;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use mote::crypto::IdentityKey;
use mote::daemon::{
    cp_part_path, run_cp_download_resume, run_cp_upload_resume, run_daemon_with_options,
    run_remote_port_forward, DaemonConfig, DaemonOptions, MAX_CP_ARCHIVE_BYTES, MAX_CP_FILE_BYTES,
};
use mote::mote2_crypto::{ClientHandshakeV2, CAP_ALL_INTERACTIVE};
use mote::mote2_features::Mote2DaemonHub;
#[cfg(unix)]
use mote::mote2_runtime::{
    run_mote2_tcp_exec_client_with_stdin, run_noninteractive_exec_with_stdin_as_user,
};
use mote::openssh_compat::{
    format_openssh_ed25519_private_key, format_openssh_ed25519_pub, format_openssh_sk_ed25519_pub,
    is_valid_os_username, parse_authorized_keys_all, parse_authorized_keys_with_users,
    parse_openssh_ed25519_pub, parse_openssh_ed25519_pub_with_user,
    parse_openssh_sk_ed25519_pub_with_user, KeyUserBinding, OpenSshError,
};
#[cfg(unix)]
use mote::privsep::spawn_privsep_broker_with_options;
use mote::pty_sys::default_shell;
#[cfg(unix)]
use mote::pty_sys::{current_os_username, resolve_default_shell};
#[cfg(unix)]
use mote::v03_ops::verify_audit_jsonl;
use mote::varint::hex_encode;

fn unique_tmp_dir(tag: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!(
        "mote-p1-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = fs::create_dir_all(&p);
    p
}

fn free_tcp_addr() -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    l.local_addr().unwrap()
}

fn wait_tcp_ready(addr: SocketAddr) {
    let dl = Instant::now() + Duration::from_secs(5);
    while Instant::now() < dl {
        if TcpStream::connect_timeout(&addr, Duration::from_millis(50)).is_ok() {
            return;
        }
        std::thread::sleep(Duration::from_millis(15));
    }
    panic!("server at {addr} did not become ready in time");
}

// ============================================================================
// 1. P0.3 — Multi-User OS Account Isolation (`user=<name>` parsing, fail-closed
//    denial + `"user_denied"` audit log, and `--privsep` matching-user execution)
// ============================================================================

#[test]
fn authorized_keys_user_option_parsing_and_root_rejection() {
    let ed_id = IdentityKey::from_seed([0xA1; 32]);
    let sk_id = IdentityKey::from_seed([0xA2; 32]);
    let plain_id = IdentityKey::from_seed([0xA3; 32]);
    let ed_pub = format_openssh_ed25519_pub(&ed_id.public, "deploy@host");
    let sk_pub = format_openssh_sk_ed25519_pub(&sk_id.public, "ssh:prod", "sk@host").unwrap();
    let plain_pub = format_openssh_ed25519_pub(&plain_id.public, "plain@host");

    // Valid usernames & option combinations
    assert!(is_valid_os_username("deploy"));
    assert!(is_valid_os_username("svc_mon.01-a"));
    assert!(!is_valid_os_username(""));
    assert!(!is_valid_os_username("-leadingdash"));
    assert!(!is_valid_os_username("a/b"));
    assert!(!is_valid_os_username("a:b"));
    assert!(!is_valid_os_username("a$b"));
    assert!(!is_valid_os_username(&"x".repeat(33)));
    assert!(is_valid_os_username(&"x".repeat(32)));

    let (pk, u) = parse_openssh_ed25519_pub_with_user(&format!("user=deploy {ed_pub}"), false)
        .expect("parse user=deploy");
    assert_eq!(pk, ed_id.public);
    assert_eq!(u.as_deref(), Some("deploy"));

    let (pk2, u2) =
        parse_openssh_ed25519_pub_with_user(&format!("restrict,user=deploy {ed_pub}"), false)
            .expect("parse restrict,user=deploy");
    assert_eq!(pk2, ed_id.public);
    assert_eq!(u2.as_deref(), Some("deploy"));

    let (sk_entry, sk_u) = parse_openssh_sk_ed25519_pub_with_user(
        &format!("no-touch-required,user=monitor,verify-required {sk_pub}"),
        false,
    )
    .expect("parse SK user=monitor");
    assert_eq!(sk_entry.pub_key, sk_id.public);
    assert!(sk_entry.require_uv);
    assert!(sk_entry.require_up);
    assert_eq!(sk_u.as_deref(), Some("monitor"));

    // Fail-closed rejection of `user=root` by default, allowed ONLY with `allow_root = true`
    let root_ed = format!("user=root {ed_pub}");
    let root_sk = format!("user=root {sk_pub}");
    assert_eq!(
        parse_openssh_ed25519_pub(&root_ed),
        Err(OpenSshError::UnsupportedAuthorizedKeyOption)
    );
    assert_eq!(
        parse_authorized_keys_all(&root_ed),
        Err(OpenSshError::UnsupportedAuthorizedKeyOption)
    );
    assert_eq!(
        parse_authorized_keys_with_users(&root_sk, false),
        Err(OpenSshError::UnsupportedAuthorizedKeyOption)
    );
    let parsed_root = parse_authorized_keys_with_users(&root_ed, true)
        .expect("allow_root=true must permit user=root");
    assert_eq!(parsed_root.key_users.len(), 1);
    assert_eq!(parsed_root.key_users[0].target_user, "root");

    // Reject malformed usernames, duplicate user= options, and conflicting duplicate key bindings
    for bad in [
        format!("user= {ed_pub}"),
        format!("user=-evil {ed_pub}"),
        format!("user=bad/name {ed_pub}"),
        format!("user=bad:name {ed_pub}"),
        format!("user={} {ed_pub}", "a".repeat(33)),
        format!("user=alice,user=bob {ed_pub}"),
        format!("user=alice {ed_pub}\nuser=bob {ed_pub}\n"),
        format!("user=alice {ed_pub}\n{ed_pub}\n"),
    ] {
        assert_eq!(
            parse_authorized_keys_with_users(&bad, true),
            Err(OpenSshError::UnsupportedAuthorizedKeyOption),
            "must reject invalid/conflicting authorized_keys input: {bad}"
        );
    }

    // Full multi-entry authorized_keys parse + Mote2ClientLink carries bound target_user
    let auth_text = format!(
        "# multi-user authorized_keys\n\
         user=deploy {ed_pub}\n\
         user=monitor {sk_pub}\n\
         {plain_pub}\n"
    );
    let parsed = parse_authorized_keys_with_users(&auth_text, false).unwrap();
    assert_eq!(parsed.ed_keys.len(), 2);
    assert_eq!(parsed.sk_keys.len(), 1);
    assert_eq!(parsed.key_users.len(), 2);
    assert_eq!(
        parsed.key_users[0],
        KeyUserBinding {
            pub_key: ed_id.public,
            sk_application: None,
            target_user: "deploy".into(),
        }
    );
    assert_eq!(
        parsed.key_users[1],
        KeyUserBinding {
            pub_key: sk_id.public,
            sk_application: Some("ssh:prod".into()),
            target_user: "monitor".into(),
        }
    );

    // Verify Mote2DaemonHub attaches `target_user` onto authenticated `Mote2ClientLink`
    let srv_id = IdentityKey::from_seed([0xA9; 32]);
    let mut hub = Mote2DaemonHub::new(
        IdentityKey::from_seed([0xA9; 32]),
        [0x77; 32],
        false,
        parsed.ed_keys.clone(),
        Vec::new(),
    );
    hub.authorized_sk_clients = parsed.sk_keys;
    hub.key_users = parsed.key_users;

    let (hs, _) = ClientHandshakeV2::start(
        &ed_id,
        srv_id.public,
        [0x11; 32],
        [0x22; 32],
        [0x33; 32],
        [0x44; 16],
        [0u8; 16],
        CAP_ALL_INTERACTIVE,
        "main",
        &[],
    )
    .unwrap();
    let sh_frags = hub
        .on_client_hello2(
            &hs.ch_bytes,
            1,
            100,
            [0x51; 32],
            [0x52; 32],
            [0x53; 16],
            1000,
            1000,
        )
        .unwrap();
    let mut reasm = mote::mote2_crypto::HandshakeReassembler::new();
    let mut sh_body = None;
    for f in &sh_frags {
        if let Some((_, _, b)) = reasm.push(1, f, 1100).unwrap() {
            sh_body = Some(b);
        }
    }
    let (_, _, cc_frags) = hs.finish(&sh_body.unwrap(), 1200).unwrap();
    let mut cc_reasm = mote::mote2_crypto::HandshakeReassembler::new();
    let mut cc_body = None;
    for f in &cc_frags {
        if let Some((_, _, b)) = cc_reasm.push(1, f, 1300).unwrap() {
            cc_body = Some(b);
        }
    }
    let cid = hub
        .on_client_confirm2(&cc_body.unwrap(), 100, 1400, 1400)
        .unwrap();
    let link = hub.clients.iter().find(|c| c.cid == cid).unwrap();
    assert_eq!(link.target_user.as_deref(), Some("deploy"));
}

#[cfg(unix)]
#[test]
fn multi_user_isolation_non_root_denial_audit_and_privsep_matching_user_e2e() {
    let cur_user = current_os_username().expect("resolve current OS username");
    // Skip root-only assumptions if CI ever runs as root; in standard user envs euid != 0.
    let is_root = unsafe { libc::geteuid() } == 0;
    let mismatched_user = if cur_user == "mote_other_user" {
        "mote_alt_user"
    } else {
        "mote_other_user"
    };

    let dir = unique_tmp_dir("multi-user");
    let srv_seed = [0xB1; 32];
    let srv_id = IdentityKey::from_seed(srv_seed);
    let denied_id = IdentityKey::from_seed([0xB2; 32]);
    let allowed_id = IdentityKey::from_seed([0xB3; 32]);

    let host_key_path = dir.join("host.key");
    let denied_key_path = dir.join("denied.pem");
    let allowed_key_path = dir.join("allowed.pem");
    let auth_path = dir.join("authorized_keys");
    let audit_path = dir.join("audit.jsonl");
    let sentinel_denied = dir.join("must_not_exist.txt");
    let sentinel_allowed = dir.join("allowed_ran.txt");

    fs::write(&host_key_path, hex_encode(&srv_seed)).unwrap();
    fs::write(
        &denied_key_path,
        format_openssh_ed25519_private_key(&[0xB2; 32], &denied_id.public, "denied@mote"),
    )
    .unwrap();
    fs::write(
        &allowed_key_path,
        format_openssh_ed25519_private_key(&[0xB3; 32], &allowed_id.public, "allowed@mote"),
    )
    .unwrap();

    // 1. Direct Monitor broker validation: rejects `root` by default and mismatched non-root user
    let broker_stop = Arc::new(AtomicBool::new(false));
    let (broker_client, broker_h) =
        spawn_privsep_broker_with_options(broker_stop.clone(), resolve_default_shell(), false)
            .expect("spawn privsep broker");

    let root_err = broker_client
        .run_exec_as_user("id", false, &[], Some("root"))
        .expect_err("Monitor broker must reject user=root by default");
    assert!(
        root_err.contains("root"),
        "expected root denial message, got: {root_err}"
    );
    assert!(
        broker_client
            .spawn_pty_as_user(24, 80, Some("root"))
            .is_err(),
        "MPP1 PTY broker must reject user=root by default"
    );

    if !is_root {
        let mismatch_err = broker_client
            .run_exec_as_user("id", false, &[], Some(mismatched_user))
            .expect_err("non-root Monitor must refuse mismatched target user");
        let expected_msg = format!(
            "target user '{mismatched_user}' requires root Monitor or matching daemon account"
        );
        assert!(
            mismatch_err.contains(&expected_msg),
            "expected '{expected_msg}', got: {mismatch_err}"
        );

        let local_err = run_noninteractive_exec_with_stdin_as_user(
            "id",
            false,
            &[],
            Some(mismatched_user),
            false,
        )
        .expect_err("local non-root exec must refuse mismatched target user");
        assert!(
            local_err.contains(&expected_msg),
            "expected '{expected_msg}', got: {local_err}"
        );
    }

    // Matching current user through broker succeeds cleanly
    let (rc, out, _err) = broker_client
        .run_exec_as_user("printf '%s' \"$USER\"", false, &[], Some(&cur_user))
        .expect("matching current user exec through broker");
    assert_eq!(rc, 0);
    assert_eq!(String::from_utf8_lossy(&out), cur_user);

    // 2. End-to-end daemon with Monitor broker + `authorized_keys` `user=` bindings + audit.jsonl
    let tcp_addr = free_tcp_addr();
    let stop = Arc::new(AtomicBool::new(false));
    let d_stop = stop.clone();
    let d_audit = audit_path.clone();
    let d_cur_user = cur_user.clone();
    let d_mismatch = mismatched_user.to_owned();
    let d_h = std::thread::spawn(move || {
        let _ = run_daemon_with_options(
            DaemonConfig {
                udp_bind: None,
                tcp_bind: Some(tcp_addr),
                server_id_seed: Zeroizing::new(srv_seed),
                authorized_clients: vec![denied_id.public, allowed_id.public],
                trusted_cas: Vec::new(),
                shell: default_shell().to_owned(),
                stop: d_stop,
            },
            DaemonOptions {
                key_users: vec![
                    KeyUserBinding {
                        pub_key: denied_id.public,
                        sk_application: None,
                        target_user: d_mismatch,
                    },
                    KeyUserBinding {
                        pub_key: allowed_id.public,
                        sk_application: None,
                        target_user: d_cur_user,
                    },
                ],
                audit_log_path: Some(d_audit),
                exec_broker: Some(broker_client),
                ..DaemonOptions::default()
            },
        );
    });
    wait_tcp_ready(tcp_addr);

    // Key bound to mismatched user MUST fail closed and write `"user_denied"` to audit.jsonl
    let deny_cmd = format!("touch {} && echo RAN", sentinel_denied.display());
    let deny_res = run_mote2_tcp_exec_client_with_stdin(
        &tcp_addr.to_string(),
        denied_key_path.to_str().unwrap(),
        srv_id.public,
        &deny_cmd,
        &[],
    );
    assert!(
        deny_res.is_err(),
        "mismatched user= key must be refused fail-closed"
    );
    assert!(
        !sentinel_denied.exists(),
        "denied user command must NEVER execute"
    );

    // Key bound to matching current user MUST execute cleanly even if client supplies `root@host`
    let allow_cmd = format!("printf '%s' \"$USER\" > {} && exit 7", sentinel_allowed.display());
    let target_with_spoofed_user = format!("root@{tcp_addr}");
    let allow_rc = run_mote2_tcp_exec_client_with_stdin(
        &target_with_spoofed_user,
        allowed_key_path.to_str().unwrap(),
        srv_id.public,
        &allow_cmd,
        &[],
    )
    .expect("matching current user under --privsep broker must succeed");
    assert_eq!(allow_rc, 7);
    assert_eq!(fs::read_to_string(&sentinel_allowed).unwrap(), cur_user);

    // Verify signed tamper-evident audit.jsonl contains `"user_denied"`
    stop.store(true, Ordering::Relaxed);
    broker_stop.store(true, Ordering::Relaxed);
    let _ = d_h.join();
    let _ = broker_h.join();

    let audit_text = fs::read_to_string(&audit_path).expect("read audit.jsonl");
    let verified = verify_audit_jsonl(&audit_text, &srv_id.public)
        .expect("audit.jsonl Ed25519 hash chain must verify");
    assert!(verified >= 2, "expected >=2 audit entries, got {verified}");
    assert!(
        audit_text.contains("\"event\":\"user_denied\""),
        "expected user_denied event in audit.jsonl, got:\n{audit_text}"
    );
    assert!(
        audit_text.contains(mismatched_user),
        "expected denied target user in audit.jsonl detail, got:\n{audit_text}"
    );

    // 3. Real `mote daemon --privsep` subprocess E2E with `authorized_keys` file containing `user=`
    let auth_contents = format!(
        "user={mismatched_user} {}\nuser={cur_user} {}\n",
        format_openssh_ed25519_pub(&denied_id.public, "denied"),
        format_openssh_ed25519_pub(&allowed_id.public, "allowed"),
    );
    fs::write(&auth_path, auth_contents).unwrap();
    let privsep_tcp = free_tcp_addr();
    let bin = env!("CARGO_BIN_EXE_mote");
    let mut daemon_child = Command::new(bin)
        .args([
            "daemon",
            "--privsep",
            "--no-udp",
            "--tcp",
            &privsep_tcp.to_string(),
            "--key",
            host_key_path.to_str().unwrap(),
            "--auth",
            auth_path.to_str().unwrap(),
        ])
        .spawn()
        .expect("spawn mote daemon --privsep");
    wait_tcp_ready(privsep_tcp);

    let sub_deny = run_mote2_tcp_exec_client_with_stdin(
        &privsep_tcp.to_string(),
        denied_key_path.to_str().unwrap(),
        srv_id.public,
        "exit 0",
        &[],
    );
    assert!(
        sub_deny.is_err(),
        "real --privsep daemon must refuse mismatched user= key"
    );

    let sub_ok = run_mote2_tcp_exec_client_with_stdin(
        &privsep_tcp.to_string(),
        allowed_key_path.to_str().unwrap(),
        srv_id.public,
        "exit 11",
        &[],
    )
    .expect("real --privsep daemon must run matching user= key");
    assert_eq!(sub_ok, 11);

    let _ = daemon_child.kill();
    let _ = daemon_child.wait();
    let _ = fs::remove_dir_all(&dir);
}

// ============================================================================
// 2. P1.2 — Multi-Connection `-R` Reverse Port Forwarding (3+ consecutive
//    AND concurrent connections on ONE `-R` tunnel)
// ============================================================================

#[test]
fn multi_connection_reverse_port_forward_3_consecutive_and_concurrent() {
    let dir = unique_tmp_dir("rev-multi");
    let srv_seed = [0xC1; 32];
    let cli_seed = [0xC2; 32];
    let srv_id = IdentityKey::from_seed(srv_seed);
    let cli_id = IdentityKey::from_seed(cli_seed);
    let cli_key_path = dir.join("cli.pem");
    fs::write(
        &cli_key_path,
        format_openssh_ed25519_private_key(&cli_seed, &cli_id.public, "rfwd@mote"),
    )
    .unwrap();

    // Local backend TCP echo server: prefixes every connection payload with "RPL:"
    let backend = TcpListener::bind("127.0.0.1:0").unwrap();
    let backend_port = backend.local_addr().unwrap().port();
    let backend_stop = Arc::new(AtomicBool::new(false));
    let backend_stop_bg = backend_stop.clone();
    backend.set_nonblocking(true).unwrap();
    let backend_h = std::thread::spawn(move || {
        let mut workers = Vec::new();
        while !backend_stop_bg.load(Ordering::Relaxed) {
            match backend.accept() {
                Ok((mut s, _)) => {
                    s.set_nonblocking(false).unwrap();
                    workers.push(std::thread::spawn(move || {
                        let mut buf = Vec::new();
                        if s.read_to_end(&mut buf).is_ok() {
                            let mut resp = Vec::with_capacity(4 + buf.len());
                            resp.extend_from_slice(b"RPL:");
                            resp.extend_from_slice(&buf);
                            let _ = s.write_all(&resp);
                            let _ = s.shutdown(std::net::Shutdown::Write);
                        }
                    }));
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
        for w in workers {
            let _ = w.join();
        }
    });

    let tcp_addr = free_tcp_addr();
    let daemon_stop = Arc::new(AtomicBool::new(false));
    let d_stop = daemon_stop.clone();
    let dh = std::thread::spawn(move || {
        let _ = run_daemon_with_options(
            DaemonConfig {
                udp_bind: None,
                tcp_bind: Some(tcp_addr),
                server_id_seed: Zeroizing::new(srv_seed),
                authorized_clients: vec![cli_id.public],
                trusted_cas: Vec::new(),
                shell: default_shell().to_owned(),
                stop: d_stop,
            },
            DaemonOptions::default(),
        );
    });
    wait_tcp_ready(tcp_addr);

    // Open ONE single `-R` tunnel
    let rev_addr = free_tcp_addr();
    let rfwd_stop = Arc::new(AtomicBool::new(false));
    let rfwd_stop_bg = rfwd_stop.clone();
    let target = tcp_addr.to_string();
    let key_s = cli_key_path.to_str().unwrap().to_owned();
    let srv_pub = srv_id.public;
    let r_thread = std::thread::spawn(move || {
        run_remote_port_forward(
            "127.0.0.1",
            rev_addr.port(),
            "127.0.0.1",
            backend_port,
            &target,
            &key_s,
            srv_pub,
            rfwd_stop_bg,
        )
        .unwrap();
    });

    // Wait for remote listener to bind
    let mut ready = false;
    for _ in 0..100 {
        if TcpStream::connect_timeout(&rev_addr, Duration::from_millis(40)).is_ok() {
            // Note: because `-R` is now multi-connection, even a readiness probe doesn't kill it!
            ready = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(ready, "reverse forward listener did not bind");

    // 1. Prove 3 consecutive incoming connections all relay distinct payloads on the SAME tunnel
    let payloads: Vec<Vec<u8>> = vec![
        b"first-connection-alpha-111".to_vec(),
        b"second-connection-beta-222222".to_vec(),
        (0..49_152usize).map(|i| ((i * 29 + 13) & 0xFF) as u8).collect(),
    ];
    for (idx, payload) in payloads.iter().enumerate() {
        let mut c = TcpStream::connect_timeout(&rev_addr, Duration::from_secs(5))
            .unwrap_or_else(|e| panic!("consecutive conn #{idx} failed: {e}"));
        c.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        c.write_all(payload).unwrap();
        c.shutdown(std::net::Shutdown::Write).unwrap();
        let mut got = Vec::new();
        c.read_to_end(&mut got).unwrap();
        let mut expected = Vec::with_capacity(4 + payload.len());
        expected.extend_from_slice(b"RPL:");
        expected.extend_from_slice(payload);
        assert_eq!(got, expected, "consecutive -R conn #{idx} payload mismatch");
    }

    // 2. Also prove 2 concurrent simultaneous connections on the SAME `-R` tunnel
    let mut ca = TcpStream::connect_timeout(&rev_addr, Duration::from_secs(5)).unwrap();
    let mut cb = TcpStream::connect_timeout(&rev_addr, Duration::from_secs(5)).unwrap();
    ca.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    cb.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    ca.write_all(b"CONCURRENT_A_PART1_").unwrap();
    cb.write_all(b"CONCURRENT_B_PART1_").unwrap();
    ca.write_all(b"PART2").unwrap();
    cb.write_all(b"PART2").unwrap();
    ca.shutdown(std::net::Shutdown::Write).unwrap();
    cb.shutdown(std::net::Shutdown::Write).unwrap();
    let mut ga = Vec::new();
    let mut gb = Vec::new();
    ca.read_to_end(&mut ga).unwrap();
    cb.read_to_end(&mut gb).unwrap();
    assert_eq!(ga, b"RPL:CONCURRENT_A_PART1_PART2");
    assert_eq!(gb, b"RPL:CONCURRENT_B_PART1_PART2");

    // 3. Clean teardown releases the remote listener port
    rfwd_stop.store(true, Ordering::Relaxed);
    r_thread.join().expect("-R thread clean exit");

    let mut freed = false;
    for _ in 0..50 {
        if TcpListener::bind(rev_addr).is_ok() {
            freed = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(freed, "-R listener port not freed after stop");

    backend_stop.store(true, Ordering::Relaxed);
    daemon_stop.store(true, Ordering::Relaxed);
    let _ = backend_h.join();
    let _ = dh.join();
    let _ = fs::remove_dir_all(&dir);
}

// ============================================================================
// 3. P1.3 — Resumable & Large Streaming `mote cp` (16 GiB ceiling + `--resume`
//    upload & download + fail-closed rejection on corrupted prefix byte)
// ============================================================================

#[test]
fn mote_cp_resume_upload_download_and_corrupted_prefix_fail_closed() {
    assert_eq!(MAX_CP_FILE_BYTES, u64::MAX);
    assert_eq!(MAX_CP_ARCHIVE_BYTES, 256 * 1024 * 1024);

    let dir = unique_tmp_dir("cp-resume");
    let srv_seed = [0xD1; 32];
    let cli_seed = [0xD2; 32];
    let srv_id = IdentityKey::from_seed(srv_seed);
    let cli_id = IdentityKey::from_seed(cli_seed);
    let cli_key_path = dir.join("cli.pem");
    fs::write(
        &cli_key_path,
        format_openssh_ed25519_private_key(&cli_seed, &cli_id.public, "cp@mote"),
    )
    .unwrap();

    let tcp_addr = free_tcp_addr();
    let stop = Arc::new(AtomicBool::new(false));
    let d_stop = stop.clone();
    let dh = std::thread::spawn(move || {
        let _ = run_daemon_with_options(
            DaemonConfig {
                udp_bind: None,
                tcp_bind: Some(tcp_addr),
                server_id_seed: Zeroizing::new(srv_seed),
                authorized_clients: vec![cli_id.public],
                trusted_cas: Vec::new(),
                shell: default_shell().to_owned(),
                stop: d_stop,
            },
            DaemonOptions::default(),
        );
    });
    wait_tcp_ready(tcp_addr);

    let target = tcp_addr.to_string();
    let key_s = cli_key_path.to_str().unwrap();

    // Deterministic 512 KiB payload (first 50% = 256 KiB)
    let total_len: usize = 512 * 1024;
    let half_len: usize = total_len / 2;
    let full_data: Vec<u8> = (0..total_len)
        .map(|i| (((i * 73) ^ (i >> 5) ^ 0x5A) & 0xFF) as u8)
        .collect();
    let expected_sha: [u8; 32] = Sha256::digest(&full_data).into();

    let src_file = dir.join("source_512k.bin");
    fs::write(&src_file, &full_data).unwrap();

    let write_part_0600 = |p: &std::path::Path, data: &[u8]| {
        fs::write(p, data).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(p, fs::Permissions::from_mode(0o600)).unwrap();
        }
    };

    // 1. Upload `--resume` from 50% partial `.mote-part` file
    let remote_up_dst = dir.join("remote_uploaded.bin");
    let remote_up_part = cp_part_path(&remote_up_dst);
    write_part_0600(&remote_up_part, &full_data[..half_len]);

    let (resumed_off, up_bytes, up_sha) = run_cp_upload_resume(
        src_file.to_str().unwrap(),
        &target,
        remote_up_dst.to_str().unwrap(),
        key_s,
        srv_id.public,
    )
    .expect("upload --resume from 50% must succeed");
    assert_eq!(resumed_off, half_len as u64);
    assert_eq!(up_bytes, total_len as u64);
    assert_eq!(up_sha, expected_sha);
    assert_eq!(fs::read(&remote_up_dst).unwrap(), full_data);
    assert!(
        !remote_up_part.exists(),
        "upload .mote-part must be atomically renamed/cleaned up"
    );

    // 2. Upload `--resume` fail-closed on corrupted prefix byte (target untouched)
    let remote_bad_dst = dir.join("remote_corrupt.bin");
    let remote_bad_part = cp_part_path(&remote_bad_dst);
    let mut bad_half = full_data[..half_len].to_vec();
    bad_half[12_345] ^= 0x01;
    write_part_0600(&remote_bad_part, &bad_half);

    let up_bad_err = run_cp_upload_resume(
        src_file.to_str().unwrap(),
        &target,
        remote_bad_dst.to_str().unwrap(),
        key_s,
        srv_id.public,
    )
    .expect_err("upload --resume must reject corrupted prefix byte fail-closed");
    assert!(
        up_bad_err.to_ascii_lowercase().contains("mismatch"),
        "expected mismatch error, got: {up_bad_err}"
    );
    assert!(
        !remote_bad_dst.exists(),
        "corrupted upload resume must NEVER create/corrupt target file"
    );

    // 3. Download `--resume` from 50% local `.mote-part` file
    let local_dl_dst = dir.join("local_downloaded.bin");
    let local_dl_part = cp_part_path(&local_dl_dst);
    write_part_0600(&local_dl_part, &full_data[..half_len]);

    let (dl_resumed_off, dl_bytes, dl_sha) = run_cp_download_resume(
        &target,
        remote_up_dst.to_str().unwrap(),
        local_dl_dst.to_str().unwrap(),
        key_s,
        srv_id.public,
    )
    .expect("download --resume from 50% must succeed");
    assert_eq!(dl_resumed_off, half_len as u64);
    assert_eq!(dl_bytes, total_len as u64);
    assert_eq!(dl_sha, expected_sha);
    assert_eq!(fs::read(&local_dl_dst).unwrap(), full_data);
    assert!(
        !local_dl_part.exists(),
        "download .mote-part must be atomically renamed/cleaned up"
    );

    // 4. Download `--resume` fail-closed on corrupted prefix byte (existing target untouched)
    let local_bad_dst = dir.join("local_corrupt.bin");
    let local_bad_part = cp_part_path(&local_bad_dst);
    fs::write(&local_bad_dst, b"EXISTING_GOOD_SENTINEL").unwrap();
    let mut bad_dl_half = full_data[..half_len].to_vec();
    bad_dl_half[99_999] ^= 0x80;
    write_part_0600(&local_bad_part, &bad_dl_half);

    let dl_bad_err = run_cp_download_resume(
        &target,
        remote_up_dst.to_str().unwrap(),
        local_bad_dst.to_str().unwrap(),
        key_s,
        srv_id.public,
    )
    .expect_err("download --resume must reject corrupted prefix byte fail-closed");
    assert!(
        dl_bad_err.to_ascii_lowercase().contains("mismatch"),
        "expected mismatch error, got: {dl_bad_err}"
    );
    assert_eq!(
        fs::read(&local_bad_dst).unwrap(),
        b"EXISTING_GOOD_SENTINEL",
        "failed download resume must NEVER corrupt existing destination file"
    );

    // 5. CLI `mote cp --resume` works end-to-end and rejects `-r --resume`
    let cli_dl_dst = dir.join("cli_resumed.bin");
    write_part_0600(&cp_part_path(&cli_dl_dst), &full_data[..half_len]);
    let bin = env!("CARGO_BIN_EXE_mote");
    let out = Command::new(bin)
        .args([
            "cp",
            "--resume",
            "-i",
            key_s,
            "--server-pub",
            &hex_encode(&srv_id.public),
            &format!("{target}:{}", remote_up_dst.display()),
            cli_dl_dst.to_str().unwrap(),
        ])
        .output()
        .expect("run mote cp --resume");
    assert!(
        out.status.success(),
        "CLI mote cp --resume failed: stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stderr_s = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr_s.contains(&format!("resumed from {half_len}")),
        "expected resume offset in CLI output, got: {stderr_s}"
    );
    assert_eq!(fs::read(&cli_dl_dst).unwrap(), full_data);

    let bad_combo = Command::new(bin)
        .args(["cp", "-r", "--resume", "a", "127.0.0.1:/tmp/b"])
        .output()
        .unwrap();
    assert!(!bad_combo.status.success(), "-r --resume must be rejected");

    stop.store(true, Ordering::Relaxed);
    let _ = dh.join();
    let _ = fs::remove_dir_all(&dir);
}

// ============================================================================
// 4. P1.4 — Atomic Upgrades & Automatic Rollback (`packaging/mote-upgrade.sh`
//    and hardened `packaging/moted.service`)
// ============================================================================

#[cfg(unix)]
#[test]
fn packaging_mote_upgrade_atomic_success_and_automatic_rollback() {
    use std::os::unix::fs::PermissionsExt;

    let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .to_path_buf();
    let script = repo_root.join("packaging").join("mote-upgrade.sh");
    let unit_file = repo_root.join("packaging").join("moted.service");

    assert!(script.is_file(), "missing {}", script.display());
    let script_mode = fs::metadata(&script).unwrap().permissions().mode();
    assert_ne!(
        script_mode & 0o111,
        0,
        "packaging/mote-upgrade.sh must be executable"
    );

    // Verify hardened systemd unit settings
    let unit_text = fs::read_to_string(&unit_file).expect("read packaging/moted.service");
    assert!(unit_text.contains("Restart=on-failure"));
    assert!(unit_text.contains("RestartSec=2s"));
    assert!(unit_text.contains("StartLimitBurst=5"));
    assert!(unit_text.contains("ExecReload=/bin/kill -HUP $MAINPID"));

    let dir = unique_tmp_dir("upgrade");
    let stage_dir = dir.join("stage");
    fs::create_dir_all(&stage_dir).unwrap();
    let target = stage_dir.join("mote");
    let restart_log = dir.join("restart.log");

    let make_fake_mote = |name: &str, ver: &str, health_rc: i32| -> (PathBuf, String) {
        let p = dir.join(name);
        let body = format!(
            "#!/usr/bin/env bash\n\
             case \"${{1:-}}\" in\n\
               --version) echo 'mote {ver}' ;;\n\
               bench) echo 'bench ok ({ver})' ;;\n\
               health) exit {health_rc} ;;\n\
               *) exit 0 ;;\n\
             esac\n"
        );
        fs::write(&p, &body).unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
        let sha = hex_encode(&Sha256::digest(body.as_bytes()));
        (p, sha)
    };

    let (v1_bin, _v1_sha) = make_fake_mote("mote-v1", "0.6.3-v1", 0);
    let (v2_good_bin, v2_sha) = make_fake_mote("mote-v2-good", "0.6.4-v2", 0);
    let (v3_bad_bin, v3_sha) = make_fake_mote("mote-v3-bad", "0.6.5-bad", 1);

    // Install v1 initially at `target`
    fs::copy(&v1_bin, &target).unwrap();
    fs::set_permissions(&target, fs::Permissions::from_mode(0o755)).unwrap();

    // Start a real loopback TCP listener to exercise `--check-port`
    let health_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let health_port = health_listener.local_addr().unwrap().port();
    let hl_stop = Arc::new(AtomicBool::new(false));
    let hl_stop_bg = hl_stop.clone();
    health_listener.set_nonblocking(true).unwrap();
    let hl_h = std::thread::spawn(move || {
        while !hl_stop_bg.load(Ordering::Relaxed) {
            if let Ok((s, _)) = health_listener.accept() {
                drop(s);
            } else {
                std::thread::sleep(Duration::from_millis(10));
            }
        }
    });

    let restart_cmd = format!(
        "echo \"restarted:$1:$($1 --version)\" >> '{}'",
        restart_log.display()
    );
    let health_cmd = "\"$1\" health";

    // 1. --dry-run verifies SHA-256 + --version + bench without modifying `target`
    let dry = Command::new(&script)
        .args([
            "--binary",
            v2_good_bin.to_str().unwrap(),
            "--sha256",
            &v2_sha,
            "--stage-dir",
            stage_dir.to_str().unwrap(),
            "--dry-run",
        ])
        .output()
        .expect("run --dry-run");
    assert!(
        dry.status.success(),
        "--dry-run failed: {}",
        String::from_utf8_lossy(&dry.stderr)
    );
    let cur_ver = String::from_utf8_lossy(&Command::new(&target).arg("--version").output().unwrap().stdout)
        .trim()
        .to_owned();
    assert_eq!(cur_ver, "mote 0.6.3-v1", "--dry-run must not modify target");

    // 2. Bad SHA-256 checksum rejected BEFORE touching `target`
    let bad_sha = Command::new(&script)
        .args([
            "--binary",
            v2_good_bin.to_str().unwrap(),
            "--sha256",
            &"0".repeat(64),
            "--target",
            target.to_str().unwrap(),
            "--restart-cmd",
            &restart_cmd,
            "--healthcheck-cmd",
            health_cmd,
        ])
        .output()
        .expect("run bad sha256");
    assert!(!bad_sha.status.success(), "bad SHA-256 must fail closed");
    let cur_ver = String::from_utf8_lossy(&Command::new(&target).arg("--version").output().unwrap().stdout)
        .trim()
        .to_owned();
    assert_eq!(cur_ver, "mote 0.6.3-v1");

    // 3. Successful atomic upgrade (v1 -> v2_good) with SHA-256 + TCP port + healthcheck
    let ok_up = Command::new(&script)
        .args([
            "--binary",
            v2_good_bin.to_str().unwrap(),
            "--sha256",
            &v2_sha,
            "--target",
            target.to_str().unwrap(),
            "--stage-dir",
            stage_dir.to_str().unwrap(),
            "--service",
            "moted-test",
            "--check-port",
            &health_port.to_string(),
            "--timeout",
            "3",
            "--restart-cmd",
            &restart_cmd,
            "--healthcheck-cmd",
            health_cmd,
        ])
        .output()
        .expect("run atomic upgrade");
    assert!(
        ok_up.status.success(),
        "atomic upgrade failed: stdout={} stderr={}",
        String::from_utf8_lossy(&ok_up.stdout),
        String::from_utf8_lossy(&ok_up.stderr)
    );
    let cur_ver = String::from_utf8_lossy(&Command::new(&target).arg("--version").output().unwrap().stdout)
        .trim()
        .to_owned();
    assert_eq!(cur_ver, "mote 0.6.4-v2", "target must now be v2");
    let prev_path = stage_dir.join("mote.prev");
    assert!(prev_path.is_file(), "backup mote.prev must exist");
    let prev_ver = String::from_utf8_lossy(&Command::new(&prev_path).arg("--version").output().unwrap().stdout)
        .trim()
        .to_owned();
    assert_eq!(prev_ver, "mote 0.6.3-v1", "mote.prev must hold v1");

    // 4. Failed healthcheck (v2_good -> v3_bad) MUST automatically roll back to v2_good!
    let rb = Command::new(&script)
        .args([
            "--binary",
            v3_bad_bin.to_str().unwrap(),
            "--sha256",
            &v3_sha,
            "--target",
            target.to_str().unwrap(),
            "--stage-dir",
            stage_dir.to_str().unwrap(),
            "--service",
            "moted-test",
            "--check-port",
            &health_port.to_string(),
            "--timeout",
            "2",
            "--restart-cmd",
            &restart_cmd,
            "--healthcheck-cmd",
            health_cmd,
        ])
        .output()
        .expect("run rollback upgrade");
    assert!(
        !rb.status.success(),
        "upgrade with failing healthcheck must exit non-zero"
    );
    let rb_stderr = String::from_utf8_lossy(&rb.stderr);
    assert!(
        rb_stderr.contains("ROLLBACK REPORT"),
        "expected ROLLBACK REPORT on stderr, got:\n{rb_stderr}"
    );
    let restored_ver =
        String::from_utf8_lossy(&Command::new(&target).arg("--version").output().unwrap().stdout)
            .trim()
            .to_owned();
    assert_eq!(
        restored_ver, "mote 0.6.4-v2",
        "automatic rollback must restore previous working binary v2"
    );

    // Verify service was restarted after rollback with the restored v2 binary
    let log_text = fs::read_to_string(&restart_log).unwrap();
    let lines: Vec<&str> = log_text.lines().collect();
    assert!(
        lines.len() >= 3 && lines.last().unwrap().contains("mote 0.6.4-v2"),
        "expected final rollback restart with v2, log was:\n{log_text}"
    );

    // Verify zero leftover `.new.*` temp files
    for ent in fs::read_dir(&stage_dir).unwrap() {
        let name = ent.unwrap().file_name().to_string_lossy().into_owned();
        assert!(
            !name.contains(".new."),
            "leftover staged temp file found: {name}"
        );
    }

    hl_stop.store(true, Ordering::Relaxed);
    let _ = hl_h.join();
    let _ = fs::remove_dir_all(&dir);
}

// ============================================================================
// 5. Unlimited Streaming `mote cp` & `mote cp -r` + Optional `--max-cp-bytes`
// ============================================================================

#[test]
fn mote_cp_unlimited_streaming_dir_and_max_cp_bytes_quota() {
    use mote::daemon::{run_cp_dir_download, run_cp_dir_upload, run_cp_download, run_cp_upload};
    use mote::v03_ops::{pack_dir_stream, unpack_dir_stream, ARCHIVE_MAGIC};
    use sha2::{Digest, Sha256};

    let dir = unique_tmp_dir("cp-unlimited-stream");

    // 1. Direct streaming pack_dir_stream / unpack_dir_stream invariants:
    //    - multi-MB multi-file tree round-trip
    //    - duplicate / ancestor conflicts fail closed
    //    - truncation cleans up temp files (zero leftover `.mote-cp-unpack-*.tmp`)
    //    - max_bytes quota fails closed
    let src_tree = dir.join("src_tree");
    fs::create_dir_all(src_tree.join("nested/deep")).unwrap();
    let big_payload: Vec<u8> = (0..1_500_000usize)
        .map(|i| ((i * 73 + (i >> 9) * 19) & 0xFF) as u8)
        .collect();
    let big_sha: [u8; 32] = Sha256::digest(&big_payload).into();
    fs::write(src_tree.join("nested/deep/blob.bin"), &big_payload).unwrap();
    fs::write(src_tree.join("nested/note.txt"), b"streaming-motedir1").unwrap();
    fs::create_dir_all(src_tree.join("empty_sub")).unwrap();

    let mut wire = Vec::new();
    let packed_bytes = pack_dir_stream(&src_tree, &mut wire, u64::MAX).expect("pack_dir_stream");
    assert_eq!(packed_bytes, wire.len() as u64);

    // Unpack with unlimited quota
    let dst_tree = dir.join("dst_tree");
    let mut cursor = std::io::Cursor::new(&wire);
    let (extracted, read_bytes) =
        unpack_dir_stream(&mut cursor, &dst_tree, u64::MAX).expect("unpack_dir_stream");
    assert_eq!(read_bytes, packed_bytes);
    assert!(extracted >= 4);
    let got_sha: [u8; 32] = Sha256::digest(fs::read(dst_tree.join("nested/deep/blob.bin")).unwrap()).into();
    assert_eq!(got_sha, big_sha);
    assert_eq!(fs::read(dst_tree.join("nested/note.txt")).unwrap(), b"streaming-motedir1");
    assert!(dst_tree.join("empty_sub").is_dir());

    // Quota failure during pack_dir_stream and unpack_dir_stream
    let mut tiny_sink = Vec::new();
    assert!(pack_dir_stream(&src_tree, &mut tiny_sink, 512 * 1024).is_err());
    let dst_quota = dir.join("dst_quota");
    let mut q_cur = std::io::Cursor::new(&wire);
    assert!(unpack_dir_stream(&mut q_cur, &dst_quota, 512 * 1024).is_err());

    // Truncated stream mid-file must fail closed and leave ZERO `.mote-cp-unpack-*.tmp` files
    let dst_trunc = dir.join("dst_trunc");
    let truncated = &wire[..wire.len() / 2];
    let mut t_cur = std::io::Cursor::new(truncated);
    assert!(unpack_dir_stream(&mut t_cur, &dst_trunc, u64::MAX).is_err());
    let mut stack = vec![dst_trunc.clone()];
    while let Some(p) = stack.pop() {
        if let Ok(rd) = fs::read_dir(&p) {
            for ent in rd.flatten() {
                let name = ent.file_name().to_string_lossy().into_owned();
                assert!(!name.contains(".mote-cp-unpack-"), "leftover temp file: {name}");
                if ent.path().is_dir() {
                    stack.push(ent.path());
                }
            }
        }
    }

    // Trailing bytes after terminator must be rejected
    let mut with_trailing = wire.clone();
    with_trailing.push(0x42);
    let dst_trail = dir.join("dst_trail");
    let mut tr_cur = std::io::Cursor::new(&with_trailing);
    assert!(unpack_dir_stream(&mut tr_cur, &dst_trail, u64::MAX).is_err());

    // Duplicate & ancestor file/dir conflicts rejected
    let mut anc = ARCHIVE_MAGIC.to_vec();
    // file "a"
    anc.push(2);
    anc.extend_from_slice(&1u16.to_le_bytes());
    anc.extend_from_slice(b"a");
    anc.extend_from_slice(&0o644u32.to_le_bytes());
    anc.extend_from_slice(&2u64.to_le_bytes());
    anc.extend_from_slice(b"hi");
    // file "a/b"
    anc.push(2);
    anc.extend_from_slice(&3u16.to_le_bytes());
    anc.extend_from_slice(b"a/b");
    anc.extend_from_slice(&0o644u32.to_le_bytes());
    anc.extend_from_slice(&1u64.to_le_bytes());
    anc.extend_from_slice(b"x");
    anc.push(0);
    let dst_anc = dir.join("dst_anc");
    let mut anc_cur = std::io::Cursor::new(&anc);
    assert!(unpack_dir_stream(&mut anc_cur, &dst_anc, u64::MAX).is_err());

    // 2. End-to-end live daemon:
    //    (a) Default unlimited daemon: streaming `mote cp -r` upload & download of multi-MB tree
    //    (b) Quota daemon (`max_cp_bytes = Some(200_000)`): rejects >200 KB single-file & dir cp,
    //        allows <=200 KB transfers!
    let srv_seed = [0xE1; 32];
    let cli_seed = [0xE2; 32];
    let srv_id = IdentityKey::from_seed(srv_seed);
    let cli_id = IdentityKey::from_seed(cli_seed);
    let cli_key_path = dir.join("cli.pem");
    fs::write(
        &cli_key_path,
        format_openssh_ed25519_private_key(&cli_seed, &cli_id.public, "cp-stream@mote"),
    )
    .unwrap();
    let key_s = cli_key_path.to_str().unwrap();

    // (a) Unlimited daemon
    let tcp_unlim = free_tcp_addr();
    let stop_u = Arc::new(AtomicBool::new(false));
    let du_stop = stop_u.clone();
    let dh_u = std::thread::spawn(move || {
        let _ = run_daemon_with_options(
            DaemonConfig {
                udp_bind: None,
                tcp_bind: Some(tcp_unlim),
                server_id_seed: Zeroizing::new(srv_seed),
                authorized_clients: vec![cli_id.public],
                trusted_cas: Vec::new(),
                shell: default_shell().to_owned(),
                stop: du_stop,
            },
            DaemonOptions::default(),
        );
    });
    wait_tcp_ready(tcp_unlim);

    let remote_tree = dir.join("remote_tree");
    let (up_n, up_sha) = run_cp_dir_upload(
        src_tree.to_str().unwrap(),
        &tcp_unlim.to_string(),
        remote_tree.to_str().unwrap(),
        key_s,
        srv_id.public,
        &[],
    )
    .expect("streaming dir upload");
    assert_eq!(up_n, packed_bytes);

    let down_tree = dir.join("down_tree");
    let (dn_n, dn_sha) = run_cp_dir_download(
        &tcp_unlim.to_string(),
        remote_tree.to_str().unwrap(),
        down_tree.to_str().unwrap(),
        key_s,
        srv_id.public,
        &[],
    )
    .expect("streaming dir download");
    assert_eq!(dn_n, up_n);
    assert_eq!(dn_sha, up_sha);
    let dn_blob_sha: [u8; 32] =
        Sha256::digest(fs::read(down_tree.join("nested/deep/blob.bin")).unwrap()).into();
    assert_eq!(dn_blob_sha, big_sha);

    stop_u.store(true, Ordering::Relaxed);
    let _ = dh_u.join();

    // (b) Quota-enforcing daemon (`--max-cp-bytes 200000`)
    let tcp_quota = free_tcp_addr();
    let stop_q = Arc::new(AtomicBool::new(false));
    let dq_stop = stop_q.clone();
    let dh_q = std::thread::spawn(move || {
        let _ = run_daemon_with_options(
            DaemonConfig {
                udp_bind: None,
                tcp_bind: Some(tcp_quota),
                server_id_seed: Zeroizing::new(srv_seed),
                authorized_clients: vec![cli_id.public],
                trusted_cas: Vec::new(),
                shell: default_shell().to_owned(),
                stop: dq_stop,
            },
            DaemonOptions {
                max_cp_bytes: Some(200_000),
                ..DaemonOptions::default()
            },
        );
    });
    wait_tcp_ready(tcp_quota);

    let q_target = tcp_quota.to_string();
    let small_file = dir.join("small.bin");
    fs::write(&small_file, vec![0x5Au8; 32_768]).unwrap();
    let big_file = dir.join("big.bin");
    fs::write(&big_file, vec![0xA5u8; 300_000]).unwrap();

    // Small single-file upload & download succeed within 200 KB quota
    let q_small_remote = dir.join("q_small_remote.bin");
    run_cp_upload(
        small_file.to_str().unwrap(),
        &q_target,
        q_small_remote.to_str().unwrap(),
        key_s,
        srv_id.public,
    )
    .expect("small upload within quota");
    let q_small_back = dir.join("q_small_back.bin");
    run_cp_download(
        &q_target,
        q_small_remote.to_str().unwrap(),
        q_small_back.to_str().unwrap(),
        key_s,
        srv_id.public,
    )
    .expect("small download within quota");

    // Oversized single-file upload & download rejected fail-closed
    let q_big_remote = dir.join("q_big_remote.bin");
    let up_err = run_cp_upload(
        big_file.to_str().unwrap(),
        &q_target,
        q_big_remote.to_str().unwrap(),
        key_s,
        srv_id.public,
    )
    .expect_err("oversized single-file upload must fail");
    assert!(
        up_err.contains("limit")
            || up_err.contains("max-cp-bytes")
            || up_err.contains("closed")
            || up_err.contains("aborted")
            || up_err.contains("reset")
            || up_err.contains("broken pipe"),
        "expected quota error, got: {up_err}"
    );
    assert!(!q_big_remote.exists(), "rejected upload must not create destination file");

    let q_big_back = dir.join("q_big_back.bin");
    let dn_err = run_cp_download(
        &q_target,
        big_file.to_str().unwrap(),
        q_big_back.to_str().unwrap(),
        key_s,
        srv_id.public,
    )
    .expect_err("oversized single-file download must fail");
    assert!(
        dn_err.contains("limit") || dn_err.contains("max-cp-bytes"),
        "expected quota error on download, got: {dn_err}"
    );

    // Oversized streaming dir upload & download rejected fail-closed
    let q_dir_remote = dir.join("q_dir_remote");
    let dir_up_err = run_cp_dir_upload(
        src_tree.to_str().unwrap(),
        &q_target,
        q_dir_remote.to_str().unwrap(),
        key_s,
        srv_id.public,
        &[],
    )
    .expect_err("oversized dir upload must fail");
    assert!(
        dir_up_err.contains("limit")
            || dir_up_err.contains("max-cp-bytes")
            || dir_up_err.contains("closed")
            || dir_up_err.contains("aborted")
            || dir_up_err.contains("reset")
            || dir_up_err.contains("broken pipe"),
        "expected quota error on dir upload, got: {dir_up_err}"
    );

    let q_dir_back = dir.join("q_dir_back");
    let dir_dn_err = run_cp_dir_download(
        &q_target,
        src_tree.to_str().unwrap(),
        q_dir_back.to_str().unwrap(),
        key_s,
        srv_id.public,
        &[],
    )
    .expect_err("oversized dir download must fail");
    assert!(
        dir_dn_err.contains("limit") || dir_dn_err.contains("max-cp-bytes"),
        "expected quota error on dir download, got: {dir_dn_err}"
    );

    stop_q.store(true, Ordering::Relaxed);
    let _ = dh_q.join();
    let _ = fs::remove_dir_all(&dir);
}
