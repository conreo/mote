//! Adversarial Security Audit Fix Batch A Regression Tests (E4):
//! - SEC-1 [CRIT]: Fail-closed root execution guard when `euid == 0` and `target_user == None`
//!   without `--allow-root-users`.
//! - SEC-8 [HIGH]: Private `0700`/`0600` Unix domain socket broker + `MPB3` bootstrap +
//!   `SO_PEERCRED`/`getpeereid` + pre-slot 500 ms token auth (zero starvation from 40
//!   unauthenticated connections) + isolated `MAK1` slot pool.
//! - SEC-9 [MED]: Fail-closed owner, link count (`nlink == 1`), and `0600` permission checks in
//!   `open_or_create_part_file_0600` (both direct and `MPC1` `mote cp --resume`).
//! - SEC-10 [MED]: Monitor-owned `PersistentAuditLog` (`MAU1`) under `--privsep`; raw `MHS1`
//!   `DOMAIN_AUDIT_ENTRY` digest signing disabled; worker never sees `--audit-log` in argv or opens
//!   `audit.jsonl`, yet Monitor-written log passes `mote audit verify`.
//! - SEC-11 [MED]: Atomic `pipe2(O_CLOEXEC)` and post-`fork()` FD sweep (`close_fds_except`)
//!   ensuring child processes do not inherit extra non-CLOEXEC parent FDs.
//! - SEC-14 [LOW]: `PtyProcess` tracks `reaped: bool` so `signal()` and `resize()` after
//!   `try_wait()` reaps the child are safe no-ops.

#[cfg(unix)]
use std::fs;
#[cfg(unix)]
use std::io::Write;
#[cfg(unix)]
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
#[cfg(unix)]
use std::os::unix::net::UnixStream;
#[cfg(unix)]
use std::path::PathBuf;
#[cfg(unix)]
use std::process::{Command, Stdio};
#[cfg(unix)]
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
#[cfg(unix)]
use std::sync::Arc;
#[cfg(unix)]
use std::thread;
#[cfg(unix)]
use std::time::{Duration, Instant};

#[cfg(unix)]
use zeroize::Zeroizing;

#[cfg(unix)]
use mote::crypto::IdentityKey;
#[cfg(unix)]
use mote::daemon::{
    cp_part_path, run_cp_download_resume, run_cp_upload_resume, run_daemon_with_options,
    DaemonConfig, DaemonOptions,
};
#[cfg(unix)]
use mote::mote2_crypto::{
    CIPHER_SUITE_MLKEM768_X25519_ED25519, PROTO_V2, SH2_SIGN_IN_LEN,
};
#[cfg(unix)]
use mote::mote2_runtime::run_noninteractive_exec;
#[cfg(unix)]
use mote::openssh_compat::{format_openssh_ed25519_private_key, format_openssh_ed25519_pub};
use mote::privsep::validate_root_exec_target;
#[cfg(unix)]
use mote::privsep::{
    decode_privsep_bootstrap, encode_privsep_bootstrap, spawn_privsep_broker_with_audit,
    ExecBrokerClient, DOMAIN_AUDIT_ENTRY, DOMAIN_SERVER_HELLO2,
};
use mote::pty_sys::is_user_denied_err;
#[cfg(unix)]
use mote::pty_sys::{resolve_default_shell, PtyProcess};
#[cfg(unix)]
use mote::v03_ops::{
    execute_authorized_keys_command, verify_audit_jsonl, AuthCmdConfig, PersistentAuditLog,
};
#[cfg(unix)]
use mote::varint::hex_encode;

#[cfg(unix)]
static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

#[cfg(unix)]
fn unique_tmp_dir(tag: &str) -> PathBuf {
    let n = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let p = std::env::temp_dir().join(format!(
        "mote_sec_a_{tag}_{}_{}",
        std::process::id(),
        n
    ));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).expect("create temp dir");
    p
}

#[cfg(unix)]
fn free_tcp_addr() -> SocketAddr {
    TcpListener::bind("127.0.0.1:0")
        .expect("bind tcp 0")
        .local_addr()
        .expect("tcp local_addr")
}

#[cfg(unix)]
fn free_udp_addr() -> SocketAddr {
    UdpSocket::bind("127.0.0.1:0")
        .expect("bind udp 0")
        .local_addr()
        .expect("udp local_addr")
}

#[cfg(unix)]
fn wait_tcp_ready(addr: SocketAddr) {
    let dl = Instant::now() + Duration::from_secs(8);
    while Instant::now() < dl {
        if TcpStream::connect_timeout(&addr, Duration::from_millis(100)).is_ok() {
            return;
        }
        thread::sleep(Duration::from_millis(20));
    }
    panic!("daemon TCP listener at {addr} did not become ready in time");
}

#[cfg(unix)]
fn sample_sh2_payload(srv_pub: &[u8; 32]) -> Vec<u8> {
    let mut payload = vec![0u8; SH2_SIGN_IN_LEN];
    payload[..8].copy_from_slice(b"MOTE2-SH");
    payload[40] = PROTO_V2;
    payload[41] = CIPHER_SUITE_MLKEM768_X25519_ED25519;
    payload[50..82].copy_from_slice(srv_pub);
    payload
}

// ============================================================================
// 1. SEC-1 [CRITICAL] — Root Exec Target Fail-Closed Guard
// ============================================================================

#[test]
fn sec1_validate_root_exec_target_matrix() {
    let err = validate_root_exec_target(0, None, false)
        .expect_err("root without target_user and without --allow-root-users must fail closed");
    assert_eq!(
        err,
        "root daemon requires explicit non-root target user (user=<account>) or --allow-root-users"
    );
    assert!(
        is_user_denied_err(err),
        "SEC-1 error must classify as user_denied for audit logging"
    );

    assert!(
        validate_root_exec_target(0, Some("alice"), false).is_ok(),
        "root with explicit non-root target_user must succeed"
    );
    assert!(
        validate_root_exec_target(0, None, true).is_ok(),
        "root with --allow-root-users must succeed"
    );
    assert!(
        validate_root_exec_target(1000, None, false).is_ok(),
        "non-root daemon with target_user=None must succeed with zero regression"
    );
    assert!(
        validate_root_exec_target(65534, Some("nobody"), false).is_ok(),
        "non-root daemon with explicit target_user must succeed"
    );
}

// ============================================================================
// 2. SEC-8 [HIGH] — Unix 0700/0600 Socket Broker, MPB3, Pre-Slot Auth & MAK1 Isolation
// ============================================================================

#[cfg(unix)]
#[test]
fn sec8_unix_broker_perms_preauth_anti_starvation_and_mak1_isolation() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    let dir = unique_tmp_dir("sec8");
    let srv_seed = [0x31u8; 32];
    let srv_id = IdentityKey::from_seed(srv_seed);
    let srv_pub = srv_id.public;
    let cli_pub = IdentityKey::from_seed([0x32u8; 32]).public;

    // Create a valid fast `--authorized-keys-command` helper script (0700, regular file)
    let fast_cmd = dir.join("auth_fast.sh");
    fs::write(
        &fast_cmd,
        format!("#!/bin/sh\necho '{}'\n", format_openssh_ed25519_pub(&cli_pub, "fast")),
    )
    .unwrap();
    fs::set_permissions(&fast_cmd, fs::Permissions::from_mode(0o700)).unwrap();

    let stop = Arc::new(AtomicBool::new(false));
    let (broker, bh) = spawn_privsep_broker_with_audit(
        stop.clone(),
        resolve_default_shell(),
        false,
        Some(IdentityKey::from_seed(srv_seed)),
        None,
        Some(AuthCmdConfig {
            command: fast_cmd.clone(),
            user: None,
        }),
        None,
        None,
    )
    .expect("spawn Unix Monitor broker");

    // 2a. Verify Unix socket lives in a 0700 directory with socket mode 0600 (NOT 127.0.0.1 TCP!)
    let sock_path = broker
        .unix_socket_path()
        .expect("Unix Monitor broker MUST expose a private Unix domain socket path");
    let parent_dir = sock_path.parent().expect("socket parent dir").to_path_buf();
    let dmeta = fs::symlink_metadata(&parent_dir).expect("stat broker parent dir");
    let smeta = fs::symlink_metadata(&sock_path).expect("stat broker socket");
    assert!(dmeta.is_dir() && !dmeta.file_type().is_symlink());
    assert_eq!(
        dmeta.mode() & 0o777,
        0o700,
        "Monitor broker temp dir must be mode 0700"
    );
    assert_eq!(
        smeta.mode() & 0o777,
        0o600,
        "Monitor broker socket must be mode 0600"
    );
    assert_eq!(dmeta.uid(), unsafe { libc::geteuid() });
    assert_eq!(smeta.uid(), unsafe { libc::geteuid() });
    assert!(
        TcpStream::connect_timeout(&broker.addr, Duration::from_millis(150)).is_err(),
        "Unix Monitor broker must NOT listen on TCP 127.0.0.1"
    );

    // 2b. Verify MPB3 encode/decode round-trip + MPB1/MPB2 backward compatibility
    let mpb3 = encode_privsep_bootstrap(&broker).expect("encode MPB3");
    assert_eq!(&mpb3[..4], b"MPB3");
    assert!(!mpb3.windows(32).any(|w| w == srv_seed));
    let dec3 = decode_privsep_bootstrap(&mpb3).expect("decode MPB3");
    assert_eq!(dec3.unix_socket_path(), Some(sock_path.clone()));
    assert_eq!(dec3.host_public_key(), Some(srv_pub));
    assert_eq!(*dec3.token, *broker.token);

    let tcp_only = ExecBrokerClient {
        addr: "127.0.0.1:45678".parse().unwrap(),
        token: Zeroizing::new([0x55; 32]),
    };
    let mpb1 = encode_privsep_bootstrap(&tcp_only).expect("encode MPB1 KAT");
    assert_eq!(mpb1.len(), 43);
    assert_eq!(&mpb1[..4], b"MPB1");
    let dec1 = decode_privsep_bootstrap(&mpb1).expect("decode MPB1 KAT");
    assert_eq!(dec1.addr, tcp_only.addr);
    assert_eq!(dec1.unix_socket_path(), None);

    // 2c. Unauthenticated anti-starvation test: open 40 unauthenticated connections
    //     (20 slowloris holding partial `MHS1` magic + 20 sending bad tokens), then IMMEDIATELY
    //     issue valid MHS1, MPS2, and MAK1 calls while the 40 connections are held open!
    let mut held_unauth = Vec::with_capacity(40);
    for i in 0..40 {
        let mut s = UnixStream::connect(&sock_path).expect("connect unauth socket");
        if i < 20 {
            // Partial header targeting MHS1 / MPS2 / MAK1 without token
            let magic = match i % 3 {
                0 => b"MHS1",
                1 => b"MPS2",
                _ => b"MAK1",
            };
            let _ = s.write_all(magic);
            let _ = s.flush();
        } else {
            // Bad bearer token
            let _ = s.write_all(b"MHS1");
            let _ = s.write_all(&[0xEE; 32]);
            let _ = s.flush();
        }
        held_unauth.push(s);
    }

    // Valid MHS1 MUST succeed immediately with ZERO starvation!
    let sh2 = sample_sh2_payload(&srv_pub);
    let sig = broker
        .sign_host_message(DOMAIN_SERVER_HELLO2, &sh2)
        .expect("valid MHS1 must not be starved by 40 unauthenticated connections");
    assert_eq!(sig, srv_id.sign(&sh2));

    // Valid MPS2 streaming exec MUST succeed immediately with ZERO starvation!
    let mut stream = broker
        .spawn_exec_stream("printf SEC8_MPS2_OK", false)
        .expect("valid MPS2 must not be starved by 40 unauthenticated connections");
    stream.send_stdin_eof();
    let mut out = Vec::new();
    let mut buf = [0u8; 512];
    let dl = Instant::now() + Duration::from_secs(5);
    while Instant::now() < dl {
        if let Ok(n) = stream.read_stdout_nonblocking(&mut buf) {
            if n > 0 {
                out.extend_from_slice(&buf[..n]);
            }
        }
        if stream.try_wait().is_some() {
            while let Ok(n) = stream.read_stdout_nonblocking(&mut buf) {
                if n == 0 {
                    break;
                }
                out.extend_from_slice(&buf[..n]);
            }
            break;
        }
        thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(out, b"SEC8_MPS2_OK");

    // Valid MAK1 MUST succeed immediately with ZERO starvation!
    let mak_out = broker
        .run_authorized_keys_command(&cli_pub)
        .expect("valid MAK1 must not be starved by 40 unauthenticated connections");
    assert!(
        String::from_utf8_lossy(&mak_out).contains("ssh-ed25519"),
        "expected ssh-ed25519 key from MAK1"
    );

    drop(held_unauth);
    stop.store(true, Ordering::Relaxed);
    let _ = bh.join();

    // RAII Drop cleanup check: socket and 0700 directory must be removed after Monitor exits!
    assert!(!sock_path.exists(), "Unix broker socket must be cleaned up on Drop");
    assert!(!parent_dir.exists(), "0700 broker temp dir must be cleaned up on Drop");

    // 2d. MAK1 slot isolation from `exec_active`: saturate all 16 MAK1 slots with a slow script
    //     and prove BOTH that the 17th MAK1 hits the isolated cap AND that MPS1/MPS2 exec still
    //     succeeds immediately!
    let slow_cmd = dir.join("auth_slow.sh");
    fs::write(
        &slow_cmd,
        format!(
            "#!/bin/sh\nsleep 0.6\necho '{}'\n",
            format_openssh_ed25519_pub(&cli_pub, "slow")
        ),
    )
    .unwrap();
    fs::set_permissions(&slow_cmd, fs::Permissions::from_mode(0o700)).unwrap();

    let stop2 = Arc::new(AtomicBool::new(false));
    let (slow_brk, bh2) = spawn_privsep_broker_with_audit(
        stop2.clone(),
        resolve_default_shell(),
        false,
        Some(IdentityKey::from_seed(srv_seed)),
        None,
        Some(AuthCmdConfig {
            command: slow_cmd,
            user: None,
        }),
        None,
        None,
    )
    .expect("spawn slow-MAK1 broker");

    let mut mak_threads = Vec::with_capacity(16);
    for _ in 0..16 {
        let b = slow_brk.clone();
        mak_threads.push(thread::spawn(move || b.run_authorized_keys_command(&cli_pub)));
    }
    // Wait briefly so all 16 MAK1 calls occupy the 16 isolated `auth_cmd_active` slots
    thread::sleep(Duration::from_millis(150));

    // 17th MAK1 MUST hit the 16-slot MAK1 cap
    let cap_err = slow_brk
        .run_authorized_keys_command(&cli_pub)
        .expect_err("17th concurrent MAK1 must hit isolated 16-slot MAK1 limit");
    assert!(
        cap_err.contains("auth-cmd broker concurrency limit"),
        "expected auth-cmd concurrency limit error, got: {cap_err}"
    );

    // Meanwhile, MPS1 exec MUST succeed immediately (0/32 exec_active slots used by MAK1!)
    let (rc, ex_out, _ex_err) = slow_brk
        .run_exec("printf EXEC_NOT_STARVED_BY_MAK1", false, &[])
        .expect("MPS1 exec must NOT be starved when all 16 MAK1 slots are saturated");
    assert_eq!(rc, 0);
    assert_eq!(ex_out, b"EXEC_NOT_STARVED_BY_MAK1");

    for th in mak_threads {
        assert!(th.join().unwrap().is_ok());
    }
    stop2.store(true, Ordering::Relaxed);
    let _ = bh2.join();
    let _ = fs::remove_dir_all(&dir);
}

// ============================================================================
// 3. SEC-9 [MEDIUM] — Reject Insecure Mode (0666) & Hardlinked `.mote-part`
// ============================================================================

#[cfg(unix)]
#[test]
fn sec9_reject_world_writable_and_hardlinked_part_file_direct_and_mpc1() {
    use std::os::unix::fs::PermissionsExt;

    let cur_user = mote::pty_sys::current_os_username().expect("current OS username");
    let dir = unique_tmp_dir("sec9");
    let srv_seed = [0x41u8; 32];
    let cli_seed = [0x42u8; 32];
    let srv_id = IdentityKey::from_seed(srv_seed);
    let cli_id = IdentityKey::from_seed(cli_seed);
    let srv_pub = srv_id.public;

    let host_key = dir.join("host.key");
    let cli_key = dir.join("cli.pem");
    let auth_file = dir.join("authorized_keys");
    fs::write(&host_key, hex_encode(&srv_seed)).unwrap();
    fs::write(
        &cli_key,
        format_openssh_ed25519_private_key(&cli_seed, &cli_id.public, "sec9@mote"),
    )
    .unwrap();
    fs::write(
        &auth_file,
        format!("user={cur_user} {}\n", format_openssh_ed25519_pub(&cli_id.public, "sec9")),
    )
    .unwrap();

    let payload = vec![0x5Au8; 65_536];
    let src_file = dir.join("src.bin");
    fs::write(&src_file, &payload).unwrap();

    // 3a. Direct daemon (non-privsep) upload & download `--resume`
    let direct_tcp = free_tcp_addr();
    let d_stop = Arc::new(AtomicBool::new(false));
    let d_stop_c = d_stop.clone();
    let d_h = thread::spawn(move || {
        let _ = run_daemon_with_options(
            DaemonConfig {
                udp_bind: None,
                tcp_bind: Some(direct_tcp),
                server_id_seed: Zeroizing::new(srv_seed),
                authorized_clients: vec![cli_id.public],
                trusted_cas: Vec::new(),
                shell: resolve_default_shell(),
                stop: d_stop_c,
            },
            DaemonOptions::default(),
        );
    });
    wait_tcp_ready(direct_tcp);
    let direct_target = direct_tcp.to_string();
    let cli_key_s = cli_key.to_str().unwrap();

    // Pre-create 0o666 `.mote-part` for direct upload resume -> MUST fail closed!
    let direct_dst = dir.join("direct_up_0666.bin");
    let direct_part = cp_part_path(&direct_dst);
    let sentinel = &payload[..16_384];
    fs::write(&direct_part, sentinel).unwrap();
    fs::set_permissions(&direct_part, fs::Permissions::from_mode(0o666)).unwrap();

    let err_up = run_cp_upload_resume(
        src_file.to_str().unwrap(),
        &direct_target,
        direct_dst.to_str().unwrap(),
        cli_key_s,
        srv_pub,
    )
    .expect_err("direct upload --resume MUST reject mode 0666 .mote-part fail-closed");
    assert!(
        !err_up.is_empty(),
        "expected failure on 0666 .mote-part upload resume"
    );
    assert!(
        !direct_dst.exists(),
        "0666 .mote-part upload resume must NOT rename or create destination"
    );
    assert_eq!(
        fs::read(&direct_part).unwrap(),
        sentinel,
        "0666 .mote-part must NOT be overwritten"
    );

    // Pre-create hardlinked (`nlink == 2`) 0o600 `.mote-part` -> MUST fail closed!
    let hl_dst = dir.join("direct_up_hardlink.bin");
    let hl_part = cp_part_path(&hl_dst);
    let hl_alias = dir.join("hardlink_alias.bin");
    fs::write(&hl_part, sentinel).unwrap();
    fs::set_permissions(&hl_part, fs::Permissions::from_mode(0o600)).unwrap();
    fs::hard_link(&hl_part, &hl_alias).unwrap();

    assert!(
        run_cp_upload_resume(
            src_file.to_str().unwrap(),
            &direct_target,
            hl_dst.to_str().unwrap(),
            cli_key_s,
            srv_pub,
        )
        .is_err(),
        "hardlinked (nlink=2) .mote-part MUST fail closed"
    );
    assert!(!hl_dst.exists());
    assert_eq!(fs::read(&hl_part).unwrap(), sentinel);

    // Pre-create 0o666 `.mote-part` for direct download resume -> MUST fail closed!
    let dl_dst = dir.join("direct_dl_0666.bin");
    let dl_part = cp_part_path(&dl_dst);
    fs::write(&dl_part, sentinel).unwrap();
    fs::set_permissions(&dl_part, fs::Permissions::from_mode(0o666)).unwrap();

    let err_dl = run_cp_download_resume(
        &direct_target,
        src_file.to_str().unwrap(),
        dl_dst.to_str().unwrap(),
        cli_key_s,
        srv_pub,
    )
    .expect_err("download --resume MUST reject mode 0666 local .mote-part fail-closed");
    assert!(
        err_dl.contains("0600") || err_dl.contains("permissive"),
        "expected 0600 permission error, got: {err_dl}"
    );
    assert!(!dl_dst.exists());
    assert_eq!(fs::read(&dl_part).unwrap(), sentinel);

    d_stop.store(true, Ordering::Relaxed);
    let _ = d_h.join();

    // 3b. `--privsep` `MPC1` upload `--resume` with mode 0o666 `.mote-part` -> MUST fail closed!
    let bin = env!("CARGO_BIN_EXE_mote");
    let ps_tcp = free_tcp_addr();
    let mut daemon = Command::new(bin)
        .args([
            "daemon",
            "--privsep",
            "--no-udp",
            "--tcp",
            &ps_tcp.to_string(),
            "--host-key",
            host_key.to_str().unwrap(),
            "--auth",
            auth_file.to_str().unwrap(),
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn --privsep daemon");
    wait_tcp_ready(ps_tcp);

    let mpc_dst = dir.join("mpc1_up_0666.bin");
    let mpc_part = cp_part_path(&mpc_dst);
    fs::write(&mpc_part, sentinel).unwrap();
    fs::set_permissions(&mpc_part, fs::Permissions::from_mode(0o666)).unwrap();

    assert!(
        run_cp_upload_resume(
            src_file.to_str().unwrap(),
            &ps_tcp.to_string(),
            mpc_dst.to_str().unwrap(),
            cli_key_s,
            srv_pub,
        )
        .is_err(),
        "MPC1 upload --resume MUST reject mode 0666 .mote-part fail-closed"
    );
    assert!(!mpc_dst.exists(), "MPC1 must NOT rename 0666 .mote-part");
    assert_eq!(
        fs::read(&mpc_part).unwrap(),
        sentinel,
        "MPC1 must NOT overwrite 0666 .mote-part"
    );

    let _ = daemon.kill();
    let _ = daemon.wait();
    let _ = fs::remove_dir_all(&dir);
}

// ============================================================================
// 4. SEC-10 [MEDIUM] — Monitor-Owned `MAU1` Audit Log; Raw `MHS1` Audit Signing Disabled
// ============================================================================

#[cfg(unix)]
#[test]
fn sec10_monitor_owned_mau1_audit_and_disabled_raw_mhs1_audit_signing() {
    let dir = unique_tmp_dir("sec10");
    let srv_seed = [0x51u8; 32];
    let cli_seed = [0x52u8; 32];
    let srv_pub = IdentityKey::from_seed(srv_seed).public;
    let cli_pub = IdentityKey::from_seed(cli_seed).public;
    let srv_pub_hex = hex_encode(&srv_pub);

    let host_key = dir.join("host.key");
    let cli_key = dir.join("cli.pem");
    let auth_file = dir.join("authorized_keys");
    let audit_direct = dir.join("monitor_audit_direct.jsonl");
    let audit_e2e = dir.join("monitor_audit_e2e.jsonl");

    fs::write(&host_key, hex_encode(&srv_seed)).unwrap();
    fs::write(
        &cli_key,
        format_openssh_ed25519_private_key(&cli_seed, &cli_pub, "sec10@mote"),
    )
    .unwrap();
    fs::write(
        &auth_file,
        format!("{}\n", format_openssh_ed25519_pub(&cli_pub, "sec10")),
    )
    .unwrap();

    // 4a. Direct broker check: MHS1 DOMAIN_AUDIT_ENTRY rejected fail-closed; MAU1 succeeds!
    let stop = Arc::new(AtomicBool::new(false));
    let mon_log = Arc::new(
        PersistentAuditLog::open_verified(&audit_direct, &srv_pub).expect("open monitor audit"),
    );
    let (broker, bh) = spawn_privsep_broker_with_audit(
        stop.clone(),
        resolve_default_shell(),
        false,
        Some(IdentityKey::from_seed(srv_seed)),
        None,
        None,
        Some(mon_log),
        None,
    )
    .expect("spawn Monitor broker with audit log");

    let raw_err = broker
        .sign_host_message(DOMAIN_AUDIT_ENTRY, &[0x99u8; 32])
        .expect_err("raw MHS1 DOMAIN_AUDIT_ENTRY must be disabled");
    assert!(
        raw_err.contains("raw audit digest signing disabled; use MAU1 structured audit append"),
        "expected SEC-10 rejection message, got: {raw_err}"
    );

    broker
        .append_audit_event(1_700_000_100, 1, "sec10_actor", "exec", "uname -s")
        .expect("MAU1 structured append #1");
    broker
        .append_audit_event(1_700_000_101, 2, "sec10_actor", "exec_denied", "id")
        .expect("MAU1 structured append #2");

    // Bad token on MAU1 rejected fail-closed
    let mut bad_brk = broker.clone();
    bad_brk.token = Zeroizing::new([0xBB; 32]);
    assert!(
        bad_brk
            .append_audit_event(1_700_000_102, 3, "evil", "exec", "forged")
            .is_err(),
        "MAU1 must reject bad bearer token"
    );

    stop.store(true, Ordering::Relaxed);
    let _ = bh.join();

    let direct_txt = fs::read_to_string(&audit_direct).expect("read direct MAU1 audit");
    assert_eq!(
        verify_audit_jsonl(&direct_txt, &srv_pub).expect("verify MAU1 audit log"),
        2
    );
    assert!(!direct_txt.contains("forged"));

    // 4b. Full two-process `mote daemon --privsep --audit-log <path>`:
    //     Verify worker cmdline NEVER contains `--audit-log` or the audit path, yet Monitor writes
    //     all events via MAU1 and `mote audit verify` passes 100%!
    let bin = env!("CARGO_BIN_EXE_mote");
    let tcp_addr = free_tcp_addr();
    let udp_addr = free_udp_addr();

    let mut daemon = Command::new(bin)
        .args([
            "daemon",
            "--privsep",
            "--host-key",
            host_key.to_str().unwrap(),
            "--auth",
            auth_file.to_str().unwrap(),
            "--listen-udp",
            &udp_addr.to_string(),
            "--listen-tcp",
            &tcp_addr.to_string(),
            "--audit-log",
            audit_e2e.to_str().unwrap(),
            "--shell",
            "/bin/sh",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn --privsep daemon");
    wait_tcp_ready(tcp_addr);

    #[cfg(target_os = "linux")]
    {
        let monitor_pid = daemon.id();
        let children_path = format!("/proc/{monitor_pid}/task/{monitor_pid}/children");
        if let Ok(children) = fs::read_to_string(&children_path) {
            let mut found_worker = false;
            for pid_s in children.split_whitespace() {
                if let Ok(cmdline) = fs::read(format!("/proc/{pid_s}/cmdline")) {
                    let cmd_str = String::from_utf8_lossy(&cmdline);
                    if cmd_str.contains("_privsep-worker") {
                        found_worker = true;
                        assert!(
                            !cmd_str.contains("--audit-log")
                                && !cmd_str.contains("monitor_audit_e2e.jsonl"),
                            "privsep worker cmdline must NOT contain --audit-log or path: {cmd_str:?}"
                        );
                    }
                }
            }
            assert!(
                found_worker,
                "expected _privsep-worker child under monitor pid {monitor_pid}"
            );
        }
    }

    let ex = Command::new(bin)
        .args([
            "-i",
            cli_key.to_str().unwrap(),
            "--server-pub",
            &srv_pub_hex,
            &tcp_addr.to_string(),
            "--",
            "printf SEC10_MAU1_OK",
        ])
        .output()
        .expect("exec against --privsep daemon");
    assert!(ex.status.success(), "exec failed: {:?}", ex);
    assert_eq!(String::from_utf8_lossy(&ex.stdout), "SEC10_MAU1_OK");

    let _ = daemon.kill();
    let _ = daemon.wait();

    let av = Command::new(bin)
        .args([
            "audit",
            "verify",
            audit_e2e.to_str().unwrap(),
            "--server-pub",
            &srv_pub_hex,
        ])
        .output()
        .expect("run mote audit verify");
    assert!(
        av.status.success(),
        "mote audit verify failed on Monitor MAU1 audit log: stdout={} stderr={}",
        String::from_utf8_lossy(&av.stdout),
        String::from_utf8_lossy(&av.stderr)
    );
    let e2e_txt = fs::read_to_string(&audit_e2e).expect("read e2e audit");
    assert!(e2e_txt.contains("\"event\":\"exec\""));
    assert!(e2e_txt.contains("SEC10_MAU1_OK"));

    let _ = fs::remove_dir_all(&dir);
}

// ============================================================================
// 5. SEC-11 [MEDIUM] — Post-`fork()` FD Sweep Prevents Inheriting Extra Non-CLOEXEC FDs
// ============================================================================

#[cfg(unix)]
#[test]
fn sec11_forked_children_do_not_inherit_extra_non_cloexec_fd() {
    use std::os::unix::fs::PermissionsExt;

    // Open a raw non-CLOEXEC test pipe FD in the parent process.
    let mut raw_fds = [-1 as libc::c_int; 2];
    assert_eq!(unsafe { libc::pipe(raw_fds.as_mut_ptr()) }, 0);
    let test_fd = raw_fds[0];
    assert!(test_fd >= 3, "expected test_fd >= 3, got {test_fd}");
    // Explicitly CLEAR FD_CLOEXEC so ONLY `close_fds_except` can stop child inheritance!
    unsafe {
        let fl = libc::fcntl(test_fd, libc::F_GETFD);
        assert!(fl >= 0);
        assert_eq!(libc::fcntl(test_fd, libc::F_SETFD, fl & !libc::FD_CLOEXEC), 0);
    }

    struct RawFdGuard(libc::c_int, libc::c_int);
    impl Drop for RawFdGuard {
        fn drop(&mut self) {
            unsafe {
                libc::close(self.0);
                libc::close(self.1);
            }
        }
    }
    let _guard = RawFdGuard(raw_fds[0], raw_fds[1]);

    // Helper shell snippet: tries to dup `test_fd` (returns CLOSED if EBADF, LEAKED if inherited)
    let check_cmd = format!(
        "if (exec 9<&{test_fd}) 2>/dev/null; then echo LEAKED; else echo CLOSED; fi"
    );

    // 5a. `run_noninteractive_exec` (`mote2_runtime.rs`)
    let (rc, out, _err) =
        run_noninteractive_exec(&check_cmd, false).expect("run_noninteractive_exec");
    assert_eq!(rc, 0);
    assert_eq!(
        String::from_utf8_lossy(&out).trim(),
        "CLOSED",
        "run_noninteractive_exec leaked non-CLOEXEC fd {test_fd}"
    );

    // 5b. `PtyProcess::spawn` (`pty_sys.rs`)
    let mut pty = PtyProcess::spawn("/bin/sh", &["-c", &check_cmd], 24, 80)
        .expect("PtyProcess::spawn");
    let mut pty_out = Vec::new();
    let mut pbuf = [0u8; 256];
    let dl = Instant::now() + Duration::from_secs(5);
    while Instant::now() < dl {
        if let Ok(n) = pty.read_nonblocking(&mut pbuf) {
            if n > 0 {
                pty_out.extend_from_slice(&pbuf[..n]);
            }
        }
        if pty.try_wait().is_some() {
            for _ in 0..8 {
                if let Ok(n) = pty.read_nonblocking(&mut pbuf) {
                    if n > 0 {
                        pty_out.extend_from_slice(&pbuf[..n]);
                        continue;
                    }
                }
                break;
            }
            break;
        }
        thread::sleep(Duration::from_millis(10));
    }
    let pty_txt = String::from_utf8_lossy(&pty_out);
    assert!(
        pty_txt.contains("CLOSED") && !pty_txt.contains("LEAKED"),
        "PtyProcess::spawn leaked non-CLOEXEC fd {test_fd}: {pty_txt:?}"
    );

    // 5c. `execute_authorized_keys_command` (`v03_ops.rs`)
    let dir = unique_tmp_dir("sec11");
    let script = dir.join("check_fd.sh");
    fs::write(&script, format!("#!/bin/sh\n{check_cmd}\n")).unwrap();
    fs::set_permissions(&script, fs::Permissions::from_mode(0o700)).unwrap();
    let auth_out = execute_authorized_keys_command(
        &AuthCmdConfig {
            command: script,
            user: None,
        },
        &[0x11u8; 32],
        false,
    )
    .expect("execute_authorized_keys_command");
    assert_eq!(
        String::from_utf8_lossy(&auth_out).trim(),
        "CLOSED",
        "execute_authorized_keys_command leaked non-CLOEXEC fd {test_fd}"
    );

    let _ = fs::remove_dir_all(&dir);
}

// ============================================================================
// 6. SEC-14 [LOW] — `PtyProcess::signal()` & `resize()` Safe No-Op After Reap
// ============================================================================

#[cfg(unix)]
#[test]
fn sec14_pty_signal_and_resize_after_reap_are_safe_noops() {
    let mut pty = PtyProcess::spawn("/bin/sh", &["-c", "exit 0"], 24, 80)
        .expect("spawn short-lived PtyProcess");

    let dl = Instant::now() + Duration::from_secs(5);
    let mut reaped = None;
    while Instant::now() < dl {
        if let Some(ex) = pty.try_wait() {
            reaped = Some(ex);
            break;
        }
        thread::sleep(Duration::from_millis(10));
    }
    assert!(
        reaped.is_some(),
        "short-lived PtyProcess must exit and be reaped by try_wait()"
    );

    // Calling signal() and resize() after reaping MUST be safe Ok(()) no-ops (never kill reused PID!)
    pty.signal(15)
        .expect("signal(SIGTERM) after reap must be a safe no-op");
    pty.signal(9)
        .expect("signal(SIGKILL) after reap must be a safe no-op");
    pty.signal(2)
        .expect("signal(SIGINT) after reap must be a safe no-op");
    pty.resize(40, 120)
        .expect("resize() after reap must be a safe no-op");
}
