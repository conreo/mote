//! Track 1 E4 Integration & Security Tests: True OpenSSH-Grade Privilege Separation:
//! 1. Monitor-side host-key signing RPC (`MHS1`): strict token, bounds, domain & prefix checks,
//!    plus proof that the `--privsep` worker NEVER opens `--host-key` (works with `chmod 0000` /
//!    deleted / nonexistent key path) while signing UDP + TCP handshakes & `audit.jsonl` via `MHS1`.
//! 2. Unprivileged `--worker-user <user>` CLI & Monitor validation (rejects without `--privsep`,
//!    rejects `root` / UID 0 even with `--allow-root-users`, rejects mismatched non-root users,
//!    and works end-to-end with matching current OS user).
//! 3. Per-user brokered `mote cp` (`MPC1`) under `--privsep`: upload, download, `--resume`
//!    (upload & download + fail-closed prefix mismatch), `-r` recursive dir copy, fail-closed
//!    denial + `"user_denied"` audit log for mismatched `user=` & `user=root`, and `--max-cp-bytes`
//!    enforcement in both Worker and Monitor.

use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
#[cfg(unix)]
use std::net::{SocketAddr, TcpListener, UdpSocket};
#[cfg(unix)]
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
#[cfg(unix)]
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
#[cfg(unix)]
use std::thread;
use std::time::Duration;
#[cfg(unix)]
use std::time::Instant;

#[cfg(unix)]
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use mote::crypto::IdentityKey;
#[cfg(unix)]
use mote::daemon::{
    cp_part_path, run_cp_dir_download, run_cp_dir_upload, run_cp_download, run_cp_download_resume,
    run_cp_upload, run_cp_upload_resume, CP_MODE_UPLOAD,
};
use mote::mote2_crypto::{
    encode_server_hello2, encode_server_hello2_with_signer, CIPHER_SUITE_MLKEM768_X25519_ED25519,
    MLKEM768_CT_LEN, PROTO_V2, SH2_SIGN_IN_LEN,
};
#[cfg(unix)]
use mote::openssh_compat::{
    format_openssh_ed25519_private_key, format_openssh_ed25519_pub,
};
use mote::privsep::{
    decode_privsep_bootstrap, encode_privsep_bootstrap, spawn_exec_broker,
    spawn_privsep_broker_with_audit, spawn_privsep_broker_with_host_key, HostSigner,
    DOMAIN_AUDIT_ENTRY, DOMAIN_SERVER_HELLO2,
};
use mote::pty_sys::resolve_default_shell;
use mote::v03_ops::{verify_audit_jsonl, PersistentAuditLog};
#[cfg(unix)]
use mote::varint::hex_encode;

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn unique_tmp_dir(tag: &str) -> PathBuf {
    let n = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let p = std::env::temp_dir().join(format!(
        "mote_t1_{tag}_{}_{}",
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
fn run_pty_client_cmd(bin: &str, args: &[&str], input: &[u8]) -> (Option<i32>, String, String) {
    let mut child = Command::new(bin)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn pty client");
    let mut sin = child.stdin.take().unwrap();
    let mut sout = child.stdout.take().unwrap();
    let mut serr = child.stderr.take().unwrap();
    let out_h = thread::spawn(move || {
        let mut b = Vec::new();
        let _ = sout.read_to_end(&mut b);
        String::from_utf8_lossy(&b).into_owned()
    });
    let err_h = thread::spawn(move || {
        let mut b = Vec::new();
        let _ = serr.read_to_end(&mut b);
        String::from_utf8_lossy(&b).into_owned()
    });
    thread::sleep(Duration::from_millis(120));
    sin.write_all(input).unwrap();
    sin.flush().unwrap();
    let status = child.wait().expect("wait pty client");
    drop(sin);
    (status.code(), out_h.join().unwrap(), err_h.join().unwrap())
}

// ============================================================================
// 1. Direct `MHS1` Protocol Security & Domain-Separation Tests
// ============================================================================

#[test]
fn mhs1_protocol_security_bounds_domain_and_wire_parity() {
    let srv_seed = [0x42u8; 32];
    let srv_id_local = IdentityKey::from_seed(srv_seed);
    let srv_pub = srv_id_local.public;

    let stop = Arc::new(AtomicBool::new(false));
    let (broker, bh) = spawn_privsep_broker_with_host_key(
        stop.clone(),
        resolve_default_shell(),
        false,
        Some(IdentityKey::from_seed(srv_seed)),
        None,
    )
    .expect("spawn Monitor broker with host key");

    // 1a. Bootstrap pipe (`MPB3` on Unix / `MPB2` on non-Unix) carries ONLY the 32-byte host
    //     public key, NEVER the private seed!
    assert_eq!(broker.host_public_key(), Some(srv_pub));
    let mpb = encode_privsep_bootstrap(&broker).expect("encode bootstrap");
    #[cfg(unix)]
    {
        assert_eq!(&mpb[..4], b"MPB3");
        assert!(broker.unix_socket_path().is_some());
    }
    #[cfg(not(unix))]
    {
        assert_eq!(&mpb[..4], b"MPB2");
        assert_eq!(mpb.len(), 75, "IPv4 MPB2 frame must be 75 bytes");
    }
    assert!(
        !mpb.windows(32).any(|w| w == srv_seed),
        "bootstrap pipe must NEVER contain the host private seed!"
    );
    let dec = decode_privsep_bootstrap(&mpb).expect("decode bootstrap");
    assert_eq!(dec.addr, broker.addr);
    assert_eq!(*dec.token, *broker.token);
    assert_eq!(dec.host_public_key(), Some(srv_pub));
    assert_eq!(dec.unix_socket_path(), broker.unix_socket_path());

    // Helper valid SH2 payload for negative auth/bounds checks
    let mut sample_sh2 = vec![0u8; SH2_SIGN_IN_LEN];
    sample_sh2[..8].copy_from_slice(b"MOTE2-SH");
    sample_sh2[40] = PROTO_V2;
    sample_sh2[41] = CIPHER_SUITE_MLKEM768_X25519_ED25519;
    sample_sh2[50..82].copy_from_slice(&srv_pub);

    // 1b. Bad bearer token rejected fail-closed (no signature returned)
    let mut bad_tok = broker.clone();
    bad_tok.token = Zeroizing::new([0xEE; 32]);
    assert_eq!(bad_tok.host_public_key(), None);
    assert!(
        bad_tok
            .sign_host_message(DOMAIN_SERVER_HELLO2, &sample_sh2)
            .is_err(),
        "MHS1 must reject wrong bearer token"
    );

    // 1c. Oversized message rejected both client-side AND server-side (raw socket bypass check)
    assert!(
        broker
            .sign_host_message(DOMAIN_SERVER_HELLO2, &[0xAB; 2049])
            .is_err(),
        "client must reject >2048-byte MHS1 payload"
    );
    {
        #[cfg(unix)]
        let mut raw = UnixStream::connect(broker.unix_socket_path().expect("unix sock path"))
            .expect("connect unix broker");
        #[cfg(not(unix))]
        let mut raw = TcpStream::connect(broker.addr).expect("connect tcp broker");
        raw.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        raw.write_all(b"MHS1").unwrap();
        raw.write_all(&*broker.token).unwrap();
        raw.write_all(&[DOMAIN_SERVER_HELLO2]).unwrap();
        raw.write_all(&(2049u32).to_le_bytes()).unwrap();
        let _ = raw.write_all(&[0xAB; 2049]);
        let _ = raw.flush();
        let mut status = [0xFFu8; 1];
        let n = raw.read(&mut status).unwrap_or(0);
        assert!(
            n == 0 || status[0] != 0,
            "Monitor must reject raw >2048-byte MHS1 message fail-closed"
        );
    }

    // 1d. Invalid domain codes rejected fail-closed
    for bad_dom in [0u8, 3, 4, 99, 255] {
        assert!(
            broker.sign_host_message(bad_dom, &[0x22; 32]).is_err(),
            "MHS1 must reject invalid domain {bad_dom}"
        );
    }

    // 1e. SEC-10: Raw DOMAIN_AUDIT_ENTRY digest signing is disabled on MHS1 (must use MAU1)
    assert!(broker.sign_host_message(DOMAIN_AUDIT_ENTRY, &[0u8; 31]).is_err());
    assert!(broker.sign_host_message(DOMAIN_AUDIT_ENTRY, &[0u8; 33]).is_err());
    assert!(broker.sign_host_message(DOMAIN_AUDIT_ENTRY, &[]).is_err());
    let audit_hash = [0x5Au8; 32];
    let audit_err = broker
        .sign_host_message(DOMAIN_AUDIT_ENTRY, &audit_hash)
        .expect_err("raw DOMAIN_AUDIT_ENTRY must be disabled on MHS1");
    assert!(
        audit_err.contains("raw audit digest signing disabled; use MAU1 structured audit append"),
        "unexpected DOMAIN_AUDIT_ENTRY error: {audit_err}"
    );

    // 1f. DOMAIN_SERVER_HELLO2 enforces exact prefix (`MOTE2-SH`), exact length (`SH2_SIGN_IN_LEN`),
    //     protocol/suite bytes, AND embedded host pubkey match!
    assert!(
        broker
            .sign_host_message(DOMAIN_SERVER_HELLO2, b"MOTE2-SHshort")
            .is_err(),
        "short MOTE2-SH message must be rejected"
    );
    let mut wrong_prefix = vec![0u8; SH2_SIGN_IN_LEN];
    wrong_prefix[..10].copy_from_slice(b"MOTE2-CERT");
    wrong_prefix[40] = PROTO_V2;
    wrong_prefix[41] = CIPHER_SUITE_MLKEM768_X25519_ED25519;
    wrong_prefix[50..82].copy_from_slice(&srv_pub);
    assert!(
        broker
            .sign_host_message(DOMAIN_SERVER_HELLO2, &wrong_prefix)
            .is_err(),
        "wrong prefix (e.g. MOTE2-CERT oracle attempt) must be rejected"
    );

    let mut wrong_pub = vec![0u8; SH2_SIGN_IN_LEN];
    wrong_pub[..8].copy_from_slice(b"MOTE2-SH");
    wrong_pub[40] = PROTO_V2;
    wrong_pub[41] = CIPHER_SUITE_MLKEM768_X25519_ED25519;
    wrong_pub[50..82].copy_from_slice(&[0x99; 32]);
    assert!(
        broker
            .sign_host_message(DOMAIN_SERVER_HELLO2, &wrong_pub)
            .is_err(),
        "ServerHello2 with mismatched embedded host pubkey must be rejected"
    );

    // 1g. Wire-identical ServerHello2 signature between Local(IdentityKey) and Broker(MHS1)
    let broker_signer = HostSigner::from_broker(srv_pub, broker.clone());
    let ch_bytes = b"sample-client-hello2-transcript";
    let srv_x_pub = [0x33u8; 32];
    let mlkem_ct = [0x44u8; MLKEM768_CT_LEN];
    let srv_nonce = [0x55u8; 16];
    let sh_local = encode_server_hello2(
        &srv_id_local,
        ch_bytes,
        777,
        &srv_x_pub,
        &mlkem_ct,
        &srv_nonce,
        0x3F,
    );
    let sh_broker = encode_server_hello2_with_signer(
        &broker_signer,
        ch_bytes,
        777,
        &srv_x_pub,
        &mlkem_ct,
        &srv_nonce,
        0x3F,
    )
    .expect("encode_server_hello2_with_signer via MHS1");
    assert_eq!(
        sh_local, sh_broker,
        "MHS1 ServerHello2 wire encoding must be 100% byte-identical to local signing"
    );

    // 1h. Monitor-owned PersistentAuditLog via MAU1 passes verify_audit_jsonl
    let dir = unique_tmp_dir("mhs1_audit");
    let audit_path = dir.join("audit.jsonl");
    let stop_aud = Arc::new(AtomicBool::new(false));
    let mon_alog = Arc::new(PersistentAuditLog::open_verified(&audit_path, &srv_pub).expect("open audit"));
    let (aud_broker, aud_bh) = spawn_privsep_broker_with_audit(
        stop_aud.clone(),
        resolve_default_shell(),
        false,
        Some(IdentityKey::from_seed(srv_seed)),
        None,
        None,
        Some(mon_alog),
        None,
    )
    .expect("spawn Monitor broker with audit log");
    let worker_alog = PersistentAuditLog::from_broker(aud_broker);
    worker_alog.record_with_signer(&broker_signer, 1_700_000_001, 10, "tester", "exec", "uname -a");
    worker_alog.record_with_signer(
        &broker_signer,
        1_700_000_002,
        11,
        "tester",
        "bulk_cp",
        "mode=1:/tmp/a",
    );
    drop(worker_alog);
    stop_aud.store(true, Ordering::Relaxed);
    let _ = aud_bh.join();
    let txt = fs::read_to_string(&audit_path).expect("read audit");
    assert_eq!(
        verify_audit_jsonl(&txt, &srv_pub).expect("verify MAU1 Monitor-signed audit log"),
        2
    );

    // 1i. Legacy broker without host key rejects MHS1 fail-closed
    let stop2 = Arc::new(AtomicBool::new(false));
    let (legacy_brk, bh2) = spawn_exec_broker(stop2.clone()).expect("spawn legacy broker");
    assert_eq!(legacy_brk.host_public_key(), None);
    assert!(
        legacy_brk
            .sign_host_message(DOMAIN_SERVER_HELLO2, &sample_sh2)
            .is_err(),
        "broker without host key must reject MHS1 fail-closed"
    );

    stop.store(true, Ordering::Relaxed);
    stop2.store(true, Ordering::Relaxed);
    let _ = bh.join();
    let _ = bh2.join();
    let _ = fs::remove_dir_all(&dir);
}

// ============================================================================
// 2. `--privsep` Worker NEVER Opens `--host-key` (chmod 0000 / deleted / absent)
//    and Signs UDP + TCP Handshakes + Audit Log Exclusively via `MHS1`
// ============================================================================

#[cfg(unix)]
#[test]
fn privsep_worker_never_opens_host_key_and_signs_udp_tcp_audit_via_mhs1() {
    use std::os::unix::fs::PermissionsExt;

    let dir = unique_tmp_dir("no_hostkey_worker");
    let srv_seed = [0x71u8; 32];
    let cli_seed = [0x72u8; 32];
    let srv_pub = IdentityKey::from_seed(srv_seed).public;
    let cli_pub = IdentityKey::from_seed(cli_seed).public;
    let srv_pub_hex = hex_encode(&srv_pub);

    let cli_key = dir.join("cli.pem");
    let auth_file = dir.join("authorized_keys");
    let audit_direct = dir.join("audit_direct.jsonl");
    let unreadable_key = dir.join("host_chmod_0000.key");

    fs::write(
        &cli_key,
        format_openssh_ed25519_private_key(&cli_seed, &cli_pub, "mhs1@mote"),
    )
    .unwrap();
    fs::write(
        &auth_file,
        format!("{}\n", format_openssh_ed25519_pub(&cli_pub, "mhs1")),
    )
    .unwrap();
    // Write WRONG garbage bytes into `host_chmod_0000.key` AND chmod 0000:
    // even if running as root (bypassing 0000), reading this file would fail or derive the wrong key!
    fs::write(&unreadable_key, "NOT_A_VALID_KEY_MUST_NEVER_BE_OPENED").unwrap();
    fs::set_permissions(&unreadable_key, fs::Permissions::from_mode(0o000)).unwrap();

    let bin = env!("CARGO_BIN_EXE_mote");

    // Part A: Launch `_privsep-worker` directly with ONLY `MPB3` (host pubkey + token + unix sock)
    //         on stdin and pass the chmod-0000 garbage `--host-key` file! Monitor owns `audit_direct`.
    let stop = Arc::new(AtomicBool::new(false));
    let direct_alog = Arc::new(
        PersistentAuditLog::open_verified(&audit_direct, &srv_pub).expect("open monitor audit"),
    );
    let (broker, bh) = spawn_privsep_broker_with_audit(
        stop.clone(),
        "/bin/sh".to_owned(),
        false,
        Some(IdentityKey::from_seed(srv_seed)),
        None,
        None,
        Some(direct_alog),
        None,
    )
    .expect("spawn Monitor broker");
    let mpb3 = encode_privsep_bootstrap(&broker).expect("encode MPB3");

    let udp_addr = free_udp_addr();
    let tcp_addr = free_tcp_addr();

    let mut worker = Command::new(bin)
        .args([
            "_privsep-worker",
            "--host-key",
            unreadable_key.to_str().unwrap(),
            "--auth",
            auth_file.to_str().unwrap(),
            "--listen-udp",
            &udp_addr.to_string(),
            "--listen-tcp",
            &tcp_addr.to_string(),
            "--shell",
            "/bin/sh",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn _privsep-worker");

    {
        let mut sin = worker.stdin.take().unwrap();
        sin.write_all(&mpb3).expect("write MPB3 to worker stdin");
        sin.flush().unwrap();
    }
    wait_tcp_ready(tcp_addr);

    // A1. TCP exec signed by Monitor MHS1
    let ex = Command::new(bin)
        .args([
            "-i",
            cli_key.to_str().unwrap(),
            "--server-pub",
            &srv_pub_hex,
            &tcp_addr.to_string(),
            "--",
            "printf MHS1_TCP_EXEC_OK",
        ])
        .output()
        .expect("run TCP exec");
    assert!(ex.status.success(), "TCP exec failed: {:?}", ex);
    assert_eq!(String::from_utf8_lossy(&ex.stdout), "MHS1_TCP_EXEC_OK");

    // A2. UDP interactive PTY signed by Monitor MHS1
    let (udp_code, udp_out, udp_err) = run_pty_client_cmd(
        bin,
        &[
            "-i",
            cli_key.to_str().unwrap(),
            "--server-pub",
            &srv_pub_hex,
            &udp_addr.to_string(),
        ],
        b"printf 'MHS1_UDP_PTY_OK\\n'; exit 17\n",
    );
    assert!(
        udp_out.contains("MHS1_UDP_PTY_OK"),
        "expected MHS1_UDP_PTY_OK, got stdout={udp_out:?} stderr={udp_err:?}"
    );
    assert_eq!(udp_code, Some(17));

    let _ = worker.kill();
    let _ = worker.wait();
    stop.store(true, Ordering::Relaxed);
    let _ = bh.join();

    // A3. `mote audit verify` CLI MUST pass with the exact host public key!
    let av = Command::new(bin)
        .args([
            "audit",
            "verify",
            audit_direct.to_str().unwrap(),
            "--server-pub",
            &srv_pub_hex,
        ])
        .output()
        .expect("run mote audit verify");
    assert!(
        av.status.success(),
        "mote audit verify failed: stdout={} stderr={}",
        String::from_utf8_lossy(&av.stdout),
        String::from_utf8_lossy(&av.stderr)
    );
    let direct_txt = fs::read_to_string(&audit_direct).unwrap();
    assert!(direct_txt.contains("\"event\":\"exec\""));
    assert!(direct_txt.contains("\"event\":\"udp_pty_open\""));

    // Part B: Full two-process `mote daemon --privsep`: once ready, chmod 0000 AND delete the
    //         host key file BEFORE running any client handshakes or audit writes!
    let real_host_key = dir.join("real_host.key");
    let audit_full = dir.join("audit_full.jsonl");
    fs::write(&real_host_key, hex_encode(&srv_seed)).unwrap();
    let udp2 = free_udp_addr();
    let tcp2 = free_tcp_addr();

    let mut daemon = Command::new(bin)
        .args([
            "daemon",
            "--privsep",
            "--host-key",
            real_host_key.to_str().unwrap(),
            "--auth",
            auth_file.to_str().unwrap(),
            "--listen-udp",
            &udp2.to_string(),
            "--listen-tcp",
            &tcp2.to_string(),
            "--audit-log",
            audit_full.to_str().unwrap(),
            "--shell",
            "/bin/sh",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn mote daemon --privsep");
    wait_tcp_ready(tcp2);

    // Strip permissions and unlink host key while daemon is running!
    fs::set_permissions(&real_host_key, fs::Permissions::from_mode(0o000)).unwrap();
    fs::remove_file(&real_host_key).unwrap();

    // On Linux, also verify the `_privsep-worker` child process does NOT even have `--host-key`
    // or the host key file path in `/proc/<worker_pid>/cmdline`!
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
                            !cmd_str.contains("real_host.key") && !cmd_str.contains("--host-key"),
                            "privsep worker cmdline must NOT contain host key path: {cmd_str:?}"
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

    // Verify TCP exec & UDP PTY still handshake & sign audit log cleanly via Monitor MHS1
    let ex2 = Command::new(bin)
        .args([
            "-i",
            cli_key.to_str().unwrap(),
            "--server-pub",
            &srv_pub_hex,
            &tcp2.to_string(),
            "--",
            "printf AFTER_UNLINK_OK",
        ])
        .output()
        .expect("exec after unlink");
    assert!(ex2.status.success(), "exec after unlink failed: {:?}", ex2);
    assert_eq!(String::from_utf8_lossy(&ex2.stdout), "AFTER_UNLINK_OK");

    let (udp2_code, udp2_out, udp2_err) = run_pty_client_cmd(
        bin,
        &[
            "-i",
            cli_key.to_str().unwrap(),
            "--server-pub",
            &srv_pub_hex,
            &udp2.to_string(),
        ],
        b"printf 'UDP_AFTER_UNLINK_OK\\n'; exit 5\n",
    );
    assert!(
        udp2_out.contains("UDP_AFTER_UNLINK_OK"),
        "expected UDP_AFTER_UNLINK_OK, got stdout={udp2_out:?} stderr={udp2_err:?}"
    );
    assert_eq!(udp2_code, Some(5));

    let _ = daemon.kill();
    let _ = daemon.wait();

    let av2 = Command::new(bin)
        .args([
            "audit",
            "verify",
            audit_full.to_str().unwrap(),
            "--server-pub",
            &srv_pub_hex,
        ])
        .output()
        .expect("audit verify full");
    assert!(
        av2.status.success(),
        "audit verify failed: {}",
        String::from_utf8_lossy(&av2.stderr)
    );

    // Restore permission before cleanup
    let _ = fs::set_permissions(&unreadable_key, fs::Permissions::from_mode(0o600));
    let _ = fs::remove_dir_all(&dir);
}

// ============================================================================
// 3. `--worker-user <user>` CLI Validation, Help Documentation & E2E
// ============================================================================

#[cfg(unix)]
#[test]
fn worker_user_validation_help_and_privsep_matching_user_e2e() {
    let cur_user = mote::pty_sys::current_os_username().expect("current OS username");
    let is_root = unsafe { libc::geteuid() } == 0;
    let mismatched_user = if cur_user == "mote_nonexistent_worker" {
        "mote_other_worker"
    } else {
        "mote_nonexistent_worker"
    };

    let bin = env!("CARGO_BIN_EXE_mote");

    // 3a. `mote daemon --help` documents `--worker-user`
    let help = Command::new(bin)
        .args(["daemon", "--help"])
        .output()
        .expect("mote daemon --help");
    assert!(help.status.success());
    let help_txt = String::from_utf8_lossy(&help.stdout);
    assert!(
        help_txt.contains("--worker-user"),
        "mote daemon --help must document --worker-user:\n{help_txt}"
    );

    let dir = unique_tmp_dir("worker_user");
    let srv_seed = [0x81u8; 32];
    let cli_seed = [0x82u8; 32];
    let srv_pub = IdentityKey::from_seed(srv_seed).public;
    let cli_pub = IdentityKey::from_seed(cli_seed).public;
    let srv_pub_hex = hex_encode(&srv_pub);

    let host_key = dir.join("host.key");
    let cli_key = dir.join("cli.pem");
    let auth_file = dir.join("authorized_keys");
    let audit_file = dir.join("audit.jsonl");

    fs::write(&host_key, hex_encode(&srv_seed)).unwrap();
    fs::write(
        &cli_key,
        format_openssh_ed25519_private_key(&cli_seed, &cli_pub, "wu@mote"),
    )
    .unwrap();
    fs::write(
        &auth_file,
        format!("{}\n", format_openssh_ed25519_pub(&cli_pub, "wu")),
    )
    .unwrap();

    // 3b. `--worker-user` rejected without `--privsep`
    let no_privsep = Command::new(bin)
        .args([
            "daemon",
            "--no-udp",
            "--tcp",
            &free_tcp_addr().to_string(),
            "--host-key",
            host_key.to_str().unwrap(),
            "--auth",
            auth_file.to_str().unwrap(),
            "--worker-user",
            &cur_user,
        ])
        .output()
        .expect("run without --privsep");
    assert!(
        !no_privsep.status.success(),
        "--worker-user without --privsep MUST fail closed"
    );
    let err_np = String::from_utf8_lossy(&no_privsep.stderr);
    assert!(
        err_np.contains("--privsep"),
        "expected --privsep requirement error, got: {err_np}"
    );

    // 3c. `--worker-user root` rejected fail-closed EVEN WITH `--allow-root-users`
    let root_rej = Command::new(bin)
        .args([
            "daemon",
            "--privsep",
            "--allow-root-users",
            "--no-udp",
            "--tcp",
            &free_tcp_addr().to_string(),
            "--host-key",
            host_key.to_str().unwrap(),
            "--auth",
            auth_file.to_str().unwrap(),
            "--worker-user",
            "root",
        ])
        .output()
        .expect("run --worker-user root");
    assert!(
        !root_rej.status.success(),
        "--worker-user root MUST fail closed even with --allow-root-users"
    );
    let err_root = String::from_utf8_lossy(&root_rej.stderr);
    assert!(
        err_root.contains("root") || err_root.contains("UID 0"),
        "expected root rejection error, got: {err_root}"
    );

    // 3d. Mismatched non-root user rejected fail-closed
    if !is_root {
        let mismatch_rej = Command::new(bin)
            .args([
                "daemon",
                "--privsep",
                "--no-udp",
                "--tcp",
                &free_tcp_addr().to_string(),
                "--host-key",
                host_key.to_str().unwrap(),
                "--auth",
                auth_file.to_str().unwrap(),
                "--worker-user",
                mismatched_user,
            ])
            .output()
            .expect("run --worker-user mismatched");
        assert!(
            !mismatch_rej.status.success(),
            "--worker-user with mismatched non-root account MUST fail closed"
        );
    }

    // 3e. Matching current user (when non-root) works end-to-end with `--privsep --worker-user`
    if !is_root {
        let tcp_addr = free_tcp_addr();
        let mut daemon = Command::new(bin)
            .args([
                "daemon",
                "--privsep",
                "--worker-user",
                &cur_user,
                "--no-udp",
                "--tcp",
                &tcp_addr.to_string(),
                "--host-key",
                host_key.to_str().unwrap(),
                "--auth",
                auth_file.to_str().unwrap(),
                "--audit-log",
                audit_file.to_str().unwrap(),
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn --privsep --worker-user");
        wait_tcp_ready(tcp_addr);

        let ex = Command::new(bin)
            .args([
                "-i",
                cli_key.to_str().unwrap(),
                "--server-pub",
                &srv_pub_hex,
                &tcp_addr.to_string(),
                "--",
                "printf WORKER_USER_OK",
            ])
            .output()
            .expect("exec against --worker-user daemon");
        assert!(ex.status.success(), "exec failed: {:?}", ex);
        assert_eq!(String::from_utf8_lossy(&ex.stdout), "WORKER_USER_OK");

        let _ = daemon.kill();
        let _ = daemon.wait();

        let txt = fs::read_to_string(&audit_file).expect("read audit log");
        assert!(verify_audit_jsonl(&txt, &srv_pub).unwrap() >= 1);
    }

    let _ = fs::remove_dir_all(&dir);
}

// ============================================================================
// 4. Per-User Brokered `mote cp` (`MPC1`) Under `--privsep`:
//    upload, download, `--resume`, `-r` dir copy, fail-closed user denials,
//    and `--max-cp-bytes` enforcement (both Worker and Monitor sides!)
// ============================================================================

#[cfg(unix)]
#[test]
fn privsep_mpc1_per_user_cp_all_modes_denial_and_quota_e2e() {
    let cur_user = mote::pty_sys::current_os_username().expect("current OS username");
    let is_root = unsafe { libc::geteuid() } == 0;
    let mismatched_user = if cur_user == "mote_cp_other" {
        "mote_cp_alt"
    } else {
        "mote_cp_other"
    };

    let dir = unique_tmp_dir("mpc1_cp");
    let srv_seed = [0x91u8; 32];
    let allow_seed = [0x92u8; 32];
    let deny_seed = [0x93u8; 32];
    let root_seed = [0x94u8; 32];

    let srv_pub = IdentityKey::from_seed(srv_seed).public;
    let allow_pub = IdentityKey::from_seed(allow_seed).public;
    let deny_pub = IdentityKey::from_seed(deny_seed).public;
    let root_pub = IdentityKey::from_seed(root_seed).public;

    let host_key = dir.join("host.key");
    let allow_key = dir.join("allow.pem");
    let deny_key = dir.join("deny.pem");
    let root_key = dir.join("root.pem");
    let auth_file = dir.join("authorized_keys");
    let audit_file = dir.join("audit.jsonl");

    fs::write(&host_key, hex_encode(&srv_seed)).unwrap();
    fs::write(
        &allow_key,
        format_openssh_ed25519_private_key(&allow_seed, &allow_pub, "allow@mote"),
    )
    .unwrap();
    fs::write(
        &deny_key,
        format_openssh_ed25519_private_key(&deny_seed, &deny_pub, "deny@mote"),
    )
    .unwrap();
    fs::write(
        &root_key,
        format_openssh_ed25519_private_key(&root_seed, &root_pub, "root@mote"),
    )
    .unwrap();

    // authorized_keys with per-user `user=` bindings (matching current user + mismatched user).
    // (Note: `user=root` without `--allow-root-users` is rejected both at authorized_keys parse
    //  time AND independently by the Monitor `MPC1` handler — both layers are tested below!)
    let auth_lines = format!(
        "user={cur_user} {}\nuser={mismatched_user} {}\n",
        format_openssh_ed25519_pub(&allow_pub, "allow"),
        format_openssh_ed25519_pub(&deny_pub, "deny"),
    );
    fs::write(&auth_file, auth_lines).unwrap();

    // Verify `user=root` in authorized_keys WITHOUT `--allow-root-users` is rejected fail-closed!
    let root_auth_file = dir.join("authorized_keys_root");
    fs::write(
        &root_auth_file,
        format!("user=root {}\n", format_openssh_ed25519_pub(&root_pub, "root")),
    )
    .unwrap();
    let bin = env!("CARGO_BIN_EXE_mote");
    let root_startup = Command::new(bin)
        .args([
            "daemon",
            "--privsep",
            "--no-udp",
            "--tcp",
            &free_tcp_addr().to_string(),
            "--host-key",
            host_key.to_str().unwrap(),
            "--auth",
            root_auth_file.to_str().unwrap(),
        ])
        .output()
        .expect("spawn daemon with user=root without --allow-root-users");
    assert!(
        !root_startup.status.success(),
        "daemon without --allow-root-users MUST reject user=root in authorized_keys"
    );
    let _ = root_key;

    let tcp_addr = free_tcp_addr();
    let mut daemon = Command::new(bin)
        .args([
            "daemon",
            "--privsep",
            "--no-udp",
            "--tcp",
            &tcp_addr.to_string(),
            "--host-key",
            host_key.to_str().unwrap(),
            "--auth",
            auth_file.to_str().unwrap(),
            "--audit-log",
            audit_file.to_str().unwrap(),
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn --privsep daemon for MPC1");
    wait_tcp_ready(tcp_addr);

    let target = tcp_addr.to_string();
    let allow_k = allow_key.to_str().unwrap();
    let deny_k = deny_key.to_str().unwrap();

    // Deterministic 200 KiB payload (spans multiple 16 KiB MPC1 & ChanData frames)
    let payload: Vec<u8> = (0..204_800u32)
        .map(|i| ((i.wrapping_mul(31).wrapping_add(17)) & 0xFF) as u8)
        .collect();
    let expected_sha: [u8; 32] = Sha256::digest(&payload).into();
    let local_src = dir.join("src.bin");
    fs::write(&local_src, &payload).unwrap();

    // 4a. Upload via MPC1 (`user=<cur_user>`)
    let remote_up = dir.join("remote_up.bin");
    let (up_n, up_sha) = run_cp_upload(
        local_src.to_str().unwrap(),
        &target,
        remote_up.to_str().unwrap(),
        allow_k,
        srv_pub,
    )
    .expect("MPC1 upload");
    assert_eq!(up_n, payload.len() as u64);
    assert_eq!(up_sha, expected_sha);
    assert_eq!(fs::read(&remote_up).unwrap(), payload);

    // 4b. Download via MPC1 (`user=<cur_user>`)
    let local_dn = dir.join("local_dn.bin");
    let (dn_n, dn_sha) = run_cp_download(
        &target,
        remote_up.to_str().unwrap(),
        local_dn.to_str().unwrap(),
        allow_k,
        srv_pub,
    )
    .expect("MPC1 download");
    assert_eq!(dn_n, payload.len() as u64);
    assert_eq!(dn_sha, expected_sha);
    assert_eq!(fs::read(&local_dn).unwrap(), payload);

    // 4c. Resumable upload via MPC1 (`--resume`) + fail-closed prefix mismatch
    let write_part_0600 = |p: &std::path::Path, data: &[u8]| {
        use std::os::unix::fs::PermissionsExt;
        fs::write(p, data).unwrap();
        fs::set_permissions(p, fs::Permissions::from_mode(0o600)).unwrap();
    };
    let remote_res_up = dir.join("remote_resume_up.bin");
    let remote_part = cp_part_path(&remote_res_up);
    write_part_0600(&remote_part, &payload[..65_536]);
    let (res_off, res_total, res_sha) = run_cp_upload_resume(
        local_src.to_str().unwrap(),
        &target,
        remote_res_up.to_str().unwrap(),
        allow_k,
        srv_pub,
    )
    .expect("MPC1 upload --resume");
    assert_eq!(res_off, 65_536);
    assert_eq!(res_total, payload.len() as u64);
    assert_eq!(res_sha, expected_sha);
    assert_eq!(fs::read(&remote_res_up).unwrap(), payload);
    assert!(!remote_part.exists(), ".mote-part must be renamed on commit");

    // Corrupted remote .mote-part must fail closed!
    let remote_bad_up = dir.join("remote_bad_up.bin");
    let mut bad_prefix = payload[..32_768].to_vec();
    bad_prefix[100] ^= 0xFF;
    write_part_0600(&cp_part_path(&remote_bad_up), &bad_prefix);
    assert!(
        run_cp_upload_resume(
            local_src.to_str().unwrap(),
            &target,
            remote_bad_up.to_str().unwrap(),
            allow_k,
            srv_pub,
        )
        .is_err(),
        "corrupted .mote-part prefix must fail closed on MPC1 upload --resume"
    );
    assert!(!remote_bad_up.exists());

    // 4d. Resumable download via MPC1 (`--resume`) + fail-closed prefix mismatch
    let local_res_dn = dir.join("local_resume_dn.bin");
    let local_part = cp_part_path(&local_res_dn);
    write_part_0600(&local_part, &payload[..65_536]);
    let (dn_off, dn_tot, dn_rsha) = run_cp_download_resume(
        &target,
        remote_up.to_str().unwrap(),
        local_res_dn.to_str().unwrap(),
        allow_k,
        srv_pub,
    )
    .expect("MPC1 download --resume");
    assert_eq!(dn_off, 65_536);
    assert_eq!(dn_tot, payload.len() as u64);
    assert_eq!(dn_rsha, expected_sha);
    assert_eq!(fs::read(&local_res_dn).unwrap(), payload);
    assert!(!local_part.exists());

    // Corrupted local .mote-part prefix must fail closed on download --resume!
    let local_bad_dn = dir.join("local_bad_dn.bin");
    write_part_0600(&cp_part_path(&local_bad_dn), &bad_prefix);
    assert!(
        run_cp_download_resume(
            &target,
            remote_up.to_str().unwrap(),
            local_bad_dn.to_str().unwrap(),
            allow_k,
            srv_pub,
        )
        .is_err(),
        "corrupted local prefix must fail closed on MPC1 download --resume"
    );
    assert!(!local_bad_dn.exists());

    // 4e. Recursive directory copy (`-r`) upload & download via MPC1
    let src_dir = dir.join("src_tree");
    fs::create_dir_all(src_dir.join("sub/deep")).unwrap();
    fs::write(src_dir.join("hello.txt"), b"hello mpc1 dir").unwrap();
    fs::write(src_dir.join("sub/deep/blob.bin"), &payload).unwrap();

    let remote_dir = dir.join("remote_tree");
    let (dup_n, dup_sha) = run_cp_dir_upload(
        src_dir.to_str().unwrap(),
        &target,
        remote_dir.to_str().unwrap(),
        allow_k,
        srv_pub,
        &[],
    )
    .expect("MPC1 dir upload");
    assert!(dup_n > payload.len() as u64);
    assert_eq!(fs::read(remote_dir.join("hello.txt")).unwrap(), b"hello mpc1 dir");
    assert_eq!(fs::read(remote_dir.join("sub/deep/blob.bin")).unwrap(), payload);

    let local_dir_back = dir.join("local_tree_back");
    let (ddn_n, ddn_sha) = run_cp_dir_download(
        &target,
        remote_dir.to_str().unwrap(),
        local_dir_back.to_str().unwrap(),
        allow_k,
        srv_pub,
        &[],
    )
    .expect("MPC1 dir download");
    assert_eq!(ddn_n, dup_n);
    assert_eq!(ddn_sha, dup_sha);
    assert_eq!(
        fs::read(local_dir_back.join("sub/deep/blob.bin")).unwrap(),
        payload
    );

    // 4f. Fail-closed denial for `user=<mismatched_user>` (when non-root)
    if !is_root {
        let denied_dst = dir.join("must_not_create_mismatch.bin");
        let err = run_cp_upload(
            local_src.to_str().unwrap(),
            &target,
            denied_dst.to_str().unwrap(),
            deny_k,
            srv_pub,
        )
        .expect_err("mismatched non-root user= cp upload must fail closed");
        assert!(
            err.contains("permission denied") || err.contains("denied"),
            "expected permission denied, got: {err}"
        );
        assert!(!denied_dst.exists());

        let denied_dn = dir.join("must_not_dl_mismatch.bin");
        assert!(
            run_cp_download(
                &target,
                remote_up.to_str().unwrap(),
                denied_dn.to_str().unwrap(),
                deny_k,
                srv_pub,
            )
            .is_err(),
            "mismatched non-root user= cp download must fail closed"
        );
        assert!(!denied_dn.exists());
    }

    let _ = daemon.kill();
    let _ = daemon.wait();

    // Verify signed tamper-evident audit log recorded both `bulk_cp` and (if non-root) `user_denied` via MHS1
    let audit_txt = fs::read_to_string(&audit_file).expect("read MPC1 audit log");
    let count = verify_audit_jsonl(&audit_txt, &srv_pub).expect("verify MPC1 audit log");
    assert!(count >= 6, "expected >=6 audit entries, got {count}");
    assert!(audit_txt.contains("\"event\":\"bulk_cp\""));
    if !is_root {
        assert!(audit_txt.contains("\"event\":\"user_denied\""));
    }

    // 4g. `--max-cp-bytes 65536` enforcement across `MPC1`
    let tcp_quota = free_tcp_addr();
    let mut daemon_q = Command::new(bin)
        .args([
            "daemon",
            "--privsep",
            "--no-udp",
            "--tcp",
            &tcp_quota.to_string(),
            "--host-key",
            host_key.to_str().unwrap(),
            "--auth",
            auth_file.to_str().unwrap(),
            "--max-cp-bytes",
            "65536",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn --privsep --max-cp-bytes daemon");
    wait_tcp_ready(tcp_quota);
    let q_target = tcp_quota.to_string();

    let small_src = dir.join("small_32k.bin");
    fs::write(&small_src, vec![0x33u8; 32_768]).unwrap();
    let small_remote = dir.join("small_remote.bin");
    run_cp_upload(
        small_src.to_str().unwrap(),
        &q_target,
        small_remote.to_str().unwrap(),
        allow_k,
        srv_pub,
    )
    .expect("32 KiB MPC1 upload within 64 KiB quota must succeed");

    let small_back = dir.join("small_back.bin");
    run_cp_download(
        &q_target,
        small_remote.to_str().unwrap(),
        small_back.to_str().unwrap(),
        allow_k,
        srv_pub,
    )
    .expect("32 KiB MPC1 download within 64 KiB quota must succeed");

    // Oversized upload, download, and -r dir copy MUST fail closed!
    let big_remote = dir.join("big_rejected.bin");
    let up_q_err = run_cp_upload(
        local_src.to_str().unwrap(),
        &q_target,
        big_remote.to_str().unwrap(),
        allow_k,
        srv_pub,
    )
    .expect_err("200 KiB MPC1 upload must exceed 64 KiB quota");
    assert!(
        up_q_err.contains("limit") || up_q_err.contains("max-cp-bytes") || up_q_err.contains("closed"),
        "expected quota error, got: {up_q_err}"
    );
    assert!(!big_remote.exists());

    let big_dn = dir.join("big_dn_rejected.bin");
    let dn_q_err = run_cp_download(
        &q_target,
        remote_up.to_str().unwrap(),
        big_dn.to_str().unwrap(),
        allow_k,
        srv_pub,
    )
    .expect_err("200 KiB MPC1 download must exceed 64 KiB quota");
    assert!(
        dn_q_err.contains("limit") || dn_q_err.contains("max-cp-bytes"),
        "expected quota error on download, got: {dn_q_err}"
    );
    assert!(!big_dn.exists());

    let big_dir_remote = dir.join("big_dir_rejected");
    assert!(
        run_cp_dir_upload(
            src_dir.to_str().unwrap(),
            &q_target,
            big_dir_remote.to_str().unwrap(),
            allow_k,
            srv_pub,
            &[],
        )
        .is_err(),
        "200 KiB MPC1 dir upload must exceed 64 KiB quota"
    );

    let big_dir_dn = dir.join("big_dir_dn_rejected");
    assert!(
        run_cp_dir_download(
            &q_target,
            remote_dir.to_str().unwrap(),
            big_dir_dn.to_str().unwrap(),
            allow_k,
            srv_pub,
            &[],
        )
        .is_err(),
        "200 KiB MPC1 dir download must exceed 64 KiB quota"
    );

    let _ = daemon_q.kill();
    let _ = daemon_q.wait();

    // 4h. Direct raw `MPC1` Monitor-side `user=root` denial, bad-token rejection, AND quota enforcement
    //     (even if a compromised worker sends `target_user = "root"` or `req_max_cp_bytes = u64::MAX`!)
    let b_stop = Arc::new(AtomicBool::new(false));
    let (brk, bh) = spawn_privsep_broker_with_host_key(
        b_stop.clone(),
        resolve_default_shell(),
        false,
        Some(IdentityKey::from_seed(srv_seed)),
        Some(4096),
    )
    .expect("spawn quota broker");

    // Raw MPC1 with `target_user = "root"` when Monitor has `allow_root_users = false` MUST fail closed!
    let brk_sock = brk.unix_socket_path().expect("unix broker sock path");
    {
        let root_dst = dir.join("must_not_create_root_mpc1.bin");
        let path_s = root_dst.to_str().unwrap();
        let mut raw = UnixStream::connect(&brk_sock).unwrap();
        raw.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        raw.write_all(b"MPC1").unwrap();
        raw.write_all(&*brk.token).unwrap();
        raw.write_all(&[4u8]).unwrap();
        raw.write_all(b"root").unwrap();
        raw.write_all(&CP_MODE_UPLOAD.to_le_bytes()).unwrap();
        raw.write_all(&4096u64.to_le_bytes()).unwrap();
        raw.write_all(&(path_s.len() as u16).to_le_bytes()).unwrap();
        raw.write_all(path_s.as_bytes()).unwrap();
        raw.flush().unwrap();

        let mut st = [0xFFu8; 1];
        raw.read_exact(&mut st).expect("read MPC1 root denial status");
        assert_eq!(st[0], 1, "Monitor MPC1 MUST reject target_user=root when allow_root_users=false");
        let mut ehdr = [0u8; 8];
        raw.read_exact(&mut ehdr).unwrap();
        let err_code = u32::from_le_bytes(ehdr[0..4].try_into().unwrap());
        let msg_len = u32::from_le_bytes(ehdr[4..8].try_into().unwrap()) as usize;
        let mut msg_b = vec![0u8; msg_len];
        raw.read_exact(&mut msg_b).unwrap();
        let msg = String::from_utf8_lossy(&msg_b);
        assert_eq!(err_code, 13, "expected CP_ERR_PERMISSION (13), got {err_code}: {msg}");
        assert!(msg.contains("root"), "expected root denial message, got: {msg}");
        assert!(!root_dst.exists());
    }

    // Bad token on raw MPC1 silently drops / fails
    {
        let mut raw = UnixStream::connect(&brk_sock).unwrap();
        raw.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        raw.write_all(b"MPC1").unwrap();
        raw.write_all(&[0xFA; 32]).unwrap();
        raw.write_all(&[cur_user.len() as u8]).unwrap();
        raw.write_all(cur_user.as_bytes()).unwrap();
        let mut st = [0u8; 1];
        assert_eq!(raw.read(&mut st).unwrap_or(0), 0);
    }

    // Valid token claiming `u64::MAX` quota MUST still be capped at Monitor's 4096 bytes!
    {
        let monitor_dst = dir.join("monitor_capped.bin");
        let path_s = monitor_dst.to_str().unwrap();
        let mut raw = UnixStream::connect(&brk_sock).unwrap();
        raw.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        raw.write_all(b"MPC1").unwrap();
        raw.write_all(&*brk.token).unwrap();
        raw.write_all(&[cur_user.len() as u8]).unwrap();
        raw.write_all(cur_user.as_bytes()).unwrap();
        raw.write_all(&CP_MODE_UPLOAD.to_le_bytes()).unwrap();
        raw.write_all(&u64::MAX.to_le_bytes()).unwrap(); // forged unlimited quota!
        raw.write_all(&(path_s.len() as u16).to_le_bytes()).unwrap();
        raw.write_all(path_s.as_bytes()).unwrap();
        raw.flush().unwrap();

        let mut st = [0xFFu8; 1];
        raw.read_exact(&mut st).unwrap();
        assert_eq!(st[0], 0, "MPC1 init should accept valid matching user");

        // Send 8192 bytes (> 4096 Monitor cap)
        let chunk = vec![0x77u8; 8192];
        let mut fhdr = [0u8; 5];
        fhdr[0] = 0x01; // CP_IPC_DATA
        fhdr[1..5].copy_from_slice(&(chunk.len() as u32).to_le_bytes());
        let _ = raw.write_all(&fhdr);
        let _ = raw.write_all(&chunk);
        let _ = raw.flush();

        // Monitor MUST return CP_IPC_ERR (0x81) with CP_ERR_TOO_LARGE (27)!
        let mut rhdr = [0u8; 5];
        raw.read_exact(&mut rhdr).expect("read CP_IPC_ERR header");
        assert_eq!(rhdr[0], 0x81, "expected CP_IPC_ERR tag 0x81");
        let rlen = u32::from_le_bytes(rhdr[1..5].try_into().unwrap()) as usize;
        let mut rpl = vec![0u8; rlen];
        raw.read_exact(&mut rpl).unwrap();
        let err_code = u32::from_le_bytes(rpl[0..4].try_into().unwrap());
        assert_eq!(err_code, 27, "expected CP_ERR_TOO_LARGE (27), got {err_code}");
        assert!(!monitor_dst.exists(), "Monitor-capped file must not exist");
    }

    b_stop.store(true, Ordering::Relaxed);
    let _ = bh.join();
    let _ = fs::remove_dir_all(&dir);
}
