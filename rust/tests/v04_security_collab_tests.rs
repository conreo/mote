//! Mote v0.4 Security & Human ↔ AI Co-Pilot End-to-End Test Suite:
//! 1. Pure-Rust `miniz_oxide` adaptive compression & zip-bomb cap enforcement (zero C code)
//! 2. Multi-process `--privsep` Monitor <-> Worker authenticated `ExecBroker` + bad-token rejection
//! 3. Live kernel sandbox verification (`seccomp-bpf` on Linux, Seatbelt on macOS, Job Object on Windows)
//! 4. Live Human ↔ AI Agent multiplayer `attach --read-only`, `attach --json` (`AgentSync`),
//!    `handoff --to agent|human`, owner write gating, and lazy `BlobStore` `blob fetch`

use std::collections::VecDeque;
use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use mote::collab::{
    new_shared_collab_hub, publish_session_snapshot, run_attach_client, run_handoff_client,
    COLLAB_MODE_AGENT_JSON, COLLAB_MODE_WATCH_TEXT,
};
#[cfg(unix)]
use mote::collab::run_blob_fetch_client;
use mote::crypto::IdentityKey;
use mote::daemon::{run_daemon_with_options, DaemonConfig, DaemonOptions};
use mote::dict::{DictCodec, MAX_DECOMPRESSED_FRAME};
use mote::mote2_crypto::{
    ClientHandshakeV2, HandshakeReassembler, SealV2Flags, CAP_AGENT_STREAM, CAP_ALL_INTERACTIVE,
    CAP_COLLAB_WRITE, CAP_READ_ONLY, HS2_MSG_SERVER_HELLO,
};
use mote::mote2_features::{
    decode_mote2_frame, encode_mote2_frame, encode_tcp_frame, Mote2Frame, TcpFrameBuffer,
    CHAN_KIND_COLLAB_ATTACH, OWNER_AGENT, OWNER_HUMAN,
};
use mote::mote2_runtime::run_mote2_tcp_exec_client_with_options;
use mote::privsep::{
    apply_daemon_seccomp, decode_privsep_bootstrap, encode_privsep_bootstrap, spawn_exec_broker,
    ExecBrokerClient,
};
use mote::pty_sys::default_shell;
use mote::session::ClientSession;
use mote::v03_ops::{issue_cert_to_file, verify_audit_jsonl};
use mote::varint::hex_encode;
#[cfg(unix)]
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

fn next_port() -> u16 {
    static CURSOR: AtomicU16 = AtomicU16::new(0);
    let base = 36_000u16 + ((std::process::id() as u16) % 8_000);
    let off = CURSOR.fetch_add(1, Ordering::Relaxed) % 10_000;
    base.wrapping_add(off)
}

fn free_tcp_addr() -> SocketAddr {
    for _ in 0..512 {
        if let Ok(l) = TcpListener::bind(("127.0.0.1", next_port())) {
            return l.local_addr().unwrap();
        }
    }
    TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap()
}

fn wait_tcp_ready(addr: SocketAddr) {
    for _ in 0..80 {
        if TcpStream::connect_timeout(&addr, Duration::from_millis(50)).is_ok() {
            return;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    panic!("daemon tcp {addr} did not become ready");
}

fn unique_tmp_dir(tag: &str) -> PathBuf {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let base = if cfg!(unix) {
        PathBuf::from("/tmp")
    } else {
        std::env::temp_dir()
    };
    let p = base.join(format!("m4_{tag}_{}_{seq}", std::process::id()));
    let _ = fs::remove_dir_all(&p);
    let _ = fs::create_dir_all(&p);
    p
}

fn raw_pq_tcp_connect(
    addr: SocketAddr,
    cli_id: &IdentityKey,
    srv_pub: [u8; 32],
    caps: u32,
    session_name: &str,
    cert_bytes: &[u8],
) -> (TcpStream, TcpFrameBuffer, mote::mote2_crypto::SessionKeysV2, Vec<u8>) {
    let mut conn = TcpStream::connect(addr).unwrap();
    conn.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    conn.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
    let (hs, ch_frags) = ClientHandshakeV2::start(
        cli_id,
        srv_pub,
        [0x19; 32],
        [0x29; 32],
        [0x39; 32],
        [0x49; 16],
        [0u8; 16],
        caps,
        session_name,
        cert_bytes,
    )
    .unwrap();
    for f in &ch_frags {
        conn.write_all(&encode_tcp_frame(f).unwrap()).unwrap();
    }
    let mut tb = TcpFrameBuffer::new();
    let mut reasm = HandshakeReassembler::new();
    let mut rx = [0u8; 4096];
    let sh_body = loop {
        let n = conn.read(&mut rx).unwrap();
        assert!(n > 0, "EOF during handshake");
        let mut found = None;
        for p in tb.push_and_drain(&rx[..n]).unwrap() {
            if let Some((mt, _, body)) = reasm.push(1, &p, 1000).unwrap() {
                if mt == HS2_MSG_SERVER_HELLO {
                    found = Some(body);
                    break;
                }
            }
        }
        if let Some(b) = found {
            break b;
        }
    };
    let (keys, _, cc_frags) = hs.finish(&sh_body, 2000).unwrap();
    for f in &cc_frags {
        conn.write_all(&encode_tcp_frame(f).unwrap()).unwrap();
    }
    (conn, tb, keys, cc_frags[0].clone())
}

#[test]
fn pure_rust_compression_roundtrip_adaptive_and_zip_bomb_cap() {
    let mut codec = DictCodec::new();
    let text = b"2026-12-29T09:45:00Z INFO [build] compiling crate_42 status=200 ok\r\n".repeat(40);
    let (comp, is_comp) = codec.compress_adaptive(&text);
    assert!(is_comp, "repetitive terminal text must compress");
    assert!(comp.len() < text.len() / 5);
    let back = codec.decompress_adaptive(&comp, true).unwrap();
    assert_eq!(back, text);

    // Random incompressible data must be sent uncompressed adaptively
    let mut rnd = vec![0u8; 256];
    let mut x = 0x1234_5678_9ABC_DEF0u64;
    for b in &mut rnd {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        *b = x as u8;
    }
    let (out, flag) = codec.compress_adaptive(&rnd);
    assert!(!flag);
    assert_eq!(out, rnd);

    // Zip-bomb exceeding MAX_DECOMPRESSED_FRAME (1 MiB) MUST be rejected fail-closed!
    let huge = vec![b'A'; MAX_DECOMPRESSED_FRAME + 64 * 1024];
    let mut bomb = vec![0x01u8];
    bomb.extend_from_slice(&miniz_oxide::deflate::compress_to_vec(&huge, 6));
    assert!(bomb.len() < 4096, "bomb payload is tiny on the wire");
    let mut scratch = Vec::new();
    assert!(
        codec.decompress_zstd_into(&bomb, &mut scratch).is_err(),
        "zip-bomb exceeding MAX_DECOMPRESSED_FRAME must fail closed"
    );
}

#[test]
fn privsep_exec_broker_auth_and_daemon_delegation_e2e() {
    // Also verify daemon-safe seccomp filter installs cleanly on Linux without breaking exec.
    apply_daemon_seccomp().expect("daemon seccomp filter");

    let dir = unique_tmp_dir("privsep");
    let srv_id = IdentityKey::from_seed([0x81; 32]);
    let cli_id = IdentityKey::from_seed([0x82; 32]);
    let cli_key_path = dir.join("cli.key");
    fs::write(&cli_key_path, hex_encode(&cli_id.seed_bytes()[..])).unwrap();

    let stop = Arc::new(AtomicBool::new(false));
    let (broker_client, broker_h) = spawn_exec_broker(stop.clone()).expect("spawn exec broker");

    // 1. Direct bad-token call to Monitor broker MUST be rejected fail-closed!
    let bad_broker = ExecBrokerClient {
        addr: broker_client.addr,
        token: Zeroizing::new([0xFF; 32]),
    };
    assert!(
        bad_broker.run_exec("echo evil", false, &[]).is_err(),
        "broker must reject invalid bearer token"
    );

    // 2. Start daemon configured with `exec_broker` delegating exec requests to the Monitor
    let tcp_addr = free_tcp_addr();
    let d_stop = stop.clone();
    let d_seed = srv_id.seed_bytes();
    let d_h = std::thread::spawn(move || {
        let _ = run_daemon_with_options(
            DaemonConfig {
                udp_bind: None,
                tcp_bind: Some(tcp_addr),
                server_id_seed: d_seed,
                authorized_clients: vec![cli_id.public],
                trusted_cas: Vec::new(),
                shell: default_shell().to_owned(),
                stop: d_stop,
            },
            DaemonOptions {
                exec_broker: Some(broker_client),
                ..DaemonOptions::default()
            },
        );
    });
    wait_tcp_ready(tcp_addr);

    let rc = run_mote2_tcp_exec_client_with_options(
        &tcp_addr.to_string(),
        cli_key_path.to_str().unwrap(),
        srv_id.public,
        "exit 23",
        &[],
        &[],
    )
    .expect("exec routed through privsep broker");
    assert_eq!(rc, 23);

    stop.store(true, Ordering::Relaxed);
    let _ = d_h.join();
    let _ = broker_h.join();
    let _ = fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn strict_worker_sandbox_blocks_execve_in_isolated_child() {
    // Fork an isolated child so we don't lock the test runner process itself, install
    // `apply_strict_worker_sandbox()` (Linux seccomp-bpf / macOS Seatbelt), and verify
    // spawning `/bin/true` is kernel-denied!
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0, "fork failed");
    if pid == 0 {
        let ok = match mote::privsep::apply_strict_worker_sandbox() {
            Ok(()) => {
                // Attempt to spawn a binary — MUST fail with EPERM / PermissionDenied!
                std::process::Command::new("/bin/true").status().is_err()
            }
            Err(_) => false,
        };
        unsafe { libc::_exit(if ok { 0 } else { 99 }) };
    }
    let mut status: libc::c_int = 0;
    let wp = unsafe { libc::waitpid(pid, &mut status, 0) };
    assert_eq!(wp, pid);
    assert!(
        libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0,
        "strict worker sandbox MUST block execve (wait status={status})"
    );
}

#[test]
fn live_human_ai_attach_json_handoff_write_gate_and_blob_fetch_e2e() {
    let dir = unique_tmp_dir("collab");
    let srv_id = IdentityKey::from_seed([0x91; 32]);
    let ca_id = IdentityKey::from_seed([0x92; 32]);
    let human_id = IdentityKey::from_seed([0x93; 32]);
    let agent_id = IdentityKey::from_seed([0x94; 32]);
    let ro_id = IdentityKey::from_seed([0x95; 32]);

    let human_key = dir.join("human.key");
    let agent_key = dir.join("agent.key");
    let ro_key = dir.join("ro.key");
    let audit_path = dir.join("audit.jsonl");
    fs::write(&human_key, hex_encode(&human_id.seed_bytes()[..])).unwrap();
    fs::write(&agent_key, hex_encode(&agent_id.seed_bytes()[..])).unwrap();
    fs::write(&ro_key, hex_encode(&ro_id.seed_bytes()[..])).unwrap();

    // Issue CA-delegated certs for AI agent (agent+collab) and Read-Only watcher (ro only)
    let agent_cert_path = dir.join("agent.cert");
    let agent_cert = issue_cert_to_file(
        &ca_id,
        agent_id.public,
        10,
        600,
        CAP_AGENT_STREAM | CAP_COLLAB_WRITE | CAP_READ_ONLY,
        "",
        &agent_cert_path,
    )
    .unwrap()
    .encode()
    .unwrap();

    let ro_cert_path = dir.join("ro.cert");
    let ro_cert = issue_cert_to_file(
        &ca_id,
        ro_id.public,
        11,
        600,
        CAP_READ_ONLY,
        "",
        &ro_cert_path,
    )
    .unwrap()
    .encode()
    .unwrap();

    let tcp_addr = free_tcp_addr();
    let stop = Arc::new(AtomicBool::new(false));
    let d_stop = stop.clone();
    let d_seed = srv_id.seed_bytes();
    let aud_c = audit_path.clone();
    let d_h = std::thread::spawn(move || {
        let _ = run_daemon_with_options(
            DaemonConfig {
                udp_bind: None,
                tcp_bind: Some(tcp_addr),
                server_id_seed: d_seed,
                authorized_clients: vec![human_id.public],
                trusted_cas: vec![ca_id.public],
                shell: default_shell().to_owned(),
                stop: d_stop,
            },
            DaemonOptions {
                audit_log_path: Some(aud_c),
                ..DaemonOptions::default()
            },
        );
    });
    wait_tcp_ready(tcp_addr);

    // 1. Human opens a live named interactive TCP PTY session `-s pair` and prints a marker
    let pty_stop = Arc::new(AtomicBool::new(false));
    let pty_stop_bg = pty_stop.clone();
    let h_id_seed = human_id.seed_bytes();
    let srv_pub = srv_id.public;
    let pty_h = std::thread::spawn(move || {
        let h_id = IdentityKey::from_seed(*h_id_seed);
        let (mut conn, mut tb, keys, cc_pkt) = raw_pq_tcp_connect(
            tcp_addr,
            &h_id,
            srv_pub,
            CAP_ALL_INTERACTIVE,
            "pair",
            &[],
        );
        let mut cli = ClientSession::from_v2(keys, srv_pub, cc_pkt, 24, 80, 2000);
        cli.confirmed_by_server = true;
        let cmd = if cfg!(windows) {
            b"echo HUMAN_LIVE_MARKER\r\n".as_slice()
        } else {
            b"echo HUMAN_LIVE_MARKER\n".as_slice()
        };
        let _ = cli.send_input(cmd.to_vec(), 2500);
        let _ = conn.set_nonblocking(true);
        let mut rx = [0u8; 4096];
        let epoch = Instant::now();
        while !pty_stop_bg.load(Ordering::Relaxed) {
            let now = 3000 + epoch.elapsed().as_micros() as u64;
            if let Ok(pkts) = cli.poll_tx(now) {
                let _ = conn.set_nonblocking(false);
                for p in pkts {
                    let _ = conn.write_all(&encode_tcp_frame(&p).unwrap());
                }
                let _ = conn.set_nonblocking(true);
            }
            if let Ok(n) = conn.read(&mut rx) {
                if n > 0 {
                    if let Ok(pkts) = tb.push_and_drain(&rx[..n]) {
                        for p in pkts {
                            let _ = cli.on_packet(&p, now);
                        }
                    }
                }
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    });

    // Wait briefly for the live named PTY session to publish its first snapshot
    let mut got_records = Vec::new();
    for _ in 0..30 {
        if let Ok(recs) = run_attach_client(
            &tcp_addr.to_string(),
            agent_key.to_str().unwrap(),
            srv_pub,
            &agent_cert,
            "pair",
            true,
            false,
            Some(1),
            Some(Duration::from_millis(500)),
        ) {
            if !recs.is_empty() {
                got_records = recs;
                break;
            }
        }
        std::thread::sleep(Duration::from_millis(40));
    }
    assert!(
        !got_records.is_empty(),
        "AI agent must receive structured AgentSync JSON from live session"
    );
    assert!(
        got_records[0].contains("\"owner\":\"human\""),
        "initial owner must be human, got: {}",
        got_records[0]
    );

    // 2. While control_owner == human, agent write attempt MUST be rejected fail-closed!
    {
        let (mut conn, mut tb, mut keys, _) = raw_pq_tcp_connect(
            tcp_addr,
            &agent_id,
            srv_pub,
            CAP_AGENT_STREAM | CAP_COLLAB_WRITE,
            "pair",
            &agent_cert,
        );
        let mut codec = DictCodec::new();
        let mut send_f = |f: &Mote2Frame, ts: u64| {
            let mut raw = Vec::new();
            encode_mote2_frame(f, &mut raw);
            let (wire, comp) = codec.compress_adaptive(&raw);
            let (_, _, pkt) = keys
                .seal_packet_policy(
                    SealV2Flags {
                        is_server: false,
                        compressed: comp,
                    },
                    &wire,
                    ts,
                )
                .unwrap();
            conn.write_all(&encode_tcp_frame(&pkt).unwrap()).unwrap();
        };
        send_f(
            &Mote2Frame::ChanOpen {
                chan_id: 1,
                kind: CHAN_KIND_COLLAB_ATTACH,
                target_host: "pair".into(),
                target_port: COLLAB_MODE_AGENT_JSON,
            },
            3000,
        );
        // Attempt unauthorized write while human owns control
        send_f(
            &Mote2Frame::ChanData {
                chan_id: 1,
                offset: 0,
                eof: false,
                data: b"echo HACK\n".to_vec(),
            },
            3500,
        );
        // Server must close connection with CapabilityDenied (EOF or no further frames)
        let mut rx = [0u8; 4096];
        let mut closed = false;
        for _ in 0..8 {
            match conn.read(&mut rx) {
                Ok(0) | Err(_) => {
                    closed = true;
                    break;
                }
                Ok(n) => {
                    let _ = tb.push_and_drain(&rx[..n]);
                }
            }
        }
        assert!(closed, "agent write during OWNER_HUMAN must close fail-closed");
    }

    // 3. Read-only watcher (`ro_cert`) can watch, CANNOT handoff!
    assert!(
        run_handoff_client(
            &tcp_addr.to_string(),
            ro_key.to_str().unwrap(),
            srv_pub,
            &ro_cert,
            "pair",
            OWNER_AGENT,
        )
        .is_err(),
        "read-only watcher must NOT be allowed to handoff control"
    );

    // 3b. AI agent (`agent_cert` with CAP_COLLAB_WRITE) MUST NOT steal control from human!
    assert!(
        run_handoff_client(
            &tcp_addr.to_string(),
            agent_key.to_str().unwrap(),
            srv_pub,
            &agent_cert,
            "pair",
            OWNER_AGENT,
        )
        .is_err(),
        "AI agent must NEVER be able to steal control from OWNER_HUMAN"
    );

    // 4. Human hands control to AI agent (`mote handoff -s pair --to agent`) -> succeeds!
    let (gen_a, owner_a) = run_handoff_client(
        &tcp_addr.to_string(),
        human_key.to_str().unwrap(),
        srv_pub,
        &[],
        "pair",
        OWNER_AGENT,
    )
    .expect("human handoff to agent");
    assert_eq!(owner_a, OWNER_AGENT);
    assert!(gen_a >= 2);

    // Agent re-attaching now sees `"owner":"agent"`!
    let agent_recs = run_attach_client(
        &tcp_addr.to_string(),
        agent_key.to_str().unwrap(),
        srv_pub,
        &agent_cert,
        "pair",
        true,
        false,
        Some(1),
        Some(Duration::from_secs(2)),
    )
    .expect("agent attach after handoff");
    assert!(
        agent_recs[0].contains("\"owner\":\"agent\""),
        "expected owner=agent, got: {}",
        agent_recs[0]
    );

    // Read-only watcher (`ro_cert`) can also attach in read-only mode
    let ro_recs = run_attach_client(
        &tcp_addr.to_string(),
        ro_key.to_str().unwrap(),
        srv_pub,
        &ro_cert,
        "pair",
        false,
        true,
        Some(1),
        Some(Duration::from_secs(2)),
    )
    .expect("read-only watch attach");
    assert!(ro_recs[0].contains("owner=agent"));

    // Human takes control back (`OWNER_HUMAN`)
    let (_, owner_h) = run_handoff_client(
        &tcp_addr.to_string(),
        human_key.to_str().unwrap(),
        srv_pub,
        &[],
        "pair",
        OWNER_HUMAN,
    )
    .expect("human reclaims control");
    assert_eq!(owner_h, OWNER_HUMAN);

    // 5. Large (>4 KiB) `exec` output is stored in daemon `BlobStore` and fetchable by SHA-256 slice!
    let payload_cmd = if cfg!(windows) {
        // Print 6,000 bytes via PowerShell/cmd
        "powershell -NoProfile -Command \"Write-Output ('MOTEBLOB' * 750)\""
    } else {
        "python3 -c \"import sys; sys.stdout.write('MOTEBLOB' * 750)\""
    };
    let rc_blob = run_mote2_tcp_exec_client_with_options(
        &tcp_addr.to_string(),
        human_key.to_str().unwrap(),
        srv_pub,
        payload_cmd,
        &[],
        &[],
    )
    .expect("large exec to populate blob store");
    assert_eq!(rc_blob, 0);

    #[cfg(unix)]
    {
        let expected_blob = "MOTEBLOB".repeat(750);
        let blob_hash: [u8; 32] = Sha256::digest(expected_blob.as_bytes()).into();
        let slice = run_blob_fetch_client(
            &tcp_addr.to_string(),
            agent_key.to_str().unwrap(),
            srv_pub,
            &agent_cert,
            blob_hash,
            16,
            64,
        )
        .expect("lazy blob fetch by sha256");
        assert_eq!(slice.len(), 64);
        assert_eq!(&slice, &expected_blob.as_bytes()[16..80]);
    }

    // 6. Verify read-only mode rejects ChanData writes directly
    {
        let (mut conn, _, mut keys, _) = raw_pq_tcp_connect(
            tcp_addr,
            &ro_id,
            srv_pub,
            CAP_READ_ONLY,
            "pair",
            &ro_cert,
        );
        let mut codec = DictCodec::new();
        let mut send_f = |f: &Mote2Frame, ts: u64| {
            let mut raw = Vec::new();
            encode_mote2_frame(f, &mut raw);
            let (wire, comp) = codec.compress_adaptive(&raw);
            let (_, _, pkt) = keys
                .seal_packet_policy(
                    SealV2Flags {
                        is_server: false,
                        compressed: comp,
                    },
                    &wire,
                    ts,
                )
                .unwrap();
            conn.write_all(&encode_tcp_frame(&pkt).unwrap()).unwrap();
        };
        send_f(
            &Mote2Frame::ChanOpen {
                chan_id: 1,
                kind: CHAN_KIND_COLLAB_ATTACH,
                target_host: "pair".into(),
                target_port: COLLAB_MODE_WATCH_TEXT,
            },
            4000,
        );
        send_f(
            &Mote2Frame::ChanData {
                chan_id: 1,
                offset: 0,
                eof: false,
                data: b"x".to_vec(),
            },
            4500,
        );
        let mut buf = [0u8; 256];
        let mut closed = false;
        for _ in 0..8 {
            match conn.read(&mut buf) {
                Ok(0) | Err(_) => {
                    closed = true;
                    break;
                }
                Ok(_) => {}
            }
        }
        assert!(closed, "read-only viewer write must close fail-closed");
    }

    pty_stop.store(true, Ordering::Relaxed);
    let _ = pty_h.join();
    stop.store(true, Ordering::Relaxed);
    let _ = d_h.join();

    // 7. Signed JSONL AuditLog must contain verified handoff & attach events
    let audit_txt = fs::read_to_string(&audit_path).unwrap();
    let count = verify_audit_jsonl(&audit_txt, &srv_pub).expect("verify collab audit log");
    assert!(count >= 5, "expected >=5 signed audit entries, got {count}");
    assert!(audit_txt.contains("\"event\":\"handoff\""));
    assert!(audit_txt.contains("\"event\":\"owner_write_denied\""));
    assert!(audit_txt.contains("\"event\":\"write_denied\""));

    let _ = (VecDeque::<u8>::new(), decode_mote2_frame(&[]));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn sec_v04_anti_squatting_and_privsep_bootstrap_loopback_only() {
    // 1. Anti-squatting: another user key cannot overwrite an active named collab session
    let hub = new_shared_collab_hub();
    let owner_a = [0xA1; 32];
    let owner_b = [0xB2; 32];
    assert!(publish_session_snapshot(
        &hub,
        "deploy",
        owner_a,
        "owner-a-screen".into(),
        None,
        true
    ));
    assert!(
        !publish_session_snapshot(&hub, "deploy", owner_b, "squatter".into(), None, true),
        "different owner must not squat or overwrite existing collab session"
    );

    // 2. Privsep MPB1 pipe bootstrap roundtrip + reject non-loopback / port 0
    let ok_cli = ExecBrokerClient {
        addr: "127.0.0.1:41234".parse().unwrap(),
        token: Zeroizing::new([0x5A; 32]),
    };
    let enc = encode_privsep_bootstrap(&ok_cli).expect("encode loopback bootstrap");
    let dec = decode_privsep_bootstrap(&enc).expect("decode loopback bootstrap");
    assert_eq!(dec.addr, ok_cli.addr);
    assert_eq!(*dec.token, *ok_cli.token);

    let bad_cli = ExecBrokerClient {
        addr: "192.0.2.10:41234".parse().unwrap(),
        token: Zeroizing::new([0x5A; 32]),
    };
    assert!(
        encode_privsep_bootstrap(&bad_cli).is_err(),
        "non-loopback privsep broker must be rejected"
    );
    let mut forged = enc.to_vec();
    forged[5..9].copy_from_slice(&[192, 0, 2, 10]);
    assert!(
        decode_privsep_bootstrap(&forged).is_err(),
        "forged non-loopback bootstrap frame must be rejected"
    );
}
