use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use mote::crypto::IdentityKey;
use mote::daemon::{
    run_cp_download, run_cp_upload, run_daemon, run_local_port_forward, run_remote_port_forward,
    DaemonConfig, CP_MODE_UPLOAD,
};
use mote::dict::DictCodec;
use mote::mote2_crypto::{
    decode_cookie_retry, ClientHandshakeV2, HandshakeReassembler, MoteCert, SealV2Flags,
    SessionKeysV2, CAP_ALL_INTERACTIVE, CAP_BULK_CP, CAP_EXEC, CAP_PORT_FWD,
    HS2_MSG_SERVER_HELLO, PKT_V2_COOKIE_RETRY, PKT_V2_DATA, PKT_V2_HANDSHAKE_FRAG,
};
use mote::mote2_features::{
    decode_mote2_frame, encode_mote2_frame, encode_tcp_frame, Mote2Frame, TcpFrameBuffer,
    CHAN_KIND_BULK_CP, CHAN_KIND_REV_FWD, CHAN_KIND_TCP_FWD,
};
#[cfg(unix)]
use mote::mote2_features::{STREAM_STDIN, STREAM_STDOUT};
#[cfg(unix)]
use mote::mote2_runtime::{run_mote2_tcp_exec_client_with_stdin, run_mote2_tcp_exec_server};
use mote::openssh_compat::{
    format_openssh_ed25519_private_key, format_openssh_ed25519_pub, lookup_known_host_ed25519,
    OpenSshError,
};
use mote::pty_sys::{create_exclusive_file_0600, default_shell};
use mote::session::ClientSession;
use sha2::{Digest, Sha256};

fn pick_tcp_port() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    l.local_addr().unwrap().port()
}

fn pick_udp_port() -> u16 {
    let s = UdpSocket::bind("127.0.0.1:0").unwrap();
    s.local_addr().unwrap().port()
}

fn now_unix_s() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn spawn_test_daemon_ex(
    srv_seed: [u8; 32],
    authorized_clients: Vec<[u8; 32]>,
    trusted_cas: Vec<[u8; 32]>,
) -> (u16, u16, Arc<AtomicBool>, std::thread::JoinHandle<()>) {
    let udp_port = pick_udp_port();
    let tcp_port = pick_tcp_port();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_c = stop.clone();
    let cfg = DaemonConfig {
        udp_bind: Some(SocketAddr::from(([127, 0, 0, 1], udp_port))),
        tcp_bind: Some(SocketAddr::from(([127, 0, 0, 1], tcp_port))),
        server_id_seed: zeroize::Zeroizing::new(srv_seed),
        authorized_clients,
        trusted_cas,
        shell: default_shell().to_owned(),
        stop: stop_c,
    };
    let h = std::thread::spawn(move || {
        let _ = run_daemon(cfg);
    });
    std::thread::sleep(Duration::from_millis(50));
    (udp_port, tcp_port, stop, h)
}

fn spawn_test_daemon(
    srv_seed: [u8; 32],
    cli_pub: [u8; 32],
) -> (u16, u16, Arc<AtomicBool>, std::thread::JoinHandle<()>) {
    spawn_test_daemon_ex(srv_seed, vec![cli_pub], Vec::new())
}

fn raw_tcp_write_pkt(conn: &mut TcpStream, pkt: &[u8]) {
    let wire = encode_tcp_frame(pkt).unwrap();
    conn.write_all(&wire).unwrap();
}

fn raw_tcp_send_frame(conn: &mut TcpStream, keys: &mut SessionKeysV2, frame: &Mote2Frame, now_us: u64) {
    let mut raw = Vec::new();
    encode_mote2_frame(frame, &mut raw);
    let mut pkt = Vec::new();
    keys.seal_tcp_packet_policy_into(
        SealV2Flags {
            is_server: false,
            compressed: false,
        },
        &raw,
        now_us,
        &mut pkt,
    )
    .unwrap();
    raw_tcp_write_pkt(conn, &pkt);
}

fn raw_tcp_recv_frames(
    conn: &mut TcpStream,
    tb: &mut TcpFrameBuffer,
    keys: &mut SessionKeysV2,
    codec: &mut DictCodec,
    now_us: u64,
) -> Vec<Mote2Frame> {
    let mut rx = [0u8; 8192];
    let mut open = Vec::new();
    let mut decomp = Vec::new();
    loop {
        let Ok(n) = conn.read(&mut rx) else {
            return Vec::new();
        };
        if n == 0 {
            return Vec::new();
        }
        let Ok(pkts) = tb.push_and_drain(&rx[..n]) else {
            return Vec::new();
        };
        if !pkts.is_empty() {
            let mut frames = Vec::with_capacity(pkts.len());
            for p in pkts {
                let Ok((_, _, is_comp)) = keys.open_tcp_packet_into(false, &p, now_us, &mut open)
                else {
                    return frames;
                };
                let plain: &[u8] = if is_comp {
                    if codec.decompress_zstd_into(&open, &mut decomp).is_err() {
                        return frames;
                    }
                    &decomp
                } else {
                    &open
                };
                if let Ok(f) = decode_mote2_frame(plain) {
                    frames.push(f);
                }
            }
            return frames;
        }
    }
}

fn raw_tcp_recv_frame(
    conn: &mut TcpStream,
    tb: &mut TcpFrameBuffer,
    keys: &mut SessionKeysV2,
    codec: &mut DictCodec,
    now_us: u64,
) -> Option<Mote2Frame> {
    raw_tcp_recv_frames(conn, tb, keys, codec, now_us)
        .into_iter()
        .next()
}

fn raw_tcp_handshake(
    port: u16,
    cli_id: &IdentityKey,
    srv_pub: [u8; 32],
    nonce: [u8; 16],
    caps: u32,
    session_name: &str,
    cert_bytes: &[u8],
) -> (TcpStream, SessionKeysV2, TcpFrameBuffer, Vec<u8>) {
    let mut conn = TcpStream::connect(("127.0.0.1", port)).unwrap();
    conn.set_nodelay(true).unwrap();
    conn.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    let (hs, ch_frags) = ClientHandshakeV2::start(
        cli_id,
        srv_pub,
        [nonce[0].wrapping_add(1); 32],
        [nonce[0].wrapping_add(2); 32],
        [nonce[0].wrapping_add(3); 32],
        nonce,
        [0u8; 16],
        caps,
        session_name,
        cert_bytes,
    )
    .unwrap();
    for f in &ch_frags {
        raw_tcp_write_pkt(&mut conn, f);
    }
    let mut tb = TcpFrameBuffer::new();
    let mut reasm = HandshakeReassembler::new();
    let mut rx = [0u8; 4096];
    let sh_body = loop {
        let n = conn.read(&mut rx).unwrap();
        assert!(n > 0, "server closed during handshake");
        let mut found = None;
        for p in tb.push_and_drain(&rx[..n]).unwrap() {
            if let Some((mtype, hsid, body)) = reasm.push(1, &p, 1000).unwrap() {
                assert_eq!(mtype, HS2_MSG_SERVER_HELLO);
                assert_eq!(hsid, hs.hs_id);
                found = Some(body);
                break;
            }
        }
        if let Some(b) = found {
            break b;
        }
    };
    let (keys, _, cc_frags) = hs.finish(&sh_body, 2000).unwrap();
    for f in &cc_frags {
        raw_tcp_write_pkt(&mut conn, f);
    }
    (conn, keys, tb, cc_frags[0].clone())
}

#[test]
fn known_hosts_lookup_and_revocation_precedence() {
    let id_a = IdentityKey::from_seed([0xA1; 32]);
    let id_b = IdentityKey::from_seed([0xB2; 32]);
    let pub_a = format_openssh_ed25519_pub(&id_a.public, "");
    let pub_b = format_openssh_ed25519_pub(&id_b.public, "");

    // Port-specific entry overrides bare entry
    let kh = format!("prod.example.com {pub_a}\n[prod.example.com]:4443 {pub_b}\n");
    assert_eq!(
        lookup_known_host_ed25519(&kh, "prod.example.com", 4443).unwrap(),
        Some(id_b.public)
    );
    assert_eq!(
        lookup_known_host_ed25519(&kh, "prod.example.com", 22).unwrap(),
        Some(id_a.public)
    );

    // Revocation overrides positive match (including wildcard `@revoked *`)
    let kh_rev = format!("[prod.example.com]:4443 {pub_b}\n@revoked prod.example.com {pub_b}\n");
    assert_eq!(
        lookup_known_host_ed25519(&kh_rev, "prod.example.com", 4443),
        Err(OpenSshError::HostKeyRevoked)
    );
    let kh_wild_rev = format!("[prod.example.com]:4443 {pub_b}\n@revoked * {pub_b}\n");
    assert_eq!(
        lookup_known_host_ed25519(&kh_wild_rev, "prod.example.com", 4443),
        Err(OpenSshError::HostKeyRevoked)
    );

    // Only revoked entry yields None (fail-closed)
    let kh_only_rev = format!("@revoked prod.example.com {pub_a}\n");
    assert_eq!(
        lookup_known_host_ed25519(&kh_only_rev, "prod.example.com", 22).unwrap(),
        None
    );

    // Conflicting keys fail closed
    let kh_conflict = format!("prod.example.com {pub_a}\nprod.example.com {pub_b}\n");
    assert_eq!(
        lookup_known_host_ed25519(&kh_conflict, "prod.example.com", 22),
        Err(OpenSshError::HostKeyMismatch)
    );
}

#[test]
fn daemon_encrypted_cp_upload_and_download_sha256_verified() {
    let tmp = std::env::temp_dir().join(format!("mote-v02-cp-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&tmp);
    let cli_key_path = tmp.join("cli.pem");
    let src_file = tmp.join("src_512k.bin");
    let remote_file = tmp.join("uploaded.bin");
    let dl_file = tmp.join("downloaded.bin");

    let srv_seed = [0x31; 32];
    let cli_seed = [0x32; 32];
    let srv_id = IdentityKey::from_seed(srv_seed);
    let cli_id = IdentityKey::from_seed(cli_seed);
    let srv_pub = srv_id.public;
    std::fs::write(
        &cli_key_path,
        format_openssh_ed25519_private_key(&cli_seed, &cli_id.public, "cp@mote"),
    )
    .unwrap();

    // 512 KiB pseudo-random binary file spanning all 256 byte values
    let mut payload = vec![0u8; 512 * 1024 + 137];
    let mut state: u64 = 0xDEAD_BEEF_1234_5678;
    for b in &mut payload {
        state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
        *b = (state >> 56) as u8;
    }
    std::fs::write(&src_file, &payload).unwrap();
    let expected_sha: [u8; 32] = Sha256::digest(&payload).into();

    let (_, tcp_port, stop, dh) = spawn_test_daemon(srv_seed, cli_id.public);
    let target = format!("127.0.0.1:{tcp_port}");

    // 1. Upload
    let (up_bytes, up_sha) = run_cp_upload(
        src_file.to_str().unwrap(),
        &target,
        remote_file.to_str().unwrap(),
        cli_key_path.to_str().unwrap(),
        srv_pub,
    )
    .unwrap();
    assert_eq!(up_bytes, payload.len() as u64);
    assert_eq!(up_sha, expected_sha);
    assert_eq!(std::fs::read(&remote_file).unwrap(), payload);

    // 2. Download back
    let (dl_bytes, dl_sha) = run_cp_download(
        &target,
        remote_file.to_str().unwrap(),
        dl_file.to_str().unwrap(),
        cli_key_path.to_str().unwrap(),
        srv_pub,
    )
    .unwrap();
    assert_eq!(dl_bytes, payload.len() as u64);
    assert_eq!(dl_sha, expected_sha);
    assert_eq!(std::fs::read(&dl_file).unwrap(), payload);

    stop.store(true, Ordering::Relaxed);
    let _ = dh.join();
    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn daemon_local_port_forward_minus_l_and_remote_forward_minus_r() {
    let tmp = std::env::temp_dir().join(format!("mote-v02-fwd-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&tmp);
    let cli_key_path = tmp.join("cli.pem");

    let srv_seed = [0x41; 32];
    let cli_seed = [0x42; 32];
    let srv_id = IdentityKey::from_seed(srv_seed);
    let cli_id = IdentityKey::from_seed(cli_seed);
    let srv_pub = srv_id.public;
    std::fs::write(
        &cli_key_path,
        format_openssh_ed25519_private_key(&cli_seed, &cli_id.public, "fwd@mote"),
    )
    .unwrap();

    // Start a real TCP echo server (accepts 2 connections: one for -L, one for -R)
    let echo_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let echo_port = echo_listener.local_addr().unwrap().port();
    let echo_thread = std::thread::spawn(move || {
        for _ in 0..2 {
            let (mut s, _) = echo_listener.accept().unwrap();
            let mut buf = Vec::new();
            s.read_to_end(&mut buf).unwrap();
            s.write_all(&buf).unwrap();
            let _ = s.shutdown(std::net::Shutdown::Write);
        }
    });

    let (_, tcp_port, stop, dh) = spawn_test_daemon(srv_seed, cli_id.public);
    let target = format!("127.0.0.1:{tcp_port}");
    let msg: Vec<u8> = (0..49_152usize).map(|i| ((i * 31 + 7) & 0xFF) as u8).collect();

    // 1. Test -L (local forward)
    let local_fwd_port = pick_tcp_port();
    let fwd_stop = Arc::new(AtomicBool::new(false));
    let fwd_stop_c = fwd_stop.clone();
    let target_c = target.clone();
    let key_c = cli_key_path.to_str().unwrap().to_owned();
    let l_thread = std::thread::spawn(move || {
        let _ = run_local_port_forward(
            SocketAddr::from(([127, 0, 0, 1], local_fwd_port)),
            "127.0.0.1",
            echo_port,
            &target_c,
            &key_c,
            srv_pub,
            fwd_stop_c,
        );
    });
    std::thread::sleep(Duration::from_millis(45));

    let mut c1 = TcpStream::connect(("127.0.0.1", local_fwd_port)).unwrap();
    c1.write_all(&msg).unwrap();
    c1.shutdown(std::net::Shutdown::Write).unwrap();
    let mut got1 = Vec::new();
    c1.read_to_end(&mut got1).unwrap();
    assert_eq!(got1, msg, "-L forwarded echo payload mismatch");
    fwd_stop.store(true, Ordering::Relaxed);
    let _ = l_thread.join();

    // 2. Test -R (remote forward)
    let remote_bind_port = pick_tcp_port();
    let rfwd_stop = Arc::new(AtomicBool::new(false));
    let rfwd_stop_c = rfwd_stop.clone();
    let target_r = target.clone();
    let key_r = cli_key_path.to_str().unwrap().to_owned();
    let r_thread = std::thread::spawn(move || {
        run_remote_port_forward(
            "127.0.0.1",
            remote_bind_port,
            "127.0.0.1",
            echo_port,
            &target_r,
            &key_r,
            srv_pub,
            rfwd_stop_c,
        )
        .unwrap();
    });
    std::thread::sleep(Duration::from_millis(120));

    let mut c2 = TcpStream::connect(("127.0.0.1", remote_bind_port)).unwrap();
    c2.write_all(&msg).unwrap();
    c2.shutdown(std::net::Shutdown::Write).unwrap();
    let mut got2 = Vec::new();
    c2.read_to_end(&mut got2).unwrap();
    assert_eq!(got2, msg, "-R reverse forwarded echo payload mismatch");
    rfwd_stop.store(true, Ordering::Relaxed);
    let _ = r_thread.join();

    let _ = echo_thread.join();
    stop.store(true, Ordering::Relaxed);
    let _ = dh.join();
    let _ = std::fs::remove_dir_all(&tmp);
}

#[cfg(unix)]
#[test]
fn daemon_multi_client_concurrent_exec_and_stdin_piping() {
    let tmp = std::env::temp_dir().join(format!("mote-v02-exec-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&tmp);
    let cli_key_path = tmp.join("cli.pem");
    let piped_dst = tmp.join("piped_out.bin");

    let srv_seed = [0x51; 32];
    let cli_seed = [0x52; 32];
    let srv_id = IdentityKey::from_seed(srv_seed);
    let cli_id = IdentityKey::from_seed(cli_seed);
    let srv_pub = srv_id.public;
    std::fs::write(
        &cli_key_path,
        format_openssh_ed25519_private_key(&cli_seed, &cli_id.public, "exec@mote"),
    )
    .unwrap();

    let (_, tcp_port, stop, dh) = spawn_test_daemon(srv_seed, cli_id.public);
    let target = format!("127.0.0.1:{tcp_port}");

    // 1. Binary stdin piping (128 KiB with all 256 byte values -> cat > file)
    let stdin_payload: Vec<u8> = (0..131_072usize).map(|i| (i & 0xFF) as u8).collect();
    let cmd = format!("cat > {} && exit 19", piped_dst.display());
    let rc = run_mote2_tcp_exec_client_with_stdin(
        &target,
        cli_key_path.to_str().unwrap(),
        srv_pub,
        &cmd,
        &stdin_payload,
    )
    .unwrap();
    assert_eq!(rc, 19);
    assert_eq!(std::fs::read(&piped_dst).unwrap(), stdin_payload);

    // 2. 4 concurrent exec clients hitting the SAME daemon simultaneously
    let mut workers = Vec::new();
    for k in 0..4u8 {
        let tgt = target.clone();
        let kp = cli_key_path.to_str().unwrap().to_owned();
        workers.push(std::thread::spawn(move || {
            let expected = 10 + k;
            let code = run_mote2_tcp_exec_client_with_stdin(
                &tgt,
                &kp,
                srv_pub,
                &format!("exit {expected}"),
                b"ignored",
            )
            .unwrap();
            assert_eq!(code, expected);
        }));
    }
    for w in workers {
        w.join().unwrap();
    }

    stop.store(true, Ordering::Relaxed);
    let _ = dh.join();
    let _ = std::fs::remove_dir_all(&tmp);
}

#[cfg(unix)]
fn viewport_full_text(cli: &ClientSession) -> String {
    let mut s = String::new();
    for r in 0..cli.viewport.rows {
        s.push_str(&cli.viewport.row_text(r));
        s.push('\n');
    }
    s
}

#[cfg(unix)]
fn drive_tcp_pty_until(
    conn: &mut TcpStream,
    tb: &mut TcpFrameBuffer,
    cli: &mut ClientSession,
    epoch: Instant,
    needle: &str,
    timeout: Duration,
) -> String {
    conn.set_nonblocking(true).unwrap();
    let deadline = Instant::now() + timeout;
    let mut rx = [0u8; 8192];
    loop {
        let now = epoch.elapsed().as_micros() as u64;
        if let Ok(pkts) = cli.poll_tx(now) {
            if !pkts.is_empty() {
                conn.set_nonblocking(false).unwrap();
                for p in pkts {
                    raw_tcp_write_pkt(conn, &p);
                }
                conn.set_nonblocking(true).unwrap();
            }
        }
        match conn.read(&mut rx) {
            Ok(0) => break,
            Ok(n) => {
                for p in tb.push_and_drain(&rx[..n]).unwrap() {
                    let _ = cli.on_packet(&p, now);
                }
            }
            Err(_) => {}
        }
        let txt = viewport_full_text(cli);
        if txt.contains(needle) || Instant::now() >= deadline {
            return txt;
        }
        std::thread::sleep(Duration::from_millis(8));
    }
    viewport_full_text(cli)
}

/// Security regression: Detached named PTY sessions (`-s <name>`) MUST be bound to `owner_pub`
/// (constant-time compared) so Client B can never hijack or evict Client A's session, while
/// Client A re-attaches cleanly and detached PTYs are killed & reaped on daemon shutdown.
#[cfg(unix)]
#[test]
fn detached_named_session_owner_isolation_and_clean_reaping() {
    let srv_seed = [0x61; 32];
    let cli_a = IdentityKey::from_seed([0x62; 32]);
    let cli_b = IdentityKey::from_seed([0x63; 32]);
    let srv_pub = IdentityKey::from_seed(srv_seed).public;

    let (_, tcp_port, stop, dh) =
        spawn_test_daemon_ex(srv_seed, vec![cli_a.public, cli_b.public], Vec::new());

    // 1. Client A opens named session "secret_work", sets an env var & prints its shell PID, then detaches.
    let epoch_a = Instant::now();
    let (mut conn_a, keys_a, mut tb_a, cc_a) = raw_tcp_handshake(
        tcp_port,
        &cli_a,
        srv_pub,
        [0x11; 16],
        CAP_ALL_INTERACTIVE,
        "secret_work",
        &[],
    );
    let mut sess_a = ClientSession::from_v2(keys_a, srv_pub, cc_a, 24, 80, 1_000);
    sess_a.confirmed_by_server = true;
    sess_a.send_resize(24, 80, 1_000);
    sess_a.send_input(
        b"export MOTE_SECRET_VAR=ONLY_FOR_A; printf 'OWNER_A_%s PID=%d\\n' READY $$\n".to_vec(),
        2_000,
    );
    let scr_a = drive_tcp_pty_until(
        &mut conn_a,
        &mut tb_a,
        &mut sess_a,
        epoch_a,
        "OWNER_A_READY",
        Duration::from_secs(3),
    );
    assert!(scr_a.contains("OWNER_A_READY"), "Client A output missing: {scr_a}");
    let shell_pid: libc::pid_t = scr_a
        .split("OWNER_A_READY PID=")
        .nth(1)
        .and_then(|rest| rest.split_whitespace().next())
        .and_then(|s| s.parse().ok())
        .expect("failed to parse detached shell PID");
    // Drop TCP socket without killing shell -> daemon detaches "secret_work" bound to cli_a.public
    drop(conn_a);
    std::thread::sleep(Duration::from_millis(80));

    // 2. Client B (authorized, HAS CAP_PTY) tries to attach the EXACT SAME session name "secret_work"!
    let epoch_b = Instant::now();
    let (mut conn_b, keys_b, mut tb_b, cc_b) = raw_tcp_handshake(
        tcp_port,
        &cli_b,
        srv_pub,
        [0x22; 16],
        CAP_ALL_INTERACTIVE,
        "secret_work",
        &[],
    );
    let mut sess_b = ClientSession::from_v2(keys_b, srv_pub, cc_b, 24, 80, 1_000);
    sess_b.confirmed_by_server = true;
    sess_b.send_resize(24, 80, 1_000);
    sess_b.send_input(
        b"printf 'B_SAW=%s B_DONE_%d\\n' \"$MOTE_SECRET_VAR\" 77\n".to_vec(),
        2_000,
    );
    let scr_b = drive_tcp_pty_until(
        &mut conn_b,
        &mut tb_b,
        &mut sess_b,
        epoch_b,
        "B_DONE_77",
        Duration::from_secs(3),
    );
    assert!(scr_b.contains("B_DONE_77"), "Client B shell did not respond: {scr_b}");
    assert!(
        !scr_b.contains("OWNER_A_READY"),
        "SECURITY BREACH: Client B saw Client A's terminal history: {scr_b}"
    );
    assert!(
        !scr_b.contains("ONLY_FOR_A"),
        "SECURITY BREACH: Client B hijacked Client A's detached shell env: {scr_b}"
    );
    drop(conn_b);
    std::thread::sleep(Duration::from_millis(60));

    // 3. Client A reconnects with "secret_work" -> MUST re-attach its original preserved shell & state!
    let epoch_a2 = Instant::now();
    let (mut conn_a2, keys_a2, mut tb_a2, cc_a2) = raw_tcp_handshake(
        tcp_port,
        &cli_a,
        srv_pub,
        [0x33; 16],
        CAP_ALL_INTERACTIVE,
        "secret_work",
        &[],
    );
    let mut sess_a2 = ClientSession::from_v2(keys_a2, srv_pub, cc_a2, 24, 80, 1_000);
    sess_a2.confirmed_by_server = true;
    sess_a2.send_resize(24, 80, 1_000);
    sess_a2.send_input(b"printf 'REATTACH=%s\\n' \"$MOTE_SECRET_VAR\"\n".to_vec(), 2_000);
    let scr_a2 = drive_tcp_pty_until(
        &mut conn_a2,
        &mut tb_a2,
        &mut sess_a2,
        epoch_a2,
        "REATTACH=ONLY_FOR_A",
        Duration::from_secs(3),
    );
    assert!(
        scr_a2.contains("REATTACH=ONLY_FOR_A"),
        "Client A did not re-attach its preserved session: {scr_a2}"
    );
    assert!(
        scr_a2.contains("OWNER_A_READY"),
        "Client A lost preserved terminal history on re-attach: {scr_a2}"
    );
    drop(conn_a2);
    std::thread::sleep(Duration::from_millis(60));

    // 4. Shutdown daemon -> detached PTY MUST be cleanly killed & reaped (no zombie/orphan!)
    stop.store(true, Ordering::Relaxed);
    let _ = dh.join();
    let mut reaped = false;
    for _ in 0..25 {
        let rc = unsafe { libc::kill(shell_pid, 0) };
        if rc != 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH) {
            reaped = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(15));
    }
    assert!(reaped, "detached shell pid {shell_pid} leaked after daemon shutdown");
}

/// Security regression: Strict capability enforcement across PTY, EXEC (+ cmd prefix),
/// PORT_FWD (`-L` target_port == 0 rejected), and BULK_CP.
#[test]
fn daemon_strict_capability_enforcement_and_fwd_port_zero_rejected() {
    let srv_seed = [0x71; 32];
    let ca_id = IdentityKey::from_seed([0x72; 32]);
    let cli_id = IdentityKey::from_seed([0x73; 32]);
    let srv_pub = IdentityKey::from_seed(srv_seed).public;
    let now_s = now_unix_s();

    let (_, tcp_port, stop, dh) =
        spawn_test_daemon_ex(srv_seed, Vec::new(), vec![ca_id.public]);

    // Cert A: CAP_EXEC only, restricted to prefix "echo"
    let cert_exec = MoteCert::issue(
        &ca_id,
        cli_id.public,
        1,
        now_s.saturating_sub(60),
        now_s + 3600,
        CAP_EXEC,
        "echo",
    )
    .unwrap()
    .encode()
    .unwrap();

    // 1. CAP_EXEC-only cert MUST NOT open TCP_FWD, REV_FWD, BULK_CP, or PTY
    for (idx, frame) in [
        Mote2Frame::ChanOpen {
            chan_id: 1,
            kind: CHAN_KIND_TCP_FWD,
            target_host: "127.0.0.1".into(),
            target_port: 80,
        },
        Mote2Frame::ChanOpen {
            chan_id: 1,
            kind: CHAN_KIND_REV_FWD,
            target_host: "127.0.0.1".into(),
            target_port: 0,
        },
        Mote2Frame::ChanOpen {
            chan_id: 1,
            kind: CHAN_KIND_BULK_CP,
            target_host: "/tmp/denied.bin".into(),
            target_port: CP_MODE_UPLOAD,
        },
        Mote2Frame::ExecReq {
            req_id: 1,
            command: "id".into(), // violates allowed_cmd_prefix = "echo"
        },
    ]
    .into_iter()
    .enumerate()
    {
        let (mut conn, mut keys, mut tb, _) = raw_tcp_handshake(
            tcp_port,
            &cli_id,
            srv_pub,
            [0x40 + idx as u8; 16],
            CAP_ALL_INTERACTIVE,
            "cap_test",
            &cert_exec,
        );
        raw_tcp_send_frame(&mut conn, &mut keys, &frame, 3_000);
        let mut codec = DictCodec::new();
        assert!(
            raw_tcp_recv_frame(&mut conn, &mut tb, &mut keys, &mut codec, 4_000).is_none(),
            "server must close connection on denied capability/prefix case {idx}"
        );
    }

    // 2. CAP_EXEC-only cert MUST be denied interactive PTY (even when requesting named session)
    {
        let (mut conn, keys, _tb, cc) = raw_tcp_handshake(
            tcp_port,
            &cli_id,
            srv_pub,
            [0x49; 16],
            CAP_ALL_INTERACTIVE,
            "hijack_pty",
            &cert_exec,
        );
        let mut cli = ClientSession::from_v2(keys, srv_pub, cc, 24, 80, 1_000);
        cli.confirmed_by_server = true;
        cli.send_resize(24, 80, 1_000);
        for p in cli.poll_tx(2_000).unwrap() {
            raw_tcp_write_pkt(&mut conn, &p);
        }
        let mut rx = [0u8; 256];
        let n = conn.read(&mut rx).unwrap_or(0);
        assert_eq!(n, 0, "CAP_EXEC-only cert must be denied TCP interactive PTY");
    }

    // 3. CAP_PORT_FWD-only cert MUST reject `-L` target_port == 0 server-side
    let cert_fwd = MoteCert::issue(
        &ca_id,
        cli_id.public,
        2,
        now_s.saturating_sub(60),
        now_s + 3600,
        CAP_PORT_FWD,
        "",
    )
    .unwrap()
    .encode()
    .unwrap();
    {
        let (mut conn, mut keys, mut tb, _) = raw_tcp_handshake(
            tcp_port,
            &cli_id,
            srv_pub,
            [0x4A; 16],
            CAP_PORT_FWD,
            "fwd",
            &cert_fwd,
        );
        raw_tcp_send_frame(
            &mut conn,
            &mut keys,
            &Mote2Frame::ChanOpen {
                chan_id: 1,
                kind: CHAN_KIND_TCP_FWD,
                target_host: "127.0.0.1".into(),
                target_port: 0,
            },
            3_000,
        );
        let mut codec = DictCodec::new();
        assert!(
            raw_tcp_recv_frame(&mut conn, &mut tb, &mut keys, &mut codec, 4_000).is_none(),
            "server must reject -L target_port == 0"
        );
    }

    // 4. Positive control: CAP_EXEC cert with allowed prefix "echo" succeeds on Unix
    #[cfg(unix)]
    {
        let (mut conn, mut keys, mut tb, _) = raw_tcp_handshake(
            tcp_port,
            &cli_id,
            srv_pub,
            [0x4B; 16],
            CAP_EXEC,
            "exec",
            &cert_exec,
        );
        raw_tcp_send_frame(
            &mut conn,
            &mut keys,
            &Mote2Frame::ExecReq {
                req_id: 1,
                command: "echo cap_ok".into(),
            },
            3_000,
        );
        raw_tcp_send_frame(
            &mut conn,
            &mut keys,
            &Mote2Frame::ExecData {
                req_id: 1,
                stream: STREAM_STDIN,
                eof: true,
                data: Vec::new(),
            },
            3_500,
        );
        let mut codec = DictCodec::new();
        let mut got_stdout = Vec::new();
        let mut exit_code = None;
        for _ in 0..4 {
            let frames = raw_tcp_recv_frames(&mut conn, &mut tb, &mut keys, &mut codec, 4_000);
            if frames.is_empty() {
                break;
            }
            for f in frames {
                match f {
                    Mote2Frame::ExecData {
                        stream: STREAM_STDOUT,
                        data,
                        ..
                    } => got_stdout.extend_from_slice(&data),
                    Mote2Frame::ExecExit { exit_code: ec, .. } => {
                        exit_code = Some(ec);
                    }
                    _ => {}
                }
            }
            if exit_code.is_some() {
                break;
            }
        }
        assert_eq!(exit_code, Some(0));
        assert_eq!(got_stdout, b"cap_ok\n");
    }

    stop.store(true, Ordering::Relaxed);
    let _ = dh.join();
}

/// Security regression: `mote cp` rejects bad paths, non-monotonic chunk offsets, non-regular
/// files, cleans up temporary files on every error path, and uses `O_CREAT | O_EXCL | O_NOFOLLOW` `0600`.
#[test]
fn cp_security_create_new_path_validation_offset_and_cleanup() {
    let tmp = std::env::temp_dir().join(format!("mote-v02-cpsec-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).unwrap();

    // 1. Exclusive temp file creation refuses existing file & symlink (and uses 0600 on Unix)
    let excl_path = tmp.join("excl_test.tmp");
    {
        let mut f = create_exclusive_file_0600(&excl_path).unwrap();
        f.write_all(b"secret").unwrap();
    }
    assert!(
        create_exclusive_file_0600(&excl_path).is_err(),
        "create_exclusive_file_0600 must fail on existing file"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&excl_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "exclusive file must have mode 0600");

        let victim = tmp.join("victim.txt");
        std::fs::write(&victim, b"UNTOUCHED").unwrap();
        let sym = tmp.join("race_symlink.tmp");
        std::os::unix::fs::symlink(&victim, &sym).unwrap();
        assert!(
            create_exclusive_file_0600(&sym).is_err(),
            "create_exclusive_file_0600 must refuse symlink"
        );
        assert_eq!(std::fs::read(&victim).unwrap(), b"UNTOUCHED");
    }

    let srv_seed = [0x81; 32];
    let cli_seed = [0x82; 32];
    let cli_id = IdentityKey::from_seed(cli_seed);
    let srv_pub = IdentityKey::from_seed(srv_seed).public;
    let cli_key_path = tmp.join("cli.pem");
    let src_file = tmp.join("src.bin");
    std::fs::write(
        &cli_key_path,
        format_openssh_ed25519_private_key(&cli_seed, &cli_id.public, "cpsec@mote"),
    )
    .unwrap();
    std::fs::write(&src_file, b"hello").unwrap();

    let (_, tcp_port, stop, dh) = spawn_test_daemon(srv_seed, cli_id.public);
    let target = format!("127.0.0.1:{tcp_port}");

    // 2. Client & server reject bad paths (empty, NUL, trailing slash, ".", "..", directory)
    for bad in [
        "",
        "foo\0bar",
        "/tmp/dir/",
        ".",
        "..",
        tmp.to_str().unwrap(),
    ] {
        assert!(
            run_cp_upload(
                src_file.to_str().unwrap(),
                &target,
                bad,
                cli_key_path.to_str().unwrap(),
                srv_pub,
            )
            .is_err(),
            "cp upload must reject bad remote path: {bad:?}"
        );
    }

    // 3. Server rejects downloading a directory (and /dev/null on Unix)
    assert!(
        run_cp_download(
            &target,
            tmp.to_str().unwrap(),
            tmp.join("out_dir.bin").to_str().unwrap(),
            cli_key_path.to_str().unwrap(),
            srv_pub,
        )
        .is_err()
    );
    #[cfg(unix)]
    assert!(
        run_cp_download(
            &target,
            "/dev/null",
            tmp.join("out_devnull.bin").to_str().unwrap(),
            cli_key_path.to_str().unwrap(),
            srv_pub,
        )
        .is_err()
    );

    // 4. Forged non-monotonic chunk offset MUST fail AND leave zero `.tmp` files behind
    let upload_dir = tmp.join("upload_clean");
    std::fs::create_dir_all(&upload_dir).unwrap();
    let dst_file = upload_dir.join("forged.bin");
    {
        let (mut conn, mut keys, mut tb, _) = raw_tcp_handshake(
            tcp_port,
            &cli_id,
            srv_pub,
            [0x55; 16],
            CAP_BULK_CP,
            "cp",
            &[],
        );
        raw_tcp_send_frame(
            &mut conn,
            &mut keys,
            &Mote2Frame::ChanOpen {
                chan_id: 1,
                kind: CHAN_KIND_BULK_CP,
                target_host: dst_file.to_str().unwrap().to_owned(),
                target_port: CP_MODE_UPLOAD,
            },
            3_000,
        );
        raw_tcp_send_frame(
            &mut conn,
            &mut keys,
            &Mote2Frame::ChanData {
                chan_id: 1,
                offset: 0,
                eof: false,
                data: b"abcd".to_vec(),
            },
            3_100,
        );
        // Forged offset 999 instead of 4!
        raw_tcp_send_frame(
            &mut conn,
            &mut keys,
            &Mote2Frame::ChanData {
                chan_id: 1,
                offset: 999,
                eof: true,
                data: b"efgh".to_vec(),
            },
            3_200,
        );
        let mut codec = DictCodec::new();
        assert!(
            raw_tcp_recv_frame(&mut conn, &mut tb, &mut keys, &mut codec, 4_000).is_none(),
            "server must reject non-monotonic cp chunk offset"
        );
    }
    assert!(!dst_file.exists(), "forged upload must not create destination");
    let leftovers: Vec<_> = std::fs::read_dir(&upload_dir).unwrap().collect();
    assert!(
        leftovers.is_empty(),
        "failed cp upload leaked temp files: {leftovers:?}"
    );

    stop.store(true, Ordering::Relaxed);
    let _ = dh.join();
    let _ = std::fs::remove_dir_all(&tmp);
}

/// Security regression: Daemon TCP handshake rejects duplicate `ClientHello2` on a single TCP
/// connection so provisional slot confusion is impossible.
#[test]
fn daemon_tcp_handshake_rejects_duplicate_client_hello() {
    let srv_seed = [0x91; 32];
    let cli_id = IdentityKey::from_seed([0x92; 32]);
    let srv_pub = IdentityKey::from_seed(srv_seed).public;

    let (_, tcp_port, stop, dh) = spawn_test_daemon(srv_seed, cli_id.public);

    let mut conn = TcpStream::connect(("127.0.0.1", tcp_port)).unwrap();
    conn.set_read_timeout(Some(Duration::from_secs(2))).unwrap();

    // Send ClientHello2 #1
    let (_, ch1) = ClientHandshakeV2::start(
        &cli_id,
        srv_pub,
        [0x11; 32],
        [0x12; 32],
        [0x13; 32],
        [0xA1; 16],
        [0u8; 16],
        CAP_ALL_INTERACTIVE,
        "slot1",
        &[],
    )
    .unwrap();
    for f in &ch1 {
        raw_tcp_write_pkt(&mut conn, f);
    }
    // Drain ServerHello2 #1
    let mut tb = TcpFrameBuffer::new();
    let mut reasm = HandshakeReassembler::new();
    let mut rx = [0u8; 4096];
    loop {
        let n = conn.read(&mut rx).unwrap();
        assert!(n > 0);
        let mut got = false;
        for p in tb.push_and_drain(&rx[..n]).unwrap() {
            if reasm.push(1, &p, 1_000).unwrap().is_some() {
                got = true;
                break;
            }
        }
        if got {
            break;
        }
    }

    // Send ClientHello2 #2 on the same TCP connection -> MUST be rejected immediately!
    let (_, ch2) = ClientHandshakeV2::start(
        &cli_id,
        srv_pub,
        [0x21; 32],
        [0x22; 32],
        [0x23; 32],
        [0xA2; 16],
        [0u8; 16],
        CAP_EXEC,
        "slot2",
        &[],
    )
    .unwrap();
    for f in &ch2 {
        let _ = conn.write_all(&encode_tcp_frame(f).unwrap());
    }
    let mut buf = [0u8; 64];
    let n = conn.read(&mut buf).unwrap_or(0);
    assert_eq!(n, 0, "server must close TCP connection on duplicate ClientHello2");

    stop.store(true, Ordering::Relaxed);
    let _ = dh.join();
}

/// Regression: UDP daemon handles duplicate `ClientConfirm2` retransmissions cleanly for active
/// `cid`s, and `-R` releases its listener immediately if the client disconnects before accept.
#[test]
fn udp_duplicate_confirm_retransmit_and_reverse_fwd_disconnect_cleanup() {
    let srv_seed = [0xA1; 32];
    let cli_id = IdentityKey::from_seed([0xA2; 32]);
    let srv_pub = IdentityKey::from_seed(srv_seed).public;

    let (udp_port, tcp_port, stop, dh) = spawn_test_daemon(srv_seed, cli_id.public);

    // 1. UDP handshake + duplicate ClientConfirm2 retransmission
    let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    sock.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let remote = SocketAddr::from(([127, 0, 0, 1], udp_port));
    let nonce = [0xB7; 16];
    let (_, ch0) = ClientHandshakeV2::start(
        &cli_id,
        srv_pub,
        [0x31; 32],
        [0x32; 32],
        [0x33; 32],
        nonce,
        [0u8; 16],
        CAP_ALL_INTERACTIVE,
        "main",
        &[],
    )
    .unwrap();
    for f in &ch0 {
        sock.send_to(f, remote).unwrap();
    }
    let mut rx = [0u8; 2048];
    let (n, _) = sock.recv_from(&mut rx).unwrap();
    assert_eq!(rx[0], PKT_V2_COOKIE_RETRY);
    let (echo_n, cookie) = decode_cookie_retry(&rx[..n]).unwrap();
    assert_eq!(echo_n, nonce);

    let (hs, ch1) = ClientHandshakeV2::start(
        &cli_id,
        srv_pub,
        [0x34; 32],
        [0x35; 32],
        [0x36; 32],
        nonce,
        cookie,
        CAP_ALL_INTERACTIVE,
        "main",
        &[],
    )
    .unwrap();
    for f in &ch1 {
        sock.send_to(f, remote).unwrap();
    }
    let mut reasm = HandshakeReassembler::new();
    let sh_body = loop {
        let (n, _) = sock.recv_from(&mut rx).unwrap();
        assert_eq!(rx[0], PKT_V2_HANDSHAKE_FRAG);
        if let Some((mtype, hsid, body)) = reasm.push(1, &rx[..n], 2_000).unwrap() {
            assert_eq!(mtype, HS2_MSG_SERVER_HELLO);
            assert_eq!(hsid, hs.hs_id);
            break body;
        }
    };
    let (keys, _, cc_frags) = hs.finish(&sh_body, 3_000).unwrap();
    let mut cli_sess = ClientSession::from_v2(keys, srv_pub, cc_frags[0].clone(), 24, 80, 3_000);
    // Send ClientConfirm2 once, then retransmit exact same packet!
    sock.send_to(&cc_frags[0], remote).unwrap();
    std::thread::sleep(Duration::from_millis(25));
    sock.send_to(&cc_frags[0], remote).unwrap();

    // Expect at least one valid encrypted PKT_V2_DATA packet back after duplicate confirm
    let mut got_valid_data = false;
    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline {
        if let Ok((n, _)) = sock.recv_from(&mut rx) {
            if n > 0 && rx[0] == PKT_V2_DATA && cli_sess.on_packet(&rx[..n], 10_000).is_ok() {
                got_valid_data = true;
                break;
            }
        }
    }
    assert!(
        got_valid_data,
        "UDP daemon must respond cleanly after duplicate ClientConfirm2 retransmit"
    );

    // 2. `-R` client disconnect before inbound peer MUST release server listener promptly
    let rev_port = pick_tcp_port();
    {
        let (mut conn, mut keys, mut tb, _) = raw_tcp_handshake(
            tcp_port,
            &cli_id,
            srv_pub,
            [0xC3; 16],
            CAP_PORT_FWD,
            "rfwd",
            &[],
        );
        raw_tcp_send_frame(
            &mut conn,
            &mut keys,
            &Mote2Frame::ChanOpen {
                chan_id: 1,
                kind: CHAN_KIND_REV_FWD,
                target_host: "127.0.0.1".into(),
                target_port: rev_port,
            },
            3_000,
        );
        let mut codec = DictCodec::new();
        let ack = raw_tcp_recv_frame(&mut conn, &mut tb, &mut keys, &mut codec, 4_000);
        assert!(
            matches!(ack, Some(Mote2Frame::ChanData { chan_id: 1, eof: false, .. })),
            "expected -R bind ack"
        );
        // Drop `conn` immediately without any inbound peer connecting
    }
    let mut port_freed = false;
    for _ in 0..30 {
        if TcpListener::bind(("127.0.0.1", rev_port)).is_ok() {
            port_freed = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(
        port_freed,
        "-R server worker did not release listener after client disconnected"
    );

    stop.store(true, Ordering::Relaxed);
    let _ = dh.join();
}

#[cfg(unix)]
#[test]
fn exec_serve_handles_pipelined_stdin_cleanly() {
    let tmp = std::env::temp_dir().join(format!("mote-v02-esrv-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&tmp);
    let cli_key_path = tmp.join("cli.pem");
    let dst_path = tmp.join("esrv_in.bin");

    let srv_seed = [0xB1; 32];
    let cli_seed = [0xB2; 32];
    let srv_id = IdentityKey::from_seed(srv_seed);
    let cli_id = IdentityKey::from_seed(cli_seed);
    let srv_pub = srv_id.public;
    std::fs::write(
        &cli_key_path,
        format_openssh_ed25519_private_key(&cli_seed, &cli_id.public, "esrv@mote"),
    )
    .unwrap();

    let port = pick_tcp_port();
    let srv_thread = std::thread::spawn(move || {
        run_mote2_tcp_exec_server(
            SocketAddr::from(([127, 0, 0, 1], port)),
            srv_id,
            vec![cli_id.public],
            Vec::new(),
        )
        .unwrap();
    });
    std::thread::sleep(Duration::from_millis(40));

    let payload = b"pipelined-stdin-regression-payload-0123456789";
    let rc = run_mote2_tcp_exec_client_with_stdin(
        &format!("127.0.0.1:{port}"),
        cli_key_path.to_str().unwrap(),
        srv_pub,
        &format!("cat > {} && exit 7", dst_path.display()),
        payload,
    )
    .unwrap();
    assert_eq!(rc, 7);
    assert_eq!(std::fs::read(&dst_path).unwrap(), payload);
    srv_thread.join().unwrap();
    let _ = std::fs::remove_dir_all(&tmp);
}
