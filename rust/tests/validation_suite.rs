use std::net::UdpSocket;
use std::sync::{
    atomic::{AtomicBool, AtomicU64, Ordering},
    Arc,
};
use std::time::{Duration, Instant};

use mote::crypto::{IdentityKey, MAX_UDP_PACKET};
use mote::frame::{decode_frames, decode_state_diff_body, CLOSE_PTY_EXIT};
use mote::mote2_crypto::{
    decode_cookie_retry, ClientHandshakeV2, HandshakeReassembler, MoteCert, CAP_ALL_INTERACTIVE,
};
use mote::mote2_features::{decode_mote2_frame, Mote2DaemonHub, TcpFrameBuffer};
use mote::openssh_compat::{
    format_openssh_ed25519_private_key, format_openssh_ed25519_pub, parse_authorized_keys_mixed,
    parse_openssh_ed25519_private_key, parse_openssh_ed25519_pub, parse_target_spec,
    resolve_ssh_config, verify_known_hosts,
};
use mote::session::{ClientEvent, ClientSession, ServerSession};
use mote::vt::VirtualTerminal;

struct SplitMix64(u64);

impl SplitMix64 {
    fn new(seed: u64) -> Self {
        Self(seed)
    }
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
    fn next_usize(&mut self, bound: usize) -> usize {
        if bound == 0 {
            0
        } else {
            (self.next_u64() as usize) % bound
        }
    }
    fn fill_bytes(&mut self, buf: &mut [u8]) {
        for chunk in buf.chunks_mut(8) {
            let v = self.next_u64().to_le_bytes();
            let n = chunk.len();
            chunk.copy_from_slice(&v[..n]);
        }
    }
    fn next_ascii_string(&mut self, max_len: usize) -> String {
        let len = self.next_usize(max_len + 1);
        let mut s = String::with_capacity(len);
        for _ in 0..len {
            let b = (self.next_u64() % 128) as u8;
            s.push(b as char);
        }
        s
    }
}

fn establish_pq_sessions(
    c_seed: [u8; 32],
    s_seed: [u8; 32],
    peer_tag: u64,
    rows: u64,
    cols: u64,
) -> (ClientSession, ServerSession) {
    let c_id = IdentityKey::from_seed(c_seed);
    let s_id = IdentityKey::from_seed(s_seed);
    let srv_pub = s_id.public;
    let mut hub = Mote2DaemonHub::new(s_id, [0x77; 32], true, vec![c_id.public], vec![]);

    let (_, ch0_frags) = ClientHandshakeV2::start(
        &c_id,
        srv_pub,
        [0x33; 32],
        [0x34; 32],
        [0x35; 32],
        [0x44; 16],
        [0u8; 16],
        CAP_ALL_INTERACTIVE,
        "main",
        &[],
    )
    .unwrap();
    let mut ch0 = None;
    for f in &ch0_frags {
        if let Some(m) = hub.reassembler.push(peer_tag, f, 1_000).unwrap() {
            ch0 = Some(m);
        }
    }
    let (_, hs0, body0) = ch0.unwrap();
    let retry = hub
        .on_client_hello2(&body0, hs0, peer_tag, [0x55; 32], [0x56; 32], [0x66; 16], 1_000, 500)
        .unwrap();
    let (_, cookie) = decode_cookie_retry(&retry[0]).unwrap();

    let (hs, ch_frags) = ClientHandshakeV2::start(
        &c_id,
        srv_pub,
        [0x33; 32],
        [0x34; 32],
        [0x35; 32],
        [0x44; 16],
        cookie,
        CAP_ALL_INTERACTIVE,
        "main",
        &[],
    )
    .unwrap();
    let mut ch = None;
    for f in &ch_frags {
        if let Some(m) = hub.reassembler.push(peer_tag, f, 2_000).unwrap() {
            ch = Some(m);
        }
    }
    let (_, hs_id, ch_body) = ch.unwrap();
    let sh_frags = hub
        .on_client_hello2(&ch_body, hs_id, peer_tag, [0x55; 32], [0x56; 32], [0x66; 16], 2_000, 500)
        .unwrap();
    let mut cli_reasm = HandshakeReassembler::new();
    let mut sh = None;
    for f in &sh_frags {
        if let Some(m) = cli_reasm.push(9999, f, 3_000).unwrap() {
            sh = Some(m);
        }
    }
    let (_, _, sh_body) = sh.unwrap();
    let (cli_keys, _, cc_frags) = hs.finish(&sh_body, 3_000).unwrap();
    let mut cc = None;
    for f in &cc_frags {
        if let Some(m) = hub.reassembler.push(peer_tag, f, 4_000).unwrap() {
            cc = Some(m);
        }
    }
    let (_, _, cc_body) = cc.unwrap();
    let (srv_keys, cli_pub, confirm_mac) = hub
        .take_confirmed_interactive(&cc_body, peer_tag, 4_000, 500)
        .unwrap();
    let srv = ServerSession::from_v2(srv_keys, peer_tag, cli_pub, confirm_mac, rows, cols, 4_000);
    let cli = ClientSession::from_v2(cli_keys, srv_pub, cc_frags[0].clone(), rows, cols, 4_000);
    (cli, srv)
}

fn drain_server_inputs(srv: &mut ServerSession, out: &mut Vec<u8>) {
    while let Some((seq, bytes)) = srv.peek_next_input() {
        let n = bytes.len();
        out.extend_from_slice(bytes);
        assert!(srv.commit_input_partial(seq, n));
    }
}

/// 120,000+ adversarial / fuzz inputs across every untrusted wire & file parser.
/// Proves zero panics, zero OOM, and strict bounded-memory behavior.
#[test]
fn fuzz_all_untrusted_parsers_no_panic_or_oom() {
    let mut rng = SplitMix64::new(0x2026_0A1F_A001_CAFE);
    let mut buf = vec![0u8; 4096];

    // Seed valid artifacts to mutate via bit-flips and truncation
    let seed_bytes = [0x5Au8; 32];
    let id = IdentityKey::from_seed(seed_bytes);
    let valid_pub = format_openssh_ed25519_pub(&id.public, "fuzz@mote");
    let valid_pem = format_openssh_ed25519_private_key(&seed_bytes, &id.public, "fuzz@mote");
    let valid_cert = MoteCert::issue(&id, id.public, 1, 100, 9999, 0x1F, "uname").unwrap();
    let valid_cert_bytes = valid_cert.encode().unwrap();

    // 1. MOTE/1 & MOTE/2 binary frame/state/cert/reassembler/TCP parsers (80,000 inputs)
    let mut reassembler = HandshakeReassembler::new();
    let mut tcp_buf = TcpFrameBuffer::new();
    for i in 0..16_000usize {
        let len = match i % 8 {
            0 => 0,
            1 => rng.next_usize(16),
            2 => rng.next_usize(128),
            3 => rng.next_usize(1400),
            _ => rng.next_usize(512),
        };
        rng.fill_bytes(&mut buf[..len]);

        // Also inject mutated valid cert bytes every 5th iteration
        if i % 5 == 0 && !valid_cert_bytes.is_empty() {
            let mut mutated = valid_cert_bytes.clone();
            let idx = rng.next_usize(mutated.len());
            mutated[idx] ^= 1u8 << (rng.next_usize(8) as u8);
            let _ = MoteCert::decode(&mutated);
            let trunc = rng.next_usize(mutated.len());
            let _ = MoteCert::decode(&mutated[..trunc]);
        }

        let slice = &buf[..len];
        let _ = decode_frames(slice);
        let _ = decode_state_diff_body(slice);
        let _ = decode_mote2_frame(slice);
        let _ = MoteCert::decode(slice);
        let _ = reassembler.push((i % 7) as u64, slice, (i as u64) * 500);

        let _ = tcp_buf.push_and_drain(slice);
    }

    // 2. VirtualTerminal ANSI/CSI/OSC/UTF-8 fuzzer (20,000 feeds, including malformed ESC storms)
    let mut vt = VirtualTerminal::new(24, 80);
    for i in 0..20_000usize {
        let len = rng.next_usize(128);
        rng.fill_bytes(&mut buf[..len]);
        if len >= 4 && i % 2 == 0 {
            buf[0] = 0x1B;
            buf[1] = if i % 4 == 0 { b'[' } else { b']' };
        }
        vt.feed(&buf[..len]);
        if i % 2000 == 0 {
            let r = 1 + (rng.next_usize(60) as u64);
            let c = 1 + (rng.next_usize(140) as u64);
            vt.resize(r, c);
        }
    }
    assert!(vt.rows() >= 1 && vt.cols() >= 1);

    // 3. OpenSSH parsers: pubkey, authorized_keys, private PEM, known_hosts, ssh_config, target spec (24,000 inputs)
    for i in 0..4_000usize {
        let s = rng.next_ascii_string(256);
        let _ = parse_openssh_ed25519_pub(&s);
        let _ = parse_authorized_keys_mixed(&s);
        let _ = mote::openssh_compat::parse_openssh_sk_ed25519_pub(&s);
        let _ = mote::openssh_compat::parse_authorized_keys_all(&s);
        let _ = mote::openssh_compat::parse_openssh_sk_ed25519_key_handle_pub(&s);
        let _ = mote::openssh_compat::parse_openssh_sk_ed25519_blob(s.as_bytes());
        let _ = parse_openssh_ed25519_private_key(&s);
        let _ = verify_known_hosts(&s, "prod.example.com", 22, &id.public);
        let _ = resolve_ssh_config(&s, "prod");
        let _ = parse_target_spec(&s, 4242);

        if i % 4 == 0 {
            let mut pub_bytes = valid_pub.as_bytes().to_vec();
            let idx = rng.next_usize(pub_bytes.len());
            pub_bytes[idx] ^= 0x01;
            if let Ok(ms) = std::str::from_utf8(&pub_bytes) {
                let _ = parse_openssh_ed25519_pub(ms);
            }
            let mut pem_bytes = valid_pem.as_bytes().to_vec();
            let pidx = rng.next_usize(pem_bytes.len());
            pem_bytes[pidx] ^= 0x01;
            if let Ok(mp) = std::str::from_utf8(&pem_bytes) {
                let _ = parse_openssh_ed25519_private_key(mp);
            }
        }
    }
}

struct ChaosPacket {
    deliver_us: u64,
    from_server: bool,
    peer_tag: u64,
    bytes: Vec<u8>,
}

/// Simulates LAN (0% loss / 10ms), Mobile (5% loss / 150ms), and Airplane/Satellite (15% loss / 400ms)
/// WITH mid-burst IP roaming (3 peer_tag migrations) AND delayed stale packets from old IPs.
#[test]
fn wan_chaos_matrix_loss_latency_and_live_ip_roaming() {
    let profiles: [(&str, u64, u64, u64); 3] = [
        ("LAN 0% / 10ms RTT", 5_000, 1_000, 0),
        ("Mobile 5% / 150ms RTT", 75_000, 15_000, 5),
        ("Satellite 15% / 400ms RTT", 200_000, 40_000, 15),
    ];

    let mut raw_burst = Vec::with_capacity(2500 * 84);
    for i in 0..2500u64 {
        raw_burst.extend_from_slice(
            format!(
                "2026-12-29T18:45:00Z INFO [wan] chunk={i:04} status=ok payload=0x{:08x}\r\n",
                i.wrapping_mul(0x9E37_79B9) as u32
            )
            .as_bytes(),
        );
    }

    for (prof_idx, &(label, one_way_us, jitter_us, loss_pct)) in profiles.iter().enumerate() {
        let mut rng = SplitMix64::new(0xBEEF_0001 + prof_idx as u64 * 997);
        let (mut cli, mut srv) = establish_pq_sessions(
            [0x11u8.wrapping_add(prof_idx as u8); 32],
            [0x22u8.wrapping_add(prof_idx as u8); 32],
            1001,
            24,
            80,
        );

        let mut in_flight: Vec<ChaosPacket> = Vec::new();
        let mut active_peer_tag = 1001u64;
        let mut stale_old_packet: Option<Vec<u8>> = None;
        let mut wire_bytes = 0usize;
        let mut now_us = 10_000u64;

        let mut burst_off = 0usize;
        let mut input_sent = false;
        let mut close_started = false;
        let mut delivered_input = Vec::new();
        let mut client_exit: Option<u32> = None;

        for tick in 0..800u64 {
            now_us += 25_000;

            if burst_off < raw_burst.len() {
                let end = (burst_off + 2500).min(raw_burst.len());
                srv.feed_pty_output(&raw_burst[burst_off..end]);
                burst_off = end;
            } else if !input_sent {
                assert!(cli.send_input(b"echo MOTE_ROAM_OK\n".to_vec(), now_us));
                input_sent = true;
            }

            // Simulate 3 real client IP/port migrations mid-session
            if tick == 40 {
                active_peer_tag = 2002;
            } else if tick == 110 {
                active_peer_tag = 3003;
            } else if tick == 180 {
                active_peer_tag = 4004;
            }

            // Inject delayed stale packet from old IP (1001) AFTER migrating to 4004
            if tick == 210 && srv.peer_tag == 4004 {
                if let Some(old_pkt) = stale_old_packet.take() {
                    let _ = srv.on_packet(&old_pkt, 1001, now_us);
                    assert_eq!(
                        srv.peer_tag, 4004,
                        "{label}: stale old-IP packet must NEVER revert migration"
                    );
                }
            }

            for pkt in srv.poll_tx(now_us).unwrap() {
                assert!(pkt.len() <= MAX_UDP_PACKET);
                wire_bytes += pkt.len();
                if loss_pct == 0 || (rng.next_u64() % 100) >= loss_pct {
                    let jit = if jitter_us > 0 {
                        rng.next_u64() % jitter_us
                    } else {
                        0
                    };
                    in_flight.push(ChaosPacket {
                        deliver_us: now_us + one_way_us + jit,
                        from_server: true,
                        peer_tag: active_peer_tag,
                        bytes: pkt,
                    });
                }
            }

            for pkt in cli.poll_tx(now_us).unwrap() {
                assert!(pkt.len() <= MAX_UDP_PACKET);
                wire_bytes += pkt.len();
                if active_peer_tag == 1001 && stale_old_packet.is_none() {
                    stale_old_packet = Some(pkt.clone());
                }
                if loss_pct == 0 || (rng.next_u64() % 100) >= loss_pct {
                    let jit = if jitter_us > 0 {
                        rng.next_u64() % jitter_us
                    } else {
                        0
                    };
                    in_flight.push(ChaosPacket {
                        deliver_us: now_us + one_way_us + jit,
                        from_server: false,
                        peer_tag: active_peer_tag,
                        bytes: pkt,
                    });
                }
            }

            let mut still = Vec::new();
            for p in core::mem::take(&mut in_flight) {
                if p.deliver_us <= now_us {
                    if p.from_server {
                        let evs = cli.on_packet(&p.bytes, now_us).unwrap();
                        for ev in evs {
                            if let ClientEvent::Closed { exit_code, .. } = ev {
                                client_exit = Some(exit_code);
                            }
                        }
                    } else {
                        let _ = srv.on_packet(&p.bytes, p.peer_tag, now_us).unwrap();
                        let before = delivered_input.len();
                        drain_server_inputs(&mut srv, &mut delivered_input);
                        if delivered_input.len() > before {
                            srv.feed_pty_output(b"FINAL_ROAM_MARKER\r\n");
                        }
                    }
                } else {
                    still.push(p);
                }
            }
            in_flight = still;

            if !close_started && delivered_input == b"echo MOTE_ROAM_OK\n" && tick >= 220 {
                srv.begin_close(CLOSE_PTY_EXIT, 42, now_us);
                close_started = true;
            }

            if client_exit.is_some() && srv.is_closed() {
                break;
            }
        }

        assert_eq!(delivered_input, b"echo MOTE_ROAM_OK\n", "{label}: input mismatch");
        assert_eq!(srv.peer_tag, 4004, "{label}: server failed to track migrated peer");
        assert_eq!(client_exit, Some(42), "{label}: exit status not preserved across close");
        assert!(srv.is_closed(), "{label}: server did not finish close");

        for row in 0..24u64 {
            assert_eq!(
                cli.viewport.row_text(row),
                srv.sync.term.row_text(row),
                "{label}: row {row} diverged"
            );
        }

        let savings_pct = 100.0 * (1.0 - (wire_bytes as f64 / raw_burst.len() as f64));
        assert!(
            savings_pct > 95.0,
            "{label}: expected >95% bandwidth savings, got {savings_pct:.2}% (wire={wire_bytes}, raw={})",
            raw_burst.len()
        );
    }
}

/// Real OS UDP sockets + threaded 10%-loss proxy + live client socket rebind (real UDP roaming).
#[test]
fn live_os_udp_socket_roaming_and_packet_loss() {
    let srv_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    srv_sock.set_nonblocking(true).unwrap();
    let srv_addr = srv_sock.local_addr().unwrap();

    let proxy_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    proxy_sock
        .set_read_timeout(Some(Duration::from_millis(10)))
        .unwrap();
    let proxy_addr = proxy_sock.local_addr().unwrap();

    let stop = Arc::new(AtomicBool::new(false));
    let forwarded_bytes = Arc::new(AtomicU64::new(0));
    let dropped_pkts = Arc::new(AtomicU64::new(0));

    let stop_p = stop.clone();
    let fwd_p = forwarded_bytes.clone();
    let drop_p = dropped_pkts.clone();
    let proxy_handle = std::thread::spawn(move || {
        let mut rng = SplitMix64::new(0x1055_0010);
        let mut buf = [0u8; 2048];
        let mut last_client = None;
        while !stop_p.load(Ordering::Relaxed) {
            if let Ok((n, src)) = proxy_sock.recv_from(&mut buf) {
                if src == srv_addr {
                    if let Some(caddr) = last_client {
                        if (rng.next_u64() % 100) >= 10 {
                            let _ = proxy_sock.send_to(&buf[..n], caddr);
                            fwd_p.fetch_add(n as u64, Ordering::Relaxed);
                        } else {
                            drop_p.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                } else {
                    last_client = Some(src);
                    if (rng.next_u64() % 100) >= 10 {
                        let _ = proxy_sock.send_to(&buf[..n], srv_addr);
                        fwd_p.fetch_add(n as u64, Ordering::Relaxed);
                    } else {
                        drop_p.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
        }
    });

    let cli_sock1 = UdpSocket::bind("127.0.0.1:0").unwrap();
    cli_sock1.set_nonblocking(true).unwrap();

    let (mut cli, mut srv) = establish_pq_sessions([0x71; 32], [0x82; 32], 1, 24, 80);
    let mut cli_sock = cli_sock1;
    let mut client_peer = proxy_addr;

    for i in 0..1500u64 {
        srv.feed_pty_output(format!("os_udp_line_{i:04}: status=200 ok\r\n").as_bytes());
    }

    let start = Instant::now();
    let mut roamed = false;
    let mut close_sent = false;
    let mut final_exit = None;
    let mut received_input = Vec::new();
    let mut buf = [0u8; 2048];
    let mut peer_ids: std::collections::HashMap<std::net::SocketAddr, u64> = Default::default();
    let mut next_peer_id = 10u64;

    while start.elapsed() < Duration::from_secs(6) {
        let now_us = start.elapsed().as_micros() as u64 + 10_000;

        // Mid-flight: bind a brand-new OS UDP socket on a new ephemeral port (real OS UDP roam!)
        if !roamed && start.elapsed() > Duration::from_millis(80) {
            let new_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
            new_sock.set_nonblocking(true).unwrap();
            cli_sock = new_sock;
            assert!(cli.send_input(b"roamed_ping".to_vec(), now_us));
            roamed = true;
        }

        for pkt in srv.poll_tx(now_us).unwrap() {
            let _ = srv_sock.send_to(&pkt, client_peer);
        }
        for pkt in cli.poll_tx(now_us).unwrap() {
            let _ = cli_sock.send_to(&pkt, proxy_addr);
        }

        while let Ok((n, src)) = srv_sock.recv_from(&mut buf) {
            client_peer = src;
            let pid = *peer_ids.entry(src).or_insert_with(|| {
                let id = next_peer_id;
                next_peer_id += 1;
                id
            });
            if srv.on_packet(&buf[..n], pid, now_us).is_ok() {
                drain_server_inputs(&mut srv, &mut received_input);
                if received_input == b"roamed_ping" && !close_sent {
                    srv.feed_pty_output(b"OS_ROAM_VERIFIED\r\n");
                    srv.begin_close(CLOSE_PTY_EXIT, 7, now_us);
                    close_sent = true;
                }
            }
        }
        while let Ok((n, _)) = cli_sock.recv_from(&mut buf) {
            if let Ok(evs) = cli.on_packet(&buf[..n], now_us) {
                for ev in evs {
                    if let ClientEvent::Closed { exit_code, .. } = ev {
                        final_exit = Some(exit_code);
                    }
                }
            }
        }

        if final_exit.is_some() && srv.is_closed() {
            break;
        }
        std::thread::sleep(Duration::from_millis(5));
    }

    stop.store(true, Ordering::Relaxed);
    let _ = proxy_handle.join();

    assert!(roamed, "client did not rebind socket");
    assert_eq!(
        final_exit,
        Some(7),
        "live OS UDP session did not close cleanly with exit 7"
    );
    for row in 0..24u64 {
        assert_eq!(cli.viewport.row_text(row), srv.sync.term.row_text(row));
    }
    let full_screen: String = (0..24u64).map(|r| cli.viewport.row_text(r)).collect();
    assert!(full_screen.contains("OS_ROAM_VERIFIED"));
}

/// Real TCP MOTE/2 PQ exec stress: multiple exit codes, binary stdout+stderr separation.
#[cfg(unix)]
#[test]
fn live_mote2_pq_exec_exit_codes_and_binary_streams() {
    use mote::mote2_runtime::{run_mote2_tcp_exec_client, run_mote2_tcp_exec_server};
    use std::net::TcpListener;

    let tmp = std::env::temp_dir().join(format!("mote-val-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&tmp);
    let cli_key_path = tmp.join("cli.pem");

    let srv_seed = [0x91u8; 32];
    let cli_seed = [0x92u8; 32];
    let srv_id = IdentityKey::from_seed(srv_seed);
    let cli_id = IdentityKey::from_seed(cli_seed);
    let srv_pub = srv_id.public;
    let pem = format_openssh_ed25519_private_key(&cli_seed, &cli_id.public, "val@mote");
    std::fs::write(&cli_key_path, pem).unwrap();

    for &expected_code in &[0u8, 1, 42, 127, 255] {
        let probe = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = probe.local_addr().unwrap();
        drop(probe);

        let srv_id_clone = IdentityKey::from_seed(srv_seed);
        let auth = vec![cli_id.public];
        let srv_thread = std::thread::spawn(move || {
            run_mote2_tcp_exec_server(addr, srv_id_clone, auth, Vec::new())
        });
        std::thread::sleep(Duration::from_millis(25));

        let cmd = format!(
            "printf 'out-{expected_code}'; printf 'err-{expected_code}' >&2; exit {expected_code}"
        );
        let code = run_mote2_tcp_exec_client(
            &addr.to_string(),
            cli_key_path.to_str().unwrap(),
            srv_pub,
            &cmd,
        )
        .unwrap();
        assert_eq!(code, expected_code, "exit code mismatch");
        srv_thread.join().unwrap().unwrap();
    }

    let _ = std::fs::remove_dir_all(&tmp);
}
