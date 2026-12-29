use mote::crypto::{IdentityKey, ReplayWindow, MAX_UDP_PACKET};
use mote::frame::{
    decode_state_diff_body, encode_frame, encode_state_diff_body, Frame, RowDiff, RunDiff,
    RunStyle, StateDiff, ATTR_HIDDEN, ATTR_REVERSE, ATTR_STRIKE, CLOSE_PTY_EXIT, SIG_INT, SIG_QUIT,
};
use mote::mote2_crypto::{
    decode_cookie_retry, ClientHandshakeV2, HandshakeReassembler, Mote2CryptoError, SealV2Flags,
    CAP_ALL_INTERACTIVE,
};
use mote::mote2_features::Mote2DaemonHub;
use mote::session::{ClientEvent, ClientSession, Lifecycle, ServerSession};
use mote::sync::{apply_state_diff, render_viewport_ansi, PredictiveEcho, StateSyncServer, ViewportState};
use mote::varint::{decode_varint, encode_varint, zigzag_decode, zigzag_encode, CodecError};
use mote::vt::VirtualTerminal;

struct SimRng(u64);
impl SimRng {
    fn new(seed: u64) -> Self {
        Self(if seed == 0 { 0x9E3779B97F4A7C15 } else { seed })
    }
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545F4914F6CDD1D)
    }
    fn chance_pct(&mut self, pct: u64) -> bool {
        pct > 0 && (self.next_u64() % 100) < pct
    }
}

struct InFlight {
    deliver_us: u64,
    from_server: bool,
    peer_tag: u64,
    bytes: Vec<u8>,
}

struct SimLink {
    one_way_us: u64,
    jitter_us: u64,
    loss_pct: u64,
    bw_kbps: u64,
    client_peer_tag: u64,
    dropped: u64,
    next_c2s_us: u64,
    next_s2c_us: u64,
    queue: Vec<InFlight>,
    rng: SimRng,
}

impl SimLink {
    fn new(one_way_us: u64, jitter_us: u64, loss_pct: u64, bw_kbps: u64, seed: u64) -> Self {
        Self {
            one_way_us,
            jitter_us,
            loss_pct,
            bw_kbps,
            client_peer_tag: 1001,
            dropped: 0,
            next_c2s_us: 0,
            next_s2c_us: 0,
            queue: Vec::new(),
            rng: SimRng::new(seed),
        }
    }

    fn enqueue(&mut self, now_us: u64, from_server: bool, pkt: Vec<u8>) {
        assert!(pkt.len() <= MAX_UDP_PACKET, "MTU exceeded: {}", pkt.len());
        if self.rng.chance_pct(self.loss_pct) {
            self.dropped += 1;
            return;
        }
        let ser_us = if self.bw_kbps > 0 {
            (pkt.len() as u64 * 8000) / self.bw_kbps
        } else {
            0
        };
        let start_tx = if from_server {
            let s = now_us.max(self.next_s2c_us);
            self.next_s2c_us = s + ser_us;
            s
        } else {
            let s = now_us.max(self.next_c2s_us);
            self.next_c2s_us = s + ser_us;
            s
        };
        let jitter = if self.jitter_us > 0 {
            self.rng.next_u64() % self.jitter_us
        } else {
            0
        };
        self.queue.push(InFlight {
            deliver_us: start_tx + ser_us + self.one_way_us + jitter,
            from_server,
            peer_tag: self.client_peer_tag,
            bytes: pkt,
        });
    }

    fn drain_ready(&mut self, now_us: u64) -> Vec<InFlight> {
        let mut ready = Vec::new();
        let mut remain = Vec::new();
        for item in core::mem::take(&mut self.queue) {
            if item.deliver_us <= now_us {
                ready.push(item);
            } else {
                remain.push(item);
            }
        }
        self.queue = remain;
        ready
    }
}

fn seed(b: u8) -> [u8; 32] {
    core::array::from_fn(|i| b ^ (i as u8))
}

fn nonce(b: u8) -> [u8; 16] {
    core::array::from_fn(|i| b ^ (i as u8))
}

fn reassemble_all(
    reasm: &mut HandshakeReassembler,
    peer_tag: u64,
    frags: &[Vec<u8>],
    now_us: u64,
) -> (u8, u64, Vec<u8>) {
    let mut out = None;
    for f in frags {
        if let Some(m) = reasm.push(peer_tag, f, now_us).unwrap() {
            out = Some(m);
        }
    }
    out.expect("reassembled handshake message")
}

fn setup_pair(rows: u64, cols: u64) -> (ClientSession, ServerSession) {
    let c_id = IdentityKey::from_seed(seed(0x11));
    let s_id = IdentityKey::from_seed(seed(0x22));
    let srv_pub = s_id.public;
    let mut hub = Mote2DaemonHub::new(s_id, seed(0x77), true, vec![c_id.public], vec![]);

    // 1. Stateless cookie challenge
    let (_, ch0_frags) = ClientHandshakeV2::start(
        &c_id,
        srv_pub,
        seed(0x33),
        seed(0x34),
        seed(0x35),
        nonce(0x55),
        [0u8; 16],
        CAP_ALL_INTERACTIVE,
        "main",
        &[],
    )
    .unwrap();
    let (_, hs0, body0) = reassemble_all(&mut hub.reassembler, 1001, &ch0_frags, 1000);
    let retry = hub
        .on_client_hello2(&body0, hs0, 1001, seed(0x44), seed(0x45), nonce(0x66), 1000, 500)
        .unwrap();
    let (_, cookie) = decode_cookie_retry(&retry[0]).unwrap();

    // 2. Full PQ handshake with valid cookie
    let (hs, ch_frags) = ClientHandshakeV2::start(
        &c_id,
        srv_pub,
        seed(0x33),
        seed(0x34),
        seed(0x35),
        nonce(0x55),
        cookie,
        CAP_ALL_INTERACTIVE,
        "main",
        &[],
    )
    .unwrap();
    let (_, hs_id, ch_body) = reassemble_all(&mut hub.reassembler, 1001, &ch_frags, 2000);
    let sh_frags = hub
        .on_client_hello2(&ch_body, hs_id, 1001, seed(0x44), seed(0x45), nonce(0x66), 2000, 500)
        .unwrap();
    let mut cli_reasm = HandshakeReassembler::new();
    let (_, _, sh_body) = reassemble_all(&mut cli_reasm, 2002, &sh_frags, 3000);
    let (cli_keys, _, cc_frags) = hs.finish(&sh_body, 3000).unwrap();
    let (_, _, cc_body) = reassemble_all(&mut hub.reassembler, 1001, &cc_frags, 4000);
    let (srv_keys, cli_pub, confirm_mac) = hub
        .take_confirmed_interactive(&cc_body, 1001, 4000, 500)
        .unwrap();
    let srv = ServerSession::from_v2(srv_keys, 1001, cli_pub, confirm_mac, rows, cols, 4000);
    let cli = ClientSession::from_v2(cli_keys, srv_pub, cc_frags[0].clone(), rows, cols, 4000);
    (cli, srv)
}

fn commit_server(srv: &mut ServerSession) -> (Vec<Vec<u8>>, Vec<u8>) {
    let mut ins = Vec::new();
    let mut sigs = Vec::new();
    while let Some((seq, code)) = srv.peek_next_signal() {
        if srv.commit_signal(seq) {
            sigs.push(code);
        }
    }
    if let Some((rseq, rows, cols)) = srv.peek_pending_resize() {
        srv.commit_resize(rseq, rows, cols);
    }
    while let Some((seq, b)) = srv.peek_next_input() {
        let owned = b.to_vec();
        if srv.commit_input_partial(seq, owned.len()) {
            ins.push(owned);
        }
    }
    (ins, sigs)
}

fn pump(
    cli: &mut ClientSession,
    srv: &mut ServerSession,
    link: &mut SimLink,
    now_us: &mut u64,
    steps: usize,
    step_us: u64,
) -> (Vec<Vec<u8>>, Vec<u8>, Vec<ClientEvent>) {
    let mut ins = Vec::new();
    let mut sigs = Vec::new();
    let mut cevs = Vec::new();
    for _ in 0..steps {
        for p in link.drain_ready(*now_us) {
            if p.from_server {
                cevs.extend(cli.on_packet(&p.bytes, *now_us).unwrap());
            } else {
                srv.on_packet(&p.bytes, p.peer_tag, *now_us).unwrap();
                let (i, s) = commit_server(srv);
                ins.extend(i);
                sigs.extend(s);
            }
        }
        for pkt in srv.poll_tx(*now_us).unwrap() {
            link.enqueue(*now_us, true, pkt);
        }
        for pkt in cli.poll_tx(*now_us).unwrap() {
            link.enqueue(*now_us, false, pkt);
        }
        *now_us += step_us;
    }
    (ins, sigs, cevs)
}

fn feed_random_rows(srv: &mut ServerSession, rows: usize, cols: usize, s: u64) {
    let mut rng = SimRng::new(s);
    let mut buf = Vec::with_capacity(rows * (cols + 2));
    for _ in 0..rows {
        for _ in 0..cols {
            buf.push(33 + (rng.next_u64() % 90) as u8);
        }
        buf.extend_from_slice(b"\r\n");
    }
    srv.feed_pty_output(&buf);
}

#[test]
fn varint_canonical_and_zigzag() {
    let mut rng = SimRng::new(1337);
    for _ in 0..1000 {
        let v = rng.next_u64();
        let mut buf = Vec::new();
        encode_varint(&mut buf, v);
        let mut pos = 0;
        assert_eq!(decode_varint(&buf, &mut pos).unwrap(), v);
        assert_eq!(pos, buf.len());
        let s = v as i64;
        assert_eq!(zigzag_decode(zigzag_encode(s)), s);
    }
    let mut pos = 0;
    assert_eq!(decode_varint(&[0x80, 0x00], &mut pos), Err(CodecError::NonCanonicalVarint));
}

#[test]
fn anti_replay_window_invariants() {
    let mut rng = SimRng::new(4242);
    for _ in 0..200 {
        let mut w = ReplayWindow::new();
        assert!(!w.would_accept(0));
        for _ in 0..50 {
            let p = (rng.next_u64() % 120) + 1;
            let expected = w.would_accept(p);
            assert_eq!(w.accept(p).is_ok(), expected);
            assert!(!w.would_accept(p));
        }
    }
}

#[test]
fn handshake_auth_pinning_provisional_budget_and_replay() {
    let c_id = IdentityKey::from_seed(seed(0x11));
    let rogue = IdentityKey::from_seed(seed(0x99));
    let s_id = IdentityKey::from_seed(seed(0x22));
    let wrong_s = IdentityKey::from_seed(seed(0x88));
    let srv_pub = s_id.public;
    let mut hub = Mote2DaemonHub::new(s_id, seed(0x77), false, vec![c_id.public], vec![]);

    let (_, rch_frags) = ClientHandshakeV2::start(
        &rogue,
        srv_pub,
        seed(0x31),
        seed(0x32),
        seed(0x33),
        nonce(0x51),
        [0u8; 16],
        CAP_ALL_INTERACTIVE,
        "main",
        &[],
    )
    .unwrap();
    let (_, rhs_id, rbody) = reassemble_all(&mut hub.reassembler, 10, &rch_frags, 100);
    assert_eq!(
        hub.on_client_hello2(&rbody, rhs_id, 10, seed(0x41), seed(0x42), nonce(0x61), 100, 500),
        Err(Mote2CryptoError::UnauthorizedPeer)
    );
    assert!(hub.provisional.is_empty());

    let (hs, ch_frags) = ClientHandshakeV2::start(
        &c_id,
        srv_pub,
        seed(0x32),
        seed(0x33),
        seed(0x34),
        nonce(0x52),
        [0u8; 16],
        CAP_ALL_INTERACTIVE,
        "main",
        &[],
    )
    .unwrap();
    let (_, hs_id, ch_body) = reassemble_all(&mut hub.reassembler, 10, &ch_frags, 200);
    let sh1 = hub
        .on_client_hello2(&ch_body, hs_id, 10, seed(0x42), seed(0x43), nonce(0x62), 200, 500)
        .unwrap();
    let sh2 = hub
        .on_client_hello2(&ch_body, hs_id, 10, seed(0x43), seed(0x44), nonce(0x63), 300, 500)
        .unwrap();
    assert_eq!(sh1, sh2);

    let mut cli_reasm = HandshakeReassembler::new();
    let (_, _, sh_body) = reassemble_all(&mut cli_reasm, 20, &sh1, 600);

    let (whs, _) = ClientHandshakeV2::start(
        &c_id,
        wrong_s.public,
        seed(0x32),
        seed(0x33),
        seed(0x34),
        nonce(0x52),
        [0u8; 16],
        CAP_ALL_INTERACTIVE,
        "main",
        &[],
    )
    .unwrap();
    assert!(matches!(
        whs.finish(&sh_body, 600),
        Err(Mote2CryptoError::ServerIdentityMismatch)
    ));

    let (_cli_keys, _, cc_frags) = hs.finish(&sh_body, 600).unwrap();
    let (_, _, cc_body) = reassemble_all(&mut hub.reassembler, 10, &cc_frags, 700);
    let _ = hub.take_confirmed_interactive(&cc_body, 10, 700, 500).unwrap();
    assert!(hub.provisional.is_empty());
    assert_eq!(
        hub.on_client_hello2(&ch_body, hs_id, 10, seed(0x46), seed(0x47), nonce(0x66), 800, 500),
        Err(Mote2CryptoError::HandshakeReplay)
    );
}

#[test]
fn ordered_input_and_independent_signal_frontiers() {
    let (mut cli, mut srv) = setup_pair(24, 80);
    assert!(cli.send_input(b"abc".to_vec(), 1000));
    let _p1_dropped = cli.poll_tx(1000).unwrap();
    assert!(cli.send_input(b"def".to_vec(), 2000));
    let p2 = cli.poll_tx(2000).unwrap();

    srv.on_packet(&p2[0], 1001, 3000).unwrap();
    assert!(srv.peek_next_input().is_none());
    let s_ack = srv.poll_tx(3000).unwrap();

    assert!(cli.send_signal(SIG_INT, 3500));
    let _dropped_sig = cli.poll_tx(3500).unwrap();
    cli.on_packet(&s_ack[0], 4000).unwrap();
    assert_eq!(cli.acked_sig_seq, 0);

    for pkt in cli.poll_tx(300_000).unwrap() {
        srv.on_packet(&pkt, 1001, 310_000).unwrap();
    }
    let (ins, sigs) = commit_server(&mut srv);
    assert_eq!(ins, vec![b"abc".to_vec(), b"def".to_vec()]);
    assert_eq!(sigs, vec![SIG_INT]);
}

#[test]
fn retry_same_transfer_id_and_large_viewport_under_loss() {
    // 1. Alternating lost chunks on same transfer converge on round 1!
    let (mut cli, mut srv) = setup_pair(42, 130);
    feed_random_rows(&mut srv, 40, 110, 765);
    for k in 0..6u64 {
        let t = 10_000 + k * 1_300_000;
        let pkts = srv.poll_tx(t).unwrap();
        assert!(pkts.len() > 1);
        for (i, p) in pkts.iter().enumerate() {
            if i != (k % 2) as usize {
                cli.on_packet(p, t + 1000).unwrap();
            }
        }
        if cli.viewport.gen == srv.sync.current_gen {
            break;
        }
    }
    assert_eq!(cli.viewport.gen, srv.sync.current_gen);

    // 2. 120x800 high-entropy viewport under 15% loss + 400ms RTT converges!
    let (mut cli2, mut srv2) = setup_pair(120, 800);
    feed_random_rows(&mut srv2, 110, 790, 765);
    let mut link = SimLink::new(200_000, 0, 15, 0, 888);
    let mut now = 10_000;
    pump(&mut cli2, &mut srv2, &mut link, &mut now, 1000, 10_000);
    assert_eq!(cli2.viewport.gen, srv2.sync.current_gen);

    // 3. 400x1000 giant printable viewport emits cleanly
    let (mut cli3, mut srv3) = setup_pair(400, 1000);
    feed_random_rows(&mut srv3, 390, 990, 765);
    let pkts = srv3.poll_tx(10_000).unwrap();
    assert!(!pkts.is_empty());
    assert!(srv3.stats.diffs_sent > 0);
    let mut ack_raw = Vec::new();
    encode_frame(
        &Frame::Ack {
            ack_pkt_num: 1,
            ack_state_gen: srv3.sync.current_gen,
            ack_input_seq: 0,
            ack_sig_seq: 0,
            ack_resize_seq: 0,
            rtt_echo_ts_us: 0,
        },
        &mut ack_raw,
    );
    let mut ack_pkt = Vec::new();
    cli3.keys
        .seal_packet_into(
            SealV2Flags {
                is_server: false,
                compressed: false,
            },
            &ack_raw,
            &mut ack_pkt,
        )
        .unwrap();
    srv3.on_packet(&ack_pkt, 1001, 12_000).unwrap();
    assert_eq!(srv3.sync.acked_gen, srv3.sync.current_gen);
}

#[test]
fn close_requires_final_generation_and_preserves_exit_status() {
    let (mut cli, mut srv) = setup_pair(42, 130);
    for p in srv.poll_tx(10_000).unwrap() {
        cli.on_packet(&p, 11_000).unwrap();
    }
    for ack in cli.poll_tx(12_000).unwrap() {
        srv.on_packet(&ack, 1001, 13_000).unwrap();
    }
    feed_random_rows(&mut srv, 40, 110, 765);
    srv.feed_pty_output(b"LAST_MARK");
    srv.begin_close(CLOSE_PTY_EXIT, 17, 14_000);
    let final_pkts = srv.poll_tx(14_000).unwrap();
    assert!(final_pkts.len() > 1);
    // Drop packet 0 -> client MUST NOT close before final generation completes!
    for p in &final_pkts[1..] {
        cli.on_packet(p, 15_000).unwrap();
    }
    assert!(!cli.is_closed());
    // Now deliver missing packet 0 -> client applies final gen and closes with exit code 17!
    cli.on_packet(&final_pkts[0], 16_000).unwrap();
    assert!(cli.is_closed());
    assert_eq!(cli.viewport.gen, srv.sync.current_gen);
    assert_eq!(
        cli.lifecycle,
        Lifecycle::Closed {
            reason: CLOSE_PTY_EXIT,
            exit_code: 17
        }
    );
}

#[test]
fn rendering_safety_last_column_and_hidden_redaction() {
    // 1. Control-char injection rejected on wire
    let evil = StateDiff {
        base_gen: 0,
        target_gen: 1,
        echo_input_seq: 0,
        rows: 24,
        cols: 80,
        alt_screen: false,
        full_sync: true,
        cursor_visible: true,
        allow_predict: false,
        cursor_row: 0,
        cursor_col: 0,
        cursor_shape: 0,
        scrollback_len: 0,
        scroll_delta: 0,
        dirty_rows: vec![RowDiff {
            row_idx: 0,
            wrapped: false,
            runs: vec![RunDiff {
                start_col: 0,
                end_col: 5,
                style: RunStyle::default(),
                text: "a\x1b[2J".into(),
            }],
        }],
    };
    let mut b = Vec::new();
    encode_state_diff_body(&evil, &mut b);
    assert_eq!(decode_state_diff_body(&b), Err(CodecError::ControlCharInText));

    // 2. Last column not erased (N7)
    let mut s = StateSyncServer::new(3, 5);
    s.feed(b"ABCDE");
    let (d, c) = s.prepare_diff(0);
    s.mark_emitted(c);
    let mut vp = ViewportState::empty(3, 5);
    assert!(apply_state_diff(&mut vp, &d));
    let mut ansi = String::new();
    render_viewport_ansi(&vp, &PredictiveEcho::new(), &mut ansi);
    let mut local = VirtualTerminal::new(3, 5);
    local.feed(ansi.as_bytes());
    assert_eq!(local.row_text(0), "ABCDE");

    // 3. Concealed text suppressed in live render AND scrollback (R9)
    let mut s2 = StateSyncServer::new(2, 40);
    s2.feed(b"\x1b[8mSECRET\x1b[0m\r\n1\r\n2\r\n");
    let sb = s2.fetch_scrollback(0, 2);
    assert!(!sb.is_empty() && !sb[0].contains("SECRET"));

    let mut vp2 = ViewportState::empty(2, 40);
    vp2.grid[0].runs.push(RunDiff {
        start_col: 0,
        end_col: 6,
        style: RunStyle {
            attrs: ATTR_HIDDEN,
            ..Default::default()
        },
        text: "SECRET".into(),
    });
    vp2.grid[1].runs.push(RunDiff {
        start_col: 0,
        end_col: 3,
        style: RunStyle {
            attrs: ATTR_REVERSE | ATTR_STRIKE,
            ..Default::default()
        },
        text: "REV".into(),
    });
    let mut out = String::new();
    render_viewport_ansi(&vp2, &PredictiveEcho::new(), &mut out);
    assert!(!out.contains("SECRET"));
    assert!(out.contains(";7;9mREV"));
}

#[test]
fn roaming_monotonic_signal_window_and_scrollback_paging() {
    let (mut cli, mut srv) = setup_pair(24, 80);
    assert!(cli.send_input(b"1".to_vec(), 1000));
    let p1 = cli.poll_tx(1000).unwrap();
    assert!(cli.send_input(b"2".to_vec(), 2000));
    let p2 = cli.poll_tx(2000).unwrap();
    assert!(cli.send_input(b"3".to_vec(), 3000));
    let p3 = cli.poll_tx(3000).unwrap();
    assert!(cli.send_input(b"4".to_vec(), 4000));
    let p4 = cli.poll_tx(4000).unwrap();

    srv.on_packet(&p1[0], 2002, 5000).unwrap();
    srv.on_packet(&p4[0], 2002, 6000).unwrap();
    srv.on_packet(&p2[0], 1001, 7000).unwrap();
    srv.on_packet(&p3[0], 1001, 8000).unwrap();
    assert_eq!(srv.peer_tag, 2002);

    // Signal window bounded admission & recovery
    assert!(!cli.send_signal(50, 9000));
    for _ in 0..32 {
        assert!(cli.send_signal(SIG_INT, 9000));
    }
    assert!(!cli.send_signal(SIG_INT, 9000));
    let mut link = SimLink::new(1000, 0, 0, 0, 888);
    let mut now = 10_000;
    let (_, sigs, _) = pump(&mut cli, &mut srv, &mut link, &mut now, 60, 10_000);
    assert_eq!(sigs.len(), 32);
    assert!(cli.send_signal(SIG_QUIT, now));
    let (_, later, _) = pump(&mut cli, &mut srv, &mut link, &mut now, 60, 10_000);
    assert_eq!(later, vec![SIG_QUIT]);
    assert_eq!(cli.acked_sig_seq, 33);

    // MTU-split scrollback paging
    feed_random_rows(&mut srv, 50, 79, 765);
    pump(&mut cli, &mut srv, &mut link, &mut now, 40, 10_000);
    let _ = cli.request_scrollback(0, 23);
    let (_, _, evs) = pump(&mut cli, &mut srv, &mut link, &mut now, 120, 10_000);
    let got: usize = evs
        .iter()
        .map(|e| match e {
            ClientEvent::ScrollbackReceived { lines, .. } => lines.len(),
            _ => 0,
        })
        .sum();
    assert_eq!(got, 23);
}

#[test]
fn log_flood_coalescing_over_95_pct_savings_under_15_pct_loss() {
    let (mut cli, mut srv) = setup_pair(24, 80);
    let mut link = SimLink::new(200_000, 30_000, 15, 64, 777);
    let mut now = 10_000;
    for i in 0..1000u64 {
        let line = format!("INFO [worker] compiling module_{i} status=200 latency_ms={}\r\n", i % 97);
        srv.feed_pty_output(line.as_bytes());
        if i % 50 == 0 {
            pump(&mut cli, &mut srv, &mut link, &mut now, 1, 20_000);
        }
    }
    link.client_peer_tag = 5555;
    pump(&mut cli, &mut srv, &mut link, &mut now, 450, 20_000);
    for r in 0..24u64 {
        assert_eq!(cli.viewport.row_text(r), srv.sync.term.row_text(r));
    }
    assert!(srv.stats.wire_bytes_tx * 20 < srv.sync.raw_bytes_fed);
    assert!(srv.stats.roam_migrations >= 1);
}

#[test]
fn vt_ring_buffer_scrollback_compaction_styles_unicode_and_resize() {
    let mut vt = VirtualTerminal::new(5, 20);
    // Feed styled text, wide CJK chars, hidden text, and scroll past DEFAULT_SCROLLBACK_LIMIT
    vt.feed(b"\x1b[31;1mRED\x1b[0m \xe4\xb8\xad\xe6\x96\x87 \x1b[8mPW\x1b[0m\r\n");
    assert_eq!(vt.row_text(0), "RED \u{4e2d}\u{6587}   ");

    // Erase in line modes
    vt.feed(b"0123456789\x1b[1;5H\x1b[0K");
    assert_eq!(vt.row_text(0), "RED");
    vt.feed(b"\x1b[2;1Habcdefghij\x1b[2;4H\x1b[1K");
    assert_eq!(vt.row_text(1), "    efghij");

    // Partial scroll region + reverse index + scroll up/down
    vt.feed(b"\x1b[2J\x1b[1;1HL0\r\nL1\r\nL2\r\nL3\r\nL4");
    vt.feed(b"\x1b[2;4r\x1b[2;1H\x1bM");
    assert_eq!(vt.row_text(0), "L0");
    assert_eq!(vt.row_text(1), "");
    assert_eq!(vt.row_text(2), "L1");
    assert_eq!(vt.row_text(3), "L2");
    assert_eq!(vt.row_text(4), "L4");

    // Reset scroll region and push > 10,500 lines to exercise ScrollbackRing eviction & compaction
    vt.feed(b"\x1b[r\x1b[2J\x1b[1;1H");
    for i in 0..10_500u64 {
        let s = format!("line-{i:05} payload\r\n");
        vt.feed(s.as_bytes());
    }
    assert_eq!(vt.scrollback_len(), 10_000);
    // Oldest retained scrollback line should be line-00496; newest should be line-10495
    let first = vt.scrollback_redacted_lines(0, 1);
    let last = vt.scrollback_redacted_lines(9_999, 1);
    assert_eq!(first.len(), 1);
    assert_eq!(last.len(), 1);
    assert_eq!(first[0], "line-00496 payload");
    assert_eq!(last[0], "line-10495 payload");

    // Resize after ring head wrap-around
    vt.resize(8, 30);
    assert_eq!(vt.rows(), 8);
    assert_eq!(vt.cols(), 30);
    vt.feed(b"RESIZED_OK\r\n");
    assert!(
        (0..8).any(|r| vt.row_text(r).contains("RESIZED_OK")),
        "post-resize output missing"
    );

    // Dirty-row incremental sync accuracy over 200 updates (both in-place edits and scrolls)
    let (mut cli, mut srv) = setup_pair(24, 80);
    let mut now = 10_000u64;
    for i in 0..200u64 {
        if i % 3 == 0 {
            let s = format!("\x1b[{};1H\x1b[2Kstatus tick={i} \x1b[32mOK\x1b[0m", (i % 24) + 1);
            srv.feed_pty_output(s.as_bytes());
        } else {
            let s = format!("\x1b[24;1Hscroll line {i}\r\n");
            srv.feed_pty_output(s.as_bytes());
        }
        now += 25_000;
        for p in srv.poll_tx(now).unwrap() {
            cli.on_packet(&p, now + 500).unwrap();
        }
        for p in cli.poll_tx(now + 500).unwrap() {
            srv.on_packet(&p, 1001, now + 1000).unwrap();
        }
        for r in 0..24u64 {
            assert_eq!(
                cli.viewport.row_text(r),
                srv.sync.term.row_text(r),
                "mismatch at iter {i} row {r}"
            );
        }
    }
}
