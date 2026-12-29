//! Live cross-platform UDP + PTY server and interactive client runtime for MOTE/1.

use std::collections::VecDeque;
use std::io;
use std::net::{SocketAddr, UdpSocket};
use std::time::{Duration, Instant};
use zeroize::Zeroize;

use crate::crypto::{
    random_bytes, CryptoError, IdentityKey, PKT_CLIENT_CONFIRM, PKT_CLIENT_HELLO, PKT_SERVER_HELLO,
};
use crate::frame::{
    clamp_term_cols, clamp_term_rows, CLOSE_NORMAL, CLOSE_PTY_EXIT, MAX_INPUT_FRAME_BYTES, SIG_HUP,
};
use crate::pty_sys::{
    read_stdin_nonblocking, write_secret_file_0600, LineMode, LocalTty, PtyExit, PtyProcess,
};
use crate::session::{
    ClientEvent, ClientHandshake, HandshakeGate, Lifecycle, ServerEvent, ServerSession,
};
use crate::sync::{render_scrollback_overlay_ansi, render_viewport_ansi};
use crate::varint::{hex_decode_32, hex_encode, CodecError};

const MAX_RX_PER_TICK: usize = 32;
const HANDSHAKE_TIMEOUT_US: u64 = 10_000_000;
const MAX_UNSENT_UDP: usize = 128;
const MAX_VT_REPLIES: usize = 32;

fn now_us(epoch: Instant) -> u64 {
    epoch.elapsed().as_micros() as u64
}

fn addr_tag(a: SocketAddr) -> u64 {
    let mut h: u64 = 14695981039346656037;
    match a {
        SocketAddr::V4(v4) => {
            h = (h ^ 4).wrapping_mul(1099511628211);
            for b in v4.ip().octets() {
                h = (h ^ (b as u64)).wrapping_mul(1099511628211);
            }
        }
        SocketAddr::V6(v6) => {
            h = (h ^ 6).wrapping_mul(1099511628211);
            for b in v6.ip().octets() {
                h = (h ^ (b as u64)).wrapping_mul(1099511628211);
            }
        }
    }
    for b in a.port().to_le_bytes() {
        h = (h ^ (b as u64)).wrapping_mul(1099511628211);
    }
    h
}

fn is_would_block(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut | io::ErrorKind::Interrupted
    )
}

pub fn load_identity_file(path: &str) -> Result<IdentityKey, String> {
    let mut text = std::fs::read_to_string(path).map_err(|e| format!("read key: {e}"))?;
    let res = hex_decode_32(&text);
    text.zeroize();
    let seed = res.map_err(|e| format!("parse key: {e}"))?;
    Ok(IdentityKey::from_seed(seed))
}

pub fn generate_identity_file(path: &str) -> Result<[u8; 32], String> {
    let mut seed = random_bytes::<32>().map_err(|e| format!("rng: {e}"))?;
    let id = IdentityKey::from_seed(seed);
    let pub_key = id.public;
    let mut hex = format!("{}\n", hex_encode(&seed));
    seed.zeroize();
    let res = write_secret_file_0600(path, hex.as_bytes());
    hex.zeroize();
    res.map_err(|e| format!("create key file: {e}"))?;
    Ok(pub_key)
}

pub fn load_authorized_keys_file(path: &str) -> Result<Vec<[u8; 32]>, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("read auth keys: {e}"))?;
    let mut out = Vec::new();
    for line in text.lines() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        out.push(hex_decode_32(t).map_err(|e| format!("bad authorized key: {e}"))?);
    }
    Ok(out)
}

fn flush_udp_queue(
    sock: &UdpSocket,
    dest: SocketAddr,
    queue: &mut VecDeque<Vec<u8>>,
) -> io::Result<()> {
    while let Some(pkt) = queue.front() {
        match sock.send_to(pkt, dest) {
            Ok(_) => {
                queue.pop_front();
            }
            Err(e) if is_would_block(&e) => break,
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

fn wait_udp_or_fd(sock: &UdpSocket, extra_fd: Option<i32>, timeout: Duration) {
    #[cfg(unix)]
    {
        use std::os::fd::AsRawFd;
        let _ = crate::pty_sys::poll_two(sock.as_raw_fd(), extra_fd, timeout);
    }
    #[cfg(windows)]
    {
        let _ = (sock, extra_fd);
        crate::pty_sys::sleep_brief(timeout);
    }
}

fn wait_for_confirmed_session(
    sock: &UdpSocket,
    server_id: &IdentityKey,
    authorized_clients: &[[u8; 32]],
    epoch: Instant,
) -> Result<(ServerSession, SocketAddr), String> {
    let mut gate = HandshakeGate::new();
    let mut rx_buf = [0u8; 2048];
    loop {
        let now = now_us(epoch);
        gate.expire(now);
        let mut received_any = false;
        for _ in 0..MAX_RX_PER_TICK {
            match sock.recv_from(&mut rx_buf) {
                Err(e) if is_would_block(&e) => break,
                Err(e) => return Err(format!("udp recv: {e}")),
                Ok((n, src)) => {
                    received_any = true;
                    if n == 0 {
                        continue;
                    }
                    let pkt = &rx_buf[..n];
                    let tag = addr_tag(src);
                    if pkt[0] == PKT_CLIENT_HELLO {
                        let cid_b = random_bytes::<8>().map_err(|e| format!("{e}"))?;
                        let cid = u64::from_le_bytes(cid_b);
                        let ephem = random_bytes::<32>().map_err(|e| format!("{e}"))?;
                        let nonce = random_bytes::<16>().map_err(|e| format!("{e}"))?;
                        if let Ok(sh_pkt) = gate.on_client_hello(
                            server_id,
                            authorized_clients,
                            pkt,
                            cid,
                            ephem,
                            nonce,
                            now,
                        ) {
                            let _ = sock.send_to(&sh_pkt, src);
                        }
                    } else if pkt[0] == PKT_CLIENT_CONFIRM {
                        if let Ok(sess) = gate.on_client_confirm(pkt, tag, 24, 80, now) {
                            return Ok((sess, src));
                        }
                    }
                }
            }
        }
        if !received_any {
            wait_udp_or_fd(sock, None, Duration::from_millis(50));
        }
    }
}

pub fn run_live_server(
    bind_addr: SocketAddr,
    shell: &str,
    server_id: IdentityKey,
    authorized_clients: &[[u8; 32]],
) -> Result<(), String> {
    if authorized_clients.is_empty() {
        return Err(format!("{}", CryptoError::UnauthorizedPeer));
    }
    let sock = UdpSocket::bind(bind_addr).map_err(|e| format!("bind udp: {e}"))?;
    sock.set_nonblocking(true)
        .map_err(|e| format!("set_nonblocking: {e}"))?;
    let local = sock.local_addr().map_err(|e| format!("local_addr: {e}"))?;
    eprintln!(
        "mote-server: listening on UDP {local} pub={}",
        hex_encode(&server_id.public)
    );

    let epoch = Instant::now();
    let (mut sess, mut client_addr) =
        wait_for_confirmed_session(&sock, &server_id, authorized_clients, epoch)?;
    eprintln!(
        "mote-server: confirmed session cid={} peer={client_addr}",
        sess.keys.cid
    );

    let mut proc = PtyProcess::spawn(shell, &[], 24, 80).map_err(|e| format!("spawn pty: {e}"))?;
    let mut rx_buf = [0u8; 2048];
    let mut pty_buf = [0u8; 8192];
    let mut unsent_udp: VecDeque<Vec<u8>> = VecDeque::new();
    let mut vt_replies: VecDeque<Vec<u8>> = VecDeque::new();
    let mut child_exit: Option<PtyExit> = None;
    let mut eof_seen_at_us: Option<u64> = None;

    while !sess.is_closed() {
        // 1. Bounded per-tick UDP receive drain
        for _ in 0..MAX_RX_PER_TICK {
            match sock.recv_from(&mut rx_buf) {
                Err(e) if is_would_block(&e) => break,
                Err(e) => return Err(format!("udp recv: {e}")),
                Ok((n, src)) => {
                    let now = now_us(epoch);
                    let tag = addr_tag(src);
                    if let Ok(evs) = sess.on_packet(&rx_buf[..n], tag, now) {
                        for ev in evs {
                            if matches!(ev, ServerEvent::Roamed { .. }) {
                                client_addr = src;
                                eprintln!("mote-server: authenticated roam -> {client_addr}");
                            }
                        }
                    }
                }
            }
        }

        // 2. Commit pending PTY effects ONLY AFTER OS calls succeed
        while let Some((sig_seq, sig_code)) = sess.peek_next_signal() {
            if proc.signal(sig_code).is_ok() {
                sess.commit_signal(sig_seq);
            } else {
                break;
            }
        }

        if let Some((rseq, rows, cols)) = sess.peek_pending_resize() {
            if proc.resize(rows as u16, cols as u16).is_ok() {
                sess.commit_resize(rseq, rows, cols);
            }
        }

        while let Some(front) = vt_replies.front_mut() {
            match proc.write_nonblocking(front) {
                Ok(n) if n >= front.len() => {
                    vt_replies.pop_front();
                }
                Ok(n) if n > 0 => {
                    front.drain(..n);
                    break;
                }
                _ => break,
            }
        }

        for _ in 0..16 {
            let Some((in_seq, bytes)) = sess.peek_next_input() else {
                break;
            };
            let bytes_owned = bytes.to_vec();
            match proc.write_nonblocking(&bytes_owned) {
                Ok(0) => break,
                Ok(n) => {
                    if !sess.commit_input_partial(in_seq, n) {
                        break;
                    }
                }
                Err(_) => break,
            }
        }

        // 3. Read PTY output nonblockingly
        let mut read_eof = eof_seen_at_us.is_some();
        if !read_eof {
            for _ in 0..8 {
                match proc.read_nonblocking(&mut pty_buf) {
                    Ok(0) => {
                        if proc.is_eof() {
                            read_eof = true;
                        }
                        break;
                    }
                    Ok(n) => {
                        sess.feed_pty_output(&pty_buf[..n]);
                        for rep in sess.sync.drain_vt_replies() {
                            if vt_replies.len() < MAX_VT_REPLIES {
                                vt_replies.push_back(rep);
                            }
                        }
                    }
                    Err(e) if is_would_block(&e) => break,
                    Err(_) => {
                        read_eof = true;
                        break;
                    }
                }
            }
        }

        // 4. Positive-only predictive echo authorization
        let allow_predict =
            matches!(proc.line_mode(), LineMode::CanonicalEcho) && !sess.sync.term.is_alt_screen();
        sess.set_echo_predict_allowed(allow_predict);

        // 5. Track EOF & child exit status across ticks with bounded 1.5s deadline
        if child_exit.is_none() {
            child_exit = proc.try_wait();
        }
        let now = now_us(epoch);
        if (read_eof || proc.is_eof()) && eof_seen_at_us.is_none() {
            eof_seen_at_us = Some(now);
        }
        if matches!(sess.lifecycle, Lifecycle::Active) {
            if let Some(eof_t) = eof_seen_at_us {
                if let Some(st) = child_exit {
                    sess.begin_close(CLOSE_PTY_EXIT, st.to_exit_code(), now);
                } else if now >= eof_t + 1_500_000 {
                    sess.begin_close(CLOSE_PTY_EXIT, 1, now);
                }
            }
        }

        // 6. Emit MTU-bounded packets and retain on WouldBlock
        let tx_pkts = sess.poll_tx(now).map_err(|e| format!("poll_tx: {e}"))?;
        for pkt in tx_pkts {
            if unsent_udp.len() < MAX_UNSENT_UDP {
                unsent_udp.push_back(pkt);
            }
        }
        flush_udp_queue(&sock, client_addr, &mut unsent_udp)
            .map_err(|e| format!("udp send: {e}"))?;

        #[cfg(unix)]
        let extra = if eof_seen_at_us.is_none() {
            Some(proc.raw_fd())
        } else {
            None
        };
        #[cfg(windows)]
        let extra = None;
        wait_udp_or_fd(&sock, extra, Duration::from_millis(5));
    }
    Ok(())
}

pub fn run_live_client(
    remote_addr: SocketAddr,
    client_id: IdentityKey,
    expected_server_pub: [u8; 32],
) -> Result<u8, String> {
    let bind_addr: SocketAddr = match remote_addr {
        SocketAddr::V4(_) => SocketAddr::from(([0u8; 4], 0)),
        SocketAddr::V6(_) => SocketAddr::from(([0u16; 8], 0)),
    };
    let sock = UdpSocket::bind(bind_addr).map_err(|e| format!("bind udp: {e}"))?;
    sock.set_nonblocking(true)
        .map_err(|e| format!("set_nonblocking: {e}"))?;

    let tty = LocalTty::enter_raw().map_err(|e| format!("tty: {e}"))?;
    let (r0, c0) = tty.size();
    let mut rows = clamp_term_rows(r0 as u64);
    let mut cols = clamp_term_cols(c0 as u64);

    let epoch = Instant::now();
    let start_us = now_us(epoch);
    let ephem = random_bytes::<32>().map_err(|e| format!("{e}"))?;
    let nonce = random_bytes::<16>().map_err(|e| format!("{e}"))?;
    let (mut hs, ch_pkt) = ClientHandshake::start(
        &client_id,
        expected_server_pub,
        ephem,
        nonce,
        rows,
        cols,
        start_us,
    );
    sock.send_to(&ch_pkt, remote_addr)
        .map_err(|e| format!("send ClientHello: {e}"))?;

    let mut rx_buf = [0u8; 2048];
    let sh_pkt = loop {
        let now = now_us(epoch);
        if now >= start_us + HANDSHAKE_TIMEOUT_US {
            return Err("handshake timeout".into());
        }
        if let Some(retry) = hs.poll_retry(now) {
            let _ = sock.send_to(&retry, remote_addr);
        }
        match sock.recv_from(&mut rx_buf) {
            Err(e) if is_would_block(&e) => {
                wait_udp_or_fd(&sock, None, Duration::from_millis(25));
            }
            Err(e) => return Err(format!("udp recv: {e}")),
            Ok((n, src)) => {
                if src == remote_addr && n > 0 && rx_buf[0] == PKT_SERVER_HELLO {
                    break rx_buf[..n].to_vec();
                }
            }
        }
    };

    let now_est = now_us(epoch);
    let (mut cli, cc_pkt) = hs
        .finish(&sh_pkt, now_est)
        .map_err(|e| format!("handshake verify: {e}"))?;
    let mut unsent_udp: VecDeque<Vec<u8>> = VecDeque::new();
    unsent_udp.push_back(cc_pkt);
    flush_udp_queue(&sock, remote_addr, &mut unsent_udp).map_err(|e| format!("send: {e}"))?;
    cli.send_resize(rows, cols, now_est);

    let mut in_buf = [0u8; 512];
    let mut unsent_input: Vec<u8> = Vec::new();
    let mut render_buf = String::with_capacity(4096);
    let mut last_rendered_gen = 0u64;
    let mut last_rendered_overlay = 0u64;
    let mut in_scrollback = false;
    let mut sb_start = 0u64;
    let mut sb_total = 0u64;
    let mut sb_lines: Vec<String> = Vec::new();
    let mut sb_dirty = false;

    while !cli.is_closed() {
        let now = now_us(epoch);

        // Drain retained input into protocol window BEFORE reading more stdin (backpressure!)
        while !unsent_input.is_empty() {
            let take = unsent_input.len().min(MAX_INPUT_FRAME_BYTES);
            if !cli.send_input(unsent_input[..take].to_vec(), now) {
                break;
            }
            unsent_input.drain(..take);
        }

        // Check local TTY resize
        let (nr0, nc0) = tty.size();
        let nr = clamp_term_rows(nr0 as u64);
        let nc = clamp_term_cols(nc0 as u64);
        if nr != rows || nc != cols {
            rows = nr;
            cols = nc;
            cli.send_resize(nr, nc, now);
        }

        if unsent_input.is_empty() {
            match read_stdin_nonblocking(&mut in_buf) {
                Ok(0) => {
                    let _ = cli.send_signal(SIG_HUP, now);
                    cli.begin_close(CLOSE_NORMAL, now);
                }
                Ok(n) => {
                    let slice = &in_buf[..n];
                    let is_pgup = slice == b"\x1b[5~";
                    let is_pgdn = slice == b"\x1b[6~";
                    if in_scrollback && slice == b"\x1b" {
                        in_scrollback = false;
                        sb_dirty = true;
                    } else if is_pgup && cli.viewport.scrollback_len > 0 && !cli.viewport.alt_screen
                    {
                        let page = rows.saturating_sub(1).max(1);
                        if !in_scrollback {
                            in_scrollback = true;
                            sb_start = cli.viewport.scrollback_len.saturating_sub(page);
                        } else {
                            sb_start = sb_start.saturating_sub(page);
                        }
                        sb_lines.clear();
                        let _ = cli.request_scrollback(sb_start, page);
                    } else if in_scrollback && is_pgdn {
                        let page = rows.saturating_sub(1).max(1);
                        if sb_start + page >= cli.viewport.scrollback_len {
                            in_scrollback = false;
                            sb_dirty = true;
                        } else {
                            sb_start += page;
                            sb_lines.clear();
                            let _ = cli.request_scrollback(sb_start, page);
                        }
                    } else {
                        if in_scrollback {
                            in_scrollback = false;
                            sb_dirty = true;
                        }
                        unsent_input.extend_from_slice(slice);
                    }
                }
                Err(e) if is_would_block(&e) => {}
                Err(_) => {
                    let _ = cli.send_signal(SIG_HUP, now);
                    cli.begin_close(CLOSE_NORMAL, now);
                }
            }
        }

        while !unsent_input.is_empty() {
            let take = unsent_input.len().min(MAX_INPUT_FRAME_BYTES);
            if !cli.send_input(unsent_input[..take].to_vec(), now) {
                break;
            }
            unsent_input.drain(..take);
        }

        for _ in 0..MAX_RX_PER_TICK {
            match sock.recv_from(&mut rx_buf) {
                Err(e) if is_would_block(&e) => break,
                Err(e) => return Err(format!("udp recv: {e}")),
                Ok((n, src)) => {
                    if src != remote_addr {
                        continue;
                    }
                    if let Ok(evs) = cli.on_packet(&rx_buf[..n], now) {
                        for ev in evs {
                            if let ClientEvent::ScrollbackReceived {
                                total_scrollback,
                                lines,
                                ..
                            } = ev
                            {
                                sb_total = total_scrollback;
                                sb_lines.extend(lines);
                                sb_dirty = true;
                            }
                        }
                    }
                }
            }
        }

        let tx_pkts = cli.poll_tx(now).map_err(|e| format!("poll_tx: {e}"))?;
        for pkt in tx_pkts {
            if unsent_udp.len() < MAX_UNSENT_UDP {
                unsent_udp.push_back(pkt);
            }
        }
        flush_udp_queue(&sock, remote_addr, &mut unsent_udp).map_err(|e| format!("send: {e}"))?;

        if in_scrollback {
            if sb_dirty {
                render_buf.clear();
                render_scrollback_overlay_ansi(
                    rows,
                    cols,
                    sb_start,
                    sb_total,
                    &sb_lines,
                    &mut render_buf,
                );
                let _ = tty.write_all(render_buf.as_bytes());
                sb_dirty = false;
            }
        } else if cli.viewport.gen != last_rendered_gen
            || cli.predict.overlay_gen != last_rendered_overlay
            || sb_dirty
        {
            render_buf.clear();
            render_viewport_ansi(&cli.viewport, &cli.predict, &mut render_buf);
            let _ = tty.write_all(render_buf.as_bytes());
            last_rendered_gen = cli.viewport.gen;
            last_rendered_overlay = cli.predict.overlay_gen;
            sb_dirty = false;
        }

        #[cfg(unix)]
        let stdin_fd = if unsent_input.is_empty() { Some(0) } else { None };
        #[cfg(windows)]
        let stdin_fd = None;
        wait_udp_or_fd(&sock, stdin_fd, Duration::from_millis(5));
    }

    Ok(match cli.lifecycle {
        Lifecycle::Closed { exit_code, .. } => exit_code.min(255) as u8,
        _ => 1,
    })
}

pub fn parse_hex_32(s: &str) -> Result<[u8; 32], CodecError> {
    hex_decode_32(s)
}
