//! Live cross-platform UDP + PTY server and interactive client runtime for unified MOTE (PQ).
//! Every interactive session uses the unified ML-KEM-768 + X25519 + Ed25519 + ChaCha20-Poly1305
//! handshake with 34-byte stateless anti-DoS cookie retry, epoch rekeying, OpenSSH keys/agent,
//! and optional `MOTE_KNOWN_HOSTS` host-pin / `@revoked` verification.

use std::collections::VecDeque;
use std::io;
use std::net::{SocketAddr, UdpSocket};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use zeroize::{Zeroize, Zeroizing};

use crate::crypto::{random_bytes, CryptoError, IdentityKey};
use crate::frame::{
    clamp_term_cols, clamp_term_rows, CLOSE_NORMAL, CLOSE_PTY_EXIT, MAX_INPUT_FRAME_BYTES, SIG_HUP,
};
use crate::mote2_crypto::{
    decode_cookie_retry, ClientHandshakeV2, HandshakeReassembler, CAP_ALL_INTERACTIVE,
    HS2_MSG_CLIENT_CONFIRM, HS2_MSG_CLIENT_HELLO, HS2_MSG_SERVER_HELLO, PKT_V2_COOKIE_RETRY,
    PKT_V2_HANDSHAKE_FRAG,
};
use crate::mote2_features::Mote2DaemonHub;
use crate::mote2_runtime::load_identity_any;
use crate::openssh_compat::{
    parse_target_spec, resolve_host_addr, ssh_agent_list_ed25519, ssh_agent_sign_ed25519,
    verify_known_hosts,
};
use crate::pty_sys::{
    read_stdin_nonblocking, write_secret_file_0600, LineMode, LocalTty, PtyExit, PtyProcess,
};
use crate::session::{ClientEvent, ClientSession, Lifecycle, ServerEvent, ServerSession};
use crate::sync::{render_scrollback_overlay_ansi, render_viewport_ansi};
use crate::varint::{hex_decode_32, hex_encode, CodecError};

const MAX_RX_PER_TICK: usize = 32;
const HANDSHAKE_TIMEOUT_US: u64 = 10_000_000;
const UDP_HS_RETRY_US: u64 = 200_000;
const MAX_UNSENT_UDP: usize = 128;
const MAX_VT_REPLIES: usize = 32;

fn wall_unix_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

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
    server_id: IdentityKey,
    authorized_clients: &[[u8; 32]],
    epoch: Instant,
) -> Result<(ServerSession, SocketAddr), String> {
    let cookie_secret = Zeroizing::new(random_bytes::<32>().map_err(|e| format!("rng: {e}"))?);
    let mut hub = Mote2DaemonHub::new(
        server_id,
        *cookie_secret,
        true,
        authorized_clients.to_vec(),
        Vec::new(),
    );
    let mut rx_buf = [0u8; 2048];
    loop {
        let now = now_us(epoch);
        let now_s = wall_unix_seconds();
        hub.expire_provisional(now, now_s);
        let mut received_any = false;
        for _ in 0..MAX_RX_PER_TICK {
            match sock.recv_from(&mut rx_buf) {
                Err(e) if is_would_block(&e) => break,
                Err(e) => return Err(format!("udp recv: {e}")),
                Ok((n, src)) => {
                    received_any = true;
                    if n == 0 || rx_buf[0] != PKT_V2_HANDSHAKE_FRAG {
                        continue;
                    }
                    let pkt = &rx_buf[..n];
                    let tag = addr_tag(src);
                    if let Ok(Some((mtype, hs_id, body))) = hub.reassembler.push(tag, pkt, now) {
                        if mtype == HS2_MSG_CLIENT_HELLO {
                            let sx = Zeroizing::new(
                                random_bytes::<32>().map_err(|e| format!("rng: {e}"))?,
                            );
                            let sm = Zeroizing::new(
                                random_bytes::<32>().map_err(|e| format!("rng: {e}"))?,
                            );
                            let sn = random_bytes::<16>().map_err(|e| format!("rng: {e}"))?;
                            if let Ok(resp_frags) = hub.on_client_hello2(
                                &body, hs_id, tag, *sx, *sm, sn, now, now_s,
                            ) {
                                for rf in &resp_frags {
                                    let _ = sock.send_to(rf, src);
                                }
                            }
                        } else if mtype == HS2_MSG_CLIENT_CONFIRM {
                            if let Ok((keys, cli_pub, confirm_mac)) =
                                hub.take_confirmed_interactive(&body, tag, now, now_s)
                            {
                                let sess = ServerSession::from_v2(
                                    keys,
                                    tag,
                                    cli_pub,
                                    confirm_mac,
                                    24,
                                    80,
                                    now,
                                );
                                return Ok((sess, src));
                            }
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
    let pub_hex = hex_encode(&server_id.public);
    eprintln!("mote-server: listening on UDP {local} (PQ ML-KEM-768+X25519) pub={pub_hex}");

    let epoch = Instant::now();
    let (mut sess, mut client_addr) =
        wait_for_confirmed_session(&sock, server_id, authorized_clients, epoch)?;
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

fn build_pq_client_hello(
    key_or_agent: &str,
    local_id: Option<&IdentityKey>,
    agent_info: Option<(&str, [u8; 32])>,
    expected_server_pub: [u8; 32],
    nonce: [u8; 16],
    cookie: [u8; 16],
) -> Result<(ClientHandshakeV2, Vec<Vec<u8>>), String> {
    let x_sk = Zeroizing::new(random_bytes::<32>().map_err(|e| format!("rng: {e}"))?);
    let kem_d = Zeroizing::new(random_bytes::<32>().map_err(|e| format!("rng: {e}"))?);
    let kem_z = Zeroizing::new(random_bytes::<32>().map_err(|e| format!("rng: {e}"))?);
    if key_or_agent == "agent" {
        let (sock_path, pub_key) =
            agent_info.ok_or_else(|| "no ssh-agent Ed25519 identity".to_owned())?;
        let (mut hs, sign_msg) = ClientHandshakeV2::prepare_external(
            pub_key,
            expected_server_pub,
            *x_sk,
            *kem_d,
            *kem_z,
            nonce,
            cookie,
            CAP_ALL_INTERACTIVE,
            "main",
            &[],
        )
        .map_err(|e| format!("handshake prepare: {e}"))?;
        let sig = ssh_agent_sign_ed25519(sock_path, &pub_key, &sign_msg)
            .map_err(|e| format!("ssh-agent sign: {e}"))?;
        let frags = hs
            .attach_external_sig(&sig)
            .map_err(|e| format!("handshake sign: {e}"))?;
        Ok((hs, frags))
    } else {
        let cid = local_id.ok_or_else(|| "missing client identity".to_owned())?;
        ClientHandshakeV2::start(
            cid,
            expected_server_pub,
            *x_sk,
            *kem_d,
            *kem_z,
            nonce,
            cookie,
            CAP_ALL_INTERACTIVE,
            "main",
            &[],
        )
        .map_err(|e| format!("handshake start: {e}"))
    }
}

pub fn run_live_client(
    target_spec: &str,
    key_or_agent: &str,
    expected_server_pub: [u8; 32],
) -> Result<u8, String> {
    let target = parse_target_spec(target_spec, 4242).map_err(|e| format!("target: {e}"))?;
    if let Ok(kh_path) = std::env::var("MOTE_KNOWN_HOSTS") {
        let trimmed = kh_path.trim();
        if !trimmed.is_empty() {
            let kh_text =
                std::fs::read_to_string(trimmed).map_err(|e| format!("read known_hosts: {e}"))?;
            verify_known_hosts(&kh_text, &target.host, target.port, &expected_server_pub)
                .map_err(|e| format!("known_hosts: {e}"))?;
        }
    }
    let remote_addr =
        resolve_host_addr(&target.host, target.port).map_err(|e| format!("resolve: {e}"))?;

    let (local_id, agent_sock, agent_pub) = if key_or_agent == "agent" {
        let sock_path = std::env::var("SSH_AUTH_SOCK")
            .map_err(|_| "SSH_AUTH_SOCK not set for agent mode".to_owned())?;
        let keys = ssh_agent_list_ed25519(&sock_path).map_err(|e| format!("ssh-agent: {e}"))?;
        if keys.is_empty() {
            return Err("ssh-agent has no Ed25519 identities".into());
        }
        (None, Some(sock_path), Some(keys[0]))
    } else {
        (Some(load_identity_any(key_or_agent)?), None, None)
    };
    let agent_info = agent_sock.as_deref().zip(agent_pub);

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
    let nonce = random_bytes::<16>().map_err(|e| format!("rng: {e}"))?;
    let (mut hs, mut ch_frags) = build_pq_client_hello(
        key_or_agent,
        local_id.as_ref(),
        agent_info,
        expected_server_pub,
        nonce,
        [0u8; 16],
    )?;
    for f in &ch_frags {
        sock.send_to(f, remote_addr)
            .map_err(|e| format!("send ClientHello2: {e}"))?;
    }

    let mut last_tx_us = start_us;
    let mut got_cookie = false;
    let mut reassembler = HandshakeReassembler::new();
    let mut rx_buf = [0u8; 2048];
    let sh_body = loop {
        let now = now_us(epoch);
        if now >= start_us + HANDSHAKE_TIMEOUT_US {
            return Err("handshake timeout".into());
        }
        if now >= last_tx_us + UDP_HS_RETRY_US {
            for f in &ch_frags {
                let _ = sock.send_to(f, remote_addr);
            }
            last_tx_us = now;
        }
        match sock.recv_from(&mut rx_buf) {
            Err(e) if is_would_block(&e) => {
                wait_udp_or_fd(&sock, None, Duration::from_millis(20));
            }
            Err(e) => return Err(format!("udp recv: {e}")),
            Ok((n, src)) => {
                if src != remote_addr || n == 0 {
                    continue;
                }
                let pkt = &rx_buf[..n];
                if pkt[0] == PKT_V2_COOKIE_RETRY && !got_cookie {
                    if let Ok((echo_nonce, cookie)) = decode_cookie_retry(pkt) {
                        if echo_nonce == nonce {
                            let (hs2, frags2) = build_pq_client_hello(
                                key_or_agent,
                                local_id.as_ref(),
                                agent_info,
                                expected_server_pub,
                                nonce,
                                cookie,
                            )?;
                            hs = hs2;
                            ch_frags = frags2;
                            got_cookie = true;
                            for f in &ch_frags {
                                let _ = sock.send_to(f, remote_addr);
                            }
                            last_tx_us = now;
                        }
                    }
                } else if pkt[0] == PKT_V2_HANDSHAKE_FRAG {
                    if let Ok(Some((mtype, hs_id, body))) =
                        reassembler.push(addr_tag(src), pkt, now)
                    {
                        if mtype == HS2_MSG_SERVER_HELLO && hs_id == hs.hs_id {
                            break body;
                        }
                    }
                }
            }
        }
    };

    let now_est = now_us(epoch);
    let (keys, _, cc_frags) = hs
        .finish(&sh_body, now_est)
        .map_err(|e| format!("handshake verify: {e}"))?;
    let cc_pkt = cc_frags
        .into_iter()
        .next()
        .ok_or_else(|| "empty ClientConfirm2".to_owned())?;
    let mut cli = ClientSession::from_v2(
        keys,
        expected_server_pub,
        cc_pkt.clone(),
        rows,
        cols,
        now_est,
    );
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
