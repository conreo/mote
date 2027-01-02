//! Live cross-platform UDP + PTY server and interactive client runtime for unified MOTE (PQ).
//! Every interactive session uses the unified ML-KEM-768 + X25519 + Ed25519 + ChaCha20-Poly1305
//! handshake with 34-byte stateless anti-DoS cookie retry, epoch rekeying, OpenSSH keys/agent,
//! and optional `MOTE_KNOWN_HOSTS` host-pin / `@revoked` verification.

use std::collections::VecDeque;
use std::io;
use std::net::{SocketAddr, UdpSocket};
use std::time::{Duration, Instant};
use zeroize::{Zeroize, Zeroizing};

use crate::crypto::{random_bytes, CryptoError, IdentityKey};
use crate::frame::{
    clamp_term_cols, clamp_term_rows, CLOSE_NORMAL, CLOSE_PTY_EXIT, MAX_INPUT_FRAME_BYTES, SIG_HUP,
};
use crate::mote2_crypto::{
    decode_cookie_retry, HandshakeReassembler, CAP_ALL_INTERACTIVE, HS2_MSG_CLIENT_CONFIRM,
    HS2_MSG_CLIENT_HELLO, HS2_MSG_SERVER_HELLO, PKT_V2_COOKIE_RETRY, PKT_V2_HANDSHAKE_FRAG,
};
use crate::mote2_features::Mote2DaemonHub;
use crate::mote2_runtime::{
    addr_tag, build_pq_client_hello, client_connect_timeout_override, client_stdin_null,
    fmt_rt_err, is_would_block, new_daemon_hub, resolve_client_auth, verify_env_known_hosts,
    wall_unix_seconds, RtErr,
};
use crate::openssh_compat::{parse_target_spec, resolve_host_addr};
use crate::privsep::ManagedPty;
use crate::pty_sys::{
    read_stdin_nonblocking, write_secret_file_0600, LineMode, LocalTty, PtyExit, PtyProcess,
};
use crate::session::{ClientEvent, ClientSession, Lifecycle, ServerEvent, ServerSession};
use crate::sync::{render_scrollback_overlay_ansi, render_viewport_ansi};
use crate::v03_ops::fmt_sock_addr;
use crate::varint::{hex_decode_32, hex_encode, CodecError};

const MAX_RX_PER_TICK: usize = 32;
const HANDSHAKE_TIMEOUT_US: u64 = 10_000_000;
const UDP_HS_RETRY_US: u64 = 200_000;
const MAX_UNSENT_UDP: usize = 128;
const MAX_VT_REPLIES: usize = 32;

fn now_us(epoch: Instant) -> u64 {
    epoch.elapsed().as_micros() as u64
}

#[cold]
#[inline(never)]
pub fn generate_identity_file(path: &str) -> Result<[u8; 32], String> {
    let mut seed = random_bytes::<32>().map_err(|e| fmt_rt_err(e.into()))?;
    let id = IdentityKey::from_seed(seed);
    let pub_key = id.public;
    let mut hex = hex_encode(&seed);
    hex.push('\n');
    seed.zeroize();
    let res = write_secret_file_0600(path, hex.as_bytes());
    hex.zeroize();
    res.map_err(|e| fmt_rt_err(RtErr::Io("create key file", e)))?;
    Ok(pub_key)
}

#[inline(never)]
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

/// Shared non-blocking PTY pump used by `run_live_server`, UDP daemon sessions, and TCP PTY sessions.
/// Returns `true` when the PTY child has exited or its EOF grace window has elapsed.
#[inline(never)]
#[allow(clippy::too_many_arguments)]
pub(crate) fn pump_server_pty_step(
    sess: &mut ServerSession,
    proc: &mut ManagedPty,
    vt_replies: &mut VecDeque<Vec<u8>>,
    pty_buf: &mut [u8],
    child_exit: &mut Option<PtyExit>,
    eof_seen_at_us: &mut Option<u64>,
    now: u64,
    eof_grace_us: u64,
) -> bool {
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
        if !vt_replies.is_empty() {
            break;
        }
        let Some((in_seq, bytes)) = sess.peek_next_input() else {
            break;
        };
        let written = match proc.write_nonblocking(bytes) {
            Ok(0) => break,
            Ok(n) => n,
            Err(_) => break,
        };
        if !sess.commit_input_partial(in_seq, written) {
            break;
        }
    }

    if eof_seen_at_us.is_none() {
        for _ in 0..8 {
            match proc.read_nonblocking(pty_buf) {
                Ok(0) => {
                    if proc.is_eof() {
                        *eof_seen_at_us = Some(now);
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
                    *eof_seen_at_us = Some(now);
                    break;
                }
            }
        }
    }

    let allow_predict =
        matches!(proc.line_mode(), LineMode::CanonicalEcho) && !sess.sync.term.is_alt_screen();
    sess.set_echo_predict_allowed(allow_predict);

    if child_exit.is_none() {
        *child_exit = proc.try_wait();
    }
    if proc.is_eof() && eof_seen_at_us.is_none() {
        *eof_seen_at_us = Some(now);
    }

    let pty_dead = child_exit.is_some()
        || eof_seen_at_us.is_some_and(|t| now >= t.saturating_add(eof_grace_us));
    if pty_dead && matches!(sess.lifecycle, Lifecycle::Active) {
        let code = child_exit.map(PtyExit::to_exit_code).unwrap_or(1);
        sess.begin_close(CLOSE_PTY_EXIT, code, now);
    }
    pty_dead
}

/// Shared local TTY input/resize/scrollback/render driver for both UDP and TCP interactive clients.
pub(crate) struct ClientTtyDriver {
    pub rows: u64,
    pub cols: u64,
    in_buf: [u8; 512],
    unsent_input: Vec<u8>,
    render_buf: String,
    last_rendered_gen: u64,
    last_rendered_overlay: u64,
    in_scrollback: bool,
    sb_start: u64,
    sb_total: u64,
    sb_lines: Vec<String>,
    sb_dirty: bool,
    stdin_eof_sent: bool,
}

impl ClientTtyDriver {
    #[inline(never)]
    pub fn new(tty: &LocalTty) -> Self {
        let (r0, c0) = tty.size();
        Self {
            rows: clamp_term_rows(r0 as u64),
            cols: clamp_term_cols(c0 as u64),
            in_buf: [0u8; 512],
            unsent_input: Vec::new(),
            render_buf: String::with_capacity(4096),
            last_rendered_gen: 0,
            last_rendered_overlay: 0,
            in_scrollback: false,
            sb_start: 0,
            sb_total: 0,
            sb_lines: Vec::new(),
            sb_dirty: false,
            stdin_eof_sent: false,
        }
    }

    #[cfg(unix)]
    #[inline]
    pub fn can_poll_stdin(&self) -> bool {
        self.unsent_input.is_empty() && !self.stdin_eof_sent && !client_stdin_null()
    }

    fn flush_unsent(&mut self, cli: &mut ClientSession, now: u64) {
        while !self.unsent_input.is_empty() {
            let take = self.unsent_input.len().min(MAX_INPUT_FRAME_BYTES);
            if !cli.send_input(self.unsent_input[..take].to_vec(), now) {
                break;
            }
            self.unsent_input.drain(..take);
        }
    }

    #[inline(never)]
    pub fn step_input(&mut self, tty: &LocalTty, cli: &mut ClientSession, now: u64) {
        self.flush_unsent(cli, now);

        let (nr0, nc0) = tty.size();
        let nr = clamp_term_rows(nr0 as u64);
        let nc = clamp_term_cols(nc0 as u64);
        if nr != self.rows || nc != self.cols {
            self.rows = nr;
            self.cols = nc;
            cli.send_resize(nr, nc, now);
        }

        if self.unsent_input.is_empty() && !self.stdin_eof_sent {
            if client_stdin_null() {
                self.stdin_eof_sent = true;
                let _ = cli.send_signal(SIG_HUP, now);
                cli.begin_close(CLOSE_NORMAL, now);
            } else {
                match read_stdin_nonblocking(&mut self.in_buf) {
                    Ok(0) => {
                        self.stdin_eof_sent = true;
                        let _ = cli.send_signal(SIG_HUP, now);
                        cli.begin_close(CLOSE_NORMAL, now);
                    }
                    Ok(n) => {
                        let slice = &self.in_buf[..n];
                        let is_pgup = slice == b"\x1b[5~";
                        let is_pgdn = slice == b"\x1b[6~";
                        let is_ctrl_bracket = slice == b"\x1d";
                        if is_ctrl_bracket && !cli.viewport.alt_screen {
                            self.in_scrollback = !self.in_scrollback;
                            self.sb_dirty = true;
                            if self.in_scrollback {
                                let page = self.rows.saturating_sub(1).max(1);
                                self.sb_start = cli.viewport.scrollback_len.saturating_sub(page);
                                self.sb_lines.clear();
                                let _ = cli.request_scrollback(self.sb_start, page);
                            }
                        } else if self.in_scrollback && slice == b"\x1b" {
                            self.in_scrollback = false;
                            self.sb_dirty = true;
                        } else if is_pgup
                            && cli.viewport.scrollback_len > 0
                            && !cli.viewport.alt_screen
                        {
                            let page = self.rows.saturating_sub(1).max(1);
                            if !self.in_scrollback {
                                self.in_scrollback = true;
                                self.sb_start = cli.viewport.scrollback_len.saturating_sub(page);
                            } else {
                                self.sb_start = self.sb_start.saturating_sub(page);
                            }
                            self.sb_lines.clear();
                            let _ = cli.request_scrollback(self.sb_start, page);
                        } else if self.in_scrollback && is_pgdn {
                            let page = self.rows.saturating_sub(1).max(1);
                            if self.sb_start + page >= cli.viewport.scrollback_len {
                                self.in_scrollback = false;
                                self.sb_dirty = true;
                            } else {
                                self.sb_start += page;
                                self.sb_lines.clear();
                                let _ = cli.request_scrollback(self.sb_start, page);
                            }
                        } else {
                            if self.in_scrollback {
                                self.in_scrollback = false;
                                self.sb_dirty = true;
                            }
                            self.unsent_input.extend_from_slice(slice);
                        }
                    }
                    Err(e) if is_would_block(&e) => {}
                    Err(_) => {
                        self.stdin_eof_sent = true;
                        let _ = cli.send_signal(SIG_HUP, now);
                        cli.begin_close(CLOSE_NORMAL, now);
                    }
                }
            }
        }
        self.flush_unsent(cli, now);
    }

    pub fn on_events(&mut self, evs: Vec<ClientEvent>) {
        for ev in evs {
            if let ClientEvent::ScrollbackReceived {
                total_scrollback,
                lines,
                ..
            } = ev
            {
                self.sb_total = total_scrollback;
                self.sb_lines.extend(lines);
                self.sb_dirty = true;
            }
        }
    }

    #[inline(never)]
    pub fn render(&mut self, tty: &LocalTty, cli: &ClientSession) {
        if self.in_scrollback {
            if self.sb_dirty {
                self.render_buf.clear();
                render_scrollback_overlay_ansi(
                    self.rows,
                    self.cols,
                    self.sb_start,
                    self.sb_total,
                    &self.sb_lines,
                    &mut self.render_buf,
                );
                let _ = tty.write_all(self.render_buf.as_bytes());
                self.sb_dirty = false;
            }
        } else if cli.viewport.gen != self.last_rendered_gen
            || cli.predict.overlay_gen != self.last_rendered_overlay
            || self.sb_dirty
        {
            self.render_buf.clear();
            render_viewport_ansi(&cli.viewport, &cli.predict, &mut self.render_buf);
            let _ = tty.write_all(self.render_buf.as_bytes());
            self.last_rendered_gen = cli.viewport.gen;
            self.last_rendered_overlay = cli.predict.overlay_gen;
            self.sb_dirty = false;
        }
    }
}

#[inline(never)]
#[allow(clippy::too_many_arguments)]
pub(crate) fn handle_udp_client_hello2(
    sock: &UdpSocket,
    hub: &mut Mote2DaemonHub,
    body: &[u8],
    hs_id: u64,
    tag: u64,
    src: SocketAddr,
    now: u64,
    now_s: u64,
) {
    handle_udp_client_hello2_with_store(sock, hub, body, hs_id, tag, src, now, now_s, None);
}

#[inline(never)]
#[allow(clippy::too_many_arguments)]
pub(crate) fn handle_udp_client_hello2_with_store(
    sock: &UdpSocket,
    hub: &mut Mote2DaemonHub,
    body: &[u8],
    hs_id: u64,
    tag: u64,
    src: SocketAddr,
    now: u64,
    now_s: u64,
    auth_store: Option<&crate::v03_ops::SharedAuthStore>,
) {
    let Ok(sx) = random_bytes::<32>() else { return };
    let Ok(sm) = random_bytes::<32>() else { return };
    let Ok(sn) = random_bytes::<16>() else { return };
    let sx = Zeroizing::new(sx);
    let sm = Zeroizing::new(sm);
    let res = if let Some(store) = auth_store {
        let dyn_fn = |pk: &[u8; 32]| crate::v03_ops::resolve_dynamic_auth_for_key(store, pk);
        hub.on_client_hello2_with_dynamic(
            body,
            hs_id,
            tag,
            *sx,
            *sm,
            sn,
            now,
            now_s,
            Some(&dyn_fn),
        )
    } else {
        hub.on_client_hello2(body, hs_id, tag, *sx, *sm, sn, now, now_s)
    };
    if let Ok(resp_frags) = res {
        for rf in &resp_frags {
            let _ = sock.send_to(rf, src);
        }
    }
}

#[inline(never)]
fn wait_for_confirmed_session(
    sock: &UdpSocket,
    server_id: IdentityKey,
    authorized_clients: &[[u8; 32]],
    epoch: Instant,
) -> Result<(ServerSession, SocketAddr), RtErr> {
    let cookie_secret = Zeroizing::new(random_bytes::<32>()?);
    let mut hub = new_daemon_hub(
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
                Err(e) => return Err(RtErr::Io("udp recv", e)),
                Ok((n, src)) => {
                    received_any = true;
                    if n == 0 || rx_buf[0] != PKT_V2_HANDSHAKE_FRAG {
                        continue;
                    }
                    let pkt = &rx_buf[..n];
                    let tag = addr_tag(src);
                    if let Ok(Some((mtype, hs_id, body))) = hub.reassembler.push(tag, pkt, now) {
                        if mtype == HS2_MSG_CLIENT_HELLO {
                            handle_udp_client_hello2(sock, &mut hub, &body, hs_id, tag, src, now, now_s);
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
    run_live_server_inner(bind_addr, shell, server_id, authorized_clients).map_err(fmt_rt_err)
}

#[cold]
#[inline(never)]
fn run_live_server_inner(
    bind_addr: SocketAddr,
    shell: &str,
    server_id: IdentityKey,
    authorized_clients: &[[u8; 32]],
) -> Result<(), RtErr> {
    if authorized_clients.is_empty() {
        return Err(RtErr::V1(CryptoError::UnauthorizedPeer));
    }
    let sock = UdpSocket::bind(bind_addr).map_err(|e| RtErr::Io("bind udp", e))?;
    sock.set_nonblocking(true)
        .map_err(|e| RtErr::Io("set_nonblocking", e))?;
    let local = sock.local_addr().map_err(|e| RtErr::Io("local_addr", e))?;
    eprintln!(
        "mote-server: listening on UDP {} (PQ ML-KEM-768+X25519) pub={}",
        fmt_sock_addr(local),
        hex_encode(&server_id.public)
    );

    let epoch = Instant::now();
    let (mut sess, mut client_addr) =
        wait_for_confirmed_session(&sock, server_id, authorized_clients, epoch)?;
    eprintln!(
        "mote-server: confirmed session cid={} peer={}",
        sess.keys.cid,
        fmt_sock_addr(client_addr)
    );

    let mut proc = ManagedPty::Local(
        PtyProcess::spawn(shell, &[], 24, 80).map_err(|e| RtErr::Io("spawn pty", e))?,
    );
    let mut rx_buf = [0u8; 2048];
    let mut pty_buf = [0u8; 8192];
    let mut unsent_udp: VecDeque<Vec<u8>> = VecDeque::new();
    let mut vt_replies: VecDeque<Vec<u8>> = VecDeque::new();
    let mut child_exit: Option<PtyExit> = None;
    let mut eof_seen_at_us: Option<u64> = None;

    while !sess.is_closed() {
        for _ in 0..MAX_RX_PER_TICK {
            match sock.recv_from(&mut rx_buf) {
                Err(e) if is_would_block(&e) => break,
                Err(e) => return Err(RtErr::Io("udp recv", e)),
                Ok((n, src)) => {
                    let now = now_us(epoch);
                    let tag = addr_tag(src);
                    if let Ok(evs) = sess.on_packet(&rx_buf[..n], tag, now) {
                        for ev in evs {
                            if matches!(ev, ServerEvent::Roamed { .. }) {
                                client_addr = src;
                                eprintln!(
                                    "mote-server: authenticated roam -> {}",
                                    fmt_sock_addr(client_addr)
                                );
                            }
                        }
                    }
                }
            }
        }

        let now = now_us(epoch);
        let _ = pump_server_pty_step(
            &mut sess,
            &mut proc,
            &mut vt_replies,
            &mut pty_buf,
            &mut child_exit,
            &mut eof_seen_at_us,
            now,
            1_500_000,
        );

        let tx_pkts = sess.poll_tx(now)?;
        for pkt in tx_pkts {
            if unsent_udp.len() < MAX_UNSENT_UDP {
                unsent_udp.push_back(pkt);
            }
        }
        flush_udp_queue(&sock, client_addr, &mut unsent_udp)
            .map_err(|e| RtErr::Io("udp send", e))?;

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
    target_spec: &str,
    key_or_agent: &str,
    expected_server_pub: [u8; 32],
) -> Result<u8, String> {
    run_live_client_with_options(target_spec, key_or_agent, expected_server_pub, "main", None)
}

pub fn run_live_client_with_options(
    target_spec: &str,
    key_or_agent: &str,
    expected_server_pub: [u8; 32],
    session_name: &str,
    tcp_fallback_target: Option<&str>,
) -> Result<u8, String> {
    run_live_client_with_cert(
        target_spec,
        key_or_agent,
        expected_server_pub,
        session_name,
        tcp_fallback_target,
        &[],
    )
}

pub fn run_live_client_with_cert(
    target_spec: &str,
    key_or_agent: &str,
    expected_server_pub: [u8; 32],
    session_name: &str,
    tcp_fallback_target: Option<&str>,
    cert_bytes: &[u8],
) -> Result<u8, String> {
    run_live_client_inner(
        target_spec,
        key_or_agent,
        expected_server_pub,
        session_name,
        tcp_fallback_target,
        cert_bytes,
    )
    .map_err(fmt_rt_err)
}

#[cold]
#[inline(never)]
fn run_live_client_inner(
    target_spec: &str,
    key_or_agent: &str,
    expected_server_pub: [u8; 32],
    session_name: &str,
    tcp_fallback_target: Option<&str>,
    cert_bytes: &[u8],
) -> Result<u8, RtErr> {
    let target = parse_target_spec(target_spec, 4242)?;
    verify_env_known_hosts(&target.host, target.port, &expected_server_pub)?;
    let remote_addr = resolve_host_addr(&target.host, target.port)?;

    let auth = resolve_client_auth(key_or_agent)?;

    let bind_addr: SocketAddr = match remote_addr {
        SocketAddr::V4(_) => SocketAddr::from(([0u8; 4], 0)),
        SocketAddr::V6(_) => SocketAddr::from(([0u16; 8], 0)),
    };
    let sock = UdpSocket::bind(bind_addr).map_err(|e| RtErr::Io("bind udp", e))?;
    sock.set_nonblocking(true)
        .map_err(|e| RtErr::Io("set_nonblocking", e))?;

    let tty = LocalTty::enter_raw().map_err(|e| RtErr::Io("tty", e))?;
    let mut ui = ClientTtyDriver::new(&tty);

    let epoch = Instant::now();
    let start_us = now_us(epoch);
    let nonce = random_bytes::<16>()?;
    let total_timeout_override = client_connect_timeout_override();
    let hs_deadline_us = match (tcp_fallback_target.is_some(), total_timeout_override) {
        (true, Some(dur)) => {
            let udp_budget = if dur >= Duration::from_secs(3) {
                Duration::from_millis(1500)
            } else {
                (dur / 2).max(Duration::from_millis(300))
            };
            udp_budget.as_micros() as u64
        }
        (true, None) => 1_500_000,
        (false, Some(dur)) => dur.as_micros() as u64,
        (false, None) => HANDSHAKE_TIMEOUT_US,
    };
    let mut cookie = [0u8; 16];
    let mut got_cookie = false;
    let mut reassembler = HandshakeReassembler::new();
    let mut rx_buf = [0u8; 2048];
    let (hs, sh_body) = loop {
        let (hs, ch_frags) = build_pq_client_hello(
            &auth,
            expected_server_pub,
            nonce,
            cookie,
            CAP_ALL_INTERACTIVE,
            session_name,
            cert_bytes,
        )?;
        for f in &ch_frags {
            sock.send_to(f, remote_addr)
                .map_err(|e| RtErr::Io("send ClientHello2", e))?;
        }
        let mut last_tx_us = now_us(epoch);
        let mut retry_with_cookie = false;
        let got_sh = loop {
            let now = now_us(epoch);
            if now >= start_us + hs_deadline_us {
                if let Some(tcp_target) = tcp_fallback_target {
                    drop(tty);
                    let tcp_rem = total_timeout_override.map(|dur| {
                        dur.saturating_sub(epoch.elapsed())
                            .max(Duration::from_millis(250))
                    });
                    return crate::daemon::run_live_tcp_client_with_cert_timeout(
                        tcp_target,
                        key_or_agent,
                        expected_server_pub,
                        session_name,
                        cert_bytes,
                        tcp_rem,
                    )
                    .map_err(RtErr::Owned);
                }
                return Err(RtErr::Msg("handshake timeout"));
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
                Err(e) => return Err(RtErr::Io("udp recv", e)),
                Ok((n, src)) => {
                    if src != remote_addr || n == 0 {
                        continue;
                    }
                    let pkt = &rx_buf[..n];
                    if pkt[0] == PKT_V2_COOKIE_RETRY && !got_cookie {
                        if let Ok((echo_nonce, c)) = decode_cookie_retry(pkt) {
                            if echo_nonce == nonce {
                                cookie = c;
                                got_cookie = true;
                                retry_with_cookie = true;
                                break None;
                            }
                        }
                    } else if pkt[0] == PKT_V2_HANDSHAKE_FRAG {
                        if let Ok(Some((mtype, hs_id, body))) =
                            reassembler.push(addr_tag(src), pkt, now)
                        {
                            if mtype == HS2_MSG_SERVER_HELLO && hs_id == hs.hs_id {
                                break Some(body);
                            }
                        }
                    }
                }
            }
        };
        if let Some(body) = got_sh {
            break (hs, body);
        }
        if !retry_with_cookie {
            return Err(RtErr::Msg("handshake failed"));
        }
    };

    let now_est = now_us(epoch);
    let (keys, _, cc_frags) = hs.finish(&sh_body, now_est)?;
    let cc_pkt = cc_frags
        .into_iter()
        .next()
        .ok_or("empty ClientConfirm2")?;
    let mut cli = ClientSession::from_v2(
        keys,
        expected_server_pub,
        cc_pkt.clone(),
        ui.rows,
        ui.cols,
        now_est,
    );
    let mut unsent_udp: VecDeque<Vec<u8>> = VecDeque::new();
    unsent_udp.push_back(cc_pkt);
    flush_udp_queue(&sock, remote_addr, &mut unsent_udp).map_err(|e| RtErr::Io("send", e))?;
    cli.send_resize(ui.rows, ui.cols, now_est);

    while !cli.is_closed() {
        let now = now_us(epoch);
        ui.step_input(&tty, &mut cli, now);

        for _ in 0..MAX_RX_PER_TICK {
            match sock.recv_from(&mut rx_buf) {
                Err(e) if is_would_block(&e) => break,
                Err(e) => return Err(RtErr::Io("udp recv", e)),
                Ok((n, src)) => {
                    if src != remote_addr {
                        continue;
                    }
                    if let Ok(evs) = cli.on_packet(&rx_buf[..n], now) {
                        ui.on_events(evs);
                    }
                }
            }
        }

        let tx_pkts = cli.poll_tx(now)?;
        for pkt in tx_pkts {
            if unsent_udp.len() < MAX_UNSENT_UDP {
                unsent_udp.push_back(pkt);
            }
        }
        flush_udp_queue(&sock, remote_addr, &mut unsent_udp).map_err(|e| RtErr::Io("send", e))?;
        ui.render(&tty, &cli);

        #[cfg(unix)]
        let stdin_fd = if ui.can_poll_stdin() { Some(0) } else { None };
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
