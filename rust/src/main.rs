use std::fs::File;
use std::io::{self, IsTerminal, Read};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::{atomic::AtomicBool, Arc};
use std::time::Instant;

use mote::crypto::IdentityKey;
use mote::daemon::{
    run_cp_download, run_cp_upload, run_daemon, run_live_tcp_client, run_local_port_forward,
    run_remote_port_forward, DaemonConfig,
};
use mote::dict::compress_raw_no_dict;
use mote::mote2_crypto::{
    decode_cookie_retry, ClientHandshakeV2, HandshakeReassembler, Mote2CryptoError,
    CAP_ALL_INTERACTIVE,
};
use mote::mote2_features::Mote2DaemonHub;
use mote::mote2_runtime::{
    load_authorized_keys_any, load_identity_any, run_mote2_benchmark_report,
    run_mote2_tcp_exec_client_with_stdin, run_mote2_tcp_exec_server, MAX_EXEC_CAPTURE_BYTES,
};
use mote::openssh_compat::{
    lookup_known_host_ed25519, parse_target_spec, resolve_ssh_config, ssh_agent_list_ed25519,
    OpenSshError,
};
use mote::pty_sys::default_shell;
use mote::runtime::{
    generate_identity_file, parse_hex_32, run_live_client_with_options, run_live_server,
};
use mote::session::{ClientSession, ProtocolError, ServerSession};
use mote::varint::{hex_encode, CodecError};
use mote::vt::VirtualTerminal;

const MAX_CONFIG_FILE_BYTES: usize = 1_048_576;

enum CliErr {
    V2(Mote2CryptoError),
    Proto(ProtocolError),
    Codec(CodecError),
    Ssh(OpenSshError),
    Msg(&'static str),
    Owned(String),
}

impl From<Mote2CryptoError> for CliErr {
    fn from(e: Mote2CryptoError) -> Self {
        Self::V2(e)
    }
}
impl From<ProtocolError> for CliErr {
    fn from(e: ProtocolError) -> Self {
        Self::Proto(e)
    }
}
impl From<CodecError> for CliErr {
    fn from(e: CodecError) -> Self {
        Self::Codec(e)
    }
}
impl From<OpenSshError> for CliErr {
    fn from(e: OpenSshError) -> Self {
        Self::Ssh(e)
    }
}
impl From<&'static str> for CliErr {
    fn from(s: &'static str) -> Self {
        Self::Msg(s)
    }
}
impl From<String> for CliErr {
    fn from(s: String) -> Self {
        Self::Owned(s)
    }
}

#[cold]
#[inline(never)]
fn print_cli_err(e: CliErr) {
    match e {
        CliErr::V2(x) => eprintln!("mote: {x}"),
        CliErr::Proto(x) => eprintln!("mote: {x}"),
        CliErr::Codec(x) => eprintln!("mote: {x}"),
        CliErr::Ssh(x) => eprintln!("mote: {x}"),
        CliErr::Msg(s) => eprintln!("mote: {s}"),
        CliErr::Owned(s) => eprintln!("mote: {s}"),
    }
}

fn home_dir() -> Option<String> {
    std::env::var("HOME")
        .or_else(|_| std::env::var("USERPROFILE"))
        .ok()
        .filter(|s| !s.is_empty())
}

fn expand_tilde(path: &str) -> String {
    if let Some(rest) = path.strip_prefix("~/") {
        if let Some(mut h) = home_dir() {
            if !h.ends_with('/') && !h.ends_with('\\') {
                h.push('/');
            }
            h.push_str(rest);
            return h;
        }
    }
    path.to_owned()
}

#[inline(never)]
fn parse_u16_arg(s: &str) -> Result<u16, CliErr> {
    s.parse::<u16>().map_err(|_| CliErr::Msg("invalid port"))
}

#[inline(never)]
fn parse_sock_addr(s: &str) -> Result<SocketAddr, CliErr> {
    s.parse::<SocketAddr>()
        .map_err(|_| CliErr::Msg("invalid socket address"))
}

#[inline(never)]
fn sort_u64_small(v: &mut [u64]) {
    let mut gap = v.len() / 2;
    while gap > 0 {
        for i in gap..v.len() {
            let x = v[i];
            let mut j = i;
            while j >= gap && v[j - gap] > x {
                v[j] = v[j - gap];
                j -= gap;
            }
            v[j] = x;
        }
        gap /= 2;
    }
}

fn format_host_port(host: &str, port: u16) -> String {
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

#[inline(never)]
fn read_file_text_bounded(path: &Path, limit: usize) -> Option<String> {
    let mut f = File::open(path).ok()?;
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        match f.read(&mut buf) {
            Ok(0) => return String::from_utf8(out).ok(),
            Ok(n) => {
                if out.len().saturating_add(n) > limit {
                    return None;
                }
                out.extend_from_slice(&buf[..n]);
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return None,
        }
    }
}

#[inline(never)]
fn read_piped_stdin_bounded() -> Result<Vec<u8>, CliErr> {
    let stdin = io::stdin();
    if stdin.is_terminal() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    let mut handle = stdin.lock();
    let mut chunk = [0u8; 8192];
    loop {
        match handle.read(&mut chunk) {
            Ok(0) => return Ok(out),
            Ok(n) => {
                if out.len().saturating_add(n) > MAX_EXEC_CAPTURE_BYTES {
                    return Err(CliErr::Msg("piped stdin exceeds 16 MiB limit"));
                }
                out.extend_from_slice(&chunk[..n]);
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return Err(CliErr::Msg("read stdin failed")),
        }
    }
}

#[derive(Default)]
struct CommonSshOpts<'a> {
    key: Option<&'a str>,
    server_pub: Option<&'a str>,
    port: Option<u16>,
}

impl<'a> CommonSshOpts<'a> {
    fn try_consume(&mut self, args: &'a [String], i: &mut usize) -> Result<bool, CliErr> {
        if *i + 1 >= args.len() {
            return Ok(false);
        }
        match args[*i].as_str() {
            "-i" | "--key" => {
                self.key = Some(&args[*i + 1]);
                *i += 2;
                Ok(true)
            }
            "--server-pub" => {
                self.server_pub = Some(&args[*i + 1]);
                *i += 2;
                Ok(true)
            }
            "-p" | "--port" => {
                self.port = Some(parse_u16_arg(&args[*i + 1])?);
                *i += 2;
                Ok(true)
            }
            _ => Ok(false),
        }
    }
}

struct ResolvedCliTarget {
    host: String,
    port: u16,
    key_or_agent: String,
    server_pub: [u8; 32],
}

#[inline(never)]
fn resolve_ssh_style_target(
    raw_target: &str,
    default_port: u16,
    opts: &CommonSshOpts<'_>,
) -> Result<ResolvedCliTarget, CliErr> {
    let parsed = parse_target_spec(raw_target, default_port)?;
    let has_explicit_port = raw_target.contains(':') && !raw_target.ends_with(']');
    let home = home_dir();

    let cfg = home
        .as_ref()
        .and_then(|h| {
            read_file_text_bounded(&Path::new(h).join(".ssh").join("config"), MAX_CONFIG_FILE_BYTES)
        })
        .map(|txt| resolve_ssh_config(&txt, &parsed.host));

    let host = match &cfg {
        Some(c) if !c.hostname.is_empty() => c.hostname.clone(),
        _ => parsed.host.clone(),
    };

    let port = if let Some(p) = opts.port {
        p
    } else if has_explicit_port {
        parsed.port
    } else if let Some(c) = cfg
        .as_ref()
        .filter(|c| c.port != 0 && c.port != 22 && c.port != 4242)
    {
        c.port
    } else {
        default_port
    };

    let key_or_agent = if let Some(k) = opts.key {
        expand_tilde(k)
    } else if let Some(c) = cfg.as_ref().filter(|c| !c.identity_file.is_empty()) {
        expand_tilde(&c.identity_file)
    } else if std::env::var("SSH_AUTH_SOCK")
        .ok()
        .and_then(|s| ssh_agent_list_ed25519(&s).ok())
        .is_some_and(|k| !k.is_empty())
    {
        "agent".to_owned()
    } else {
        expand_tilde("~/.ssh/id_ed25519")
    };

    let server_pub = if let Some(hex) = opts.server_pub {
        parse_hex_32(hex)?
    } else {
        let kh_path = std::env::var("MOTE_KNOWN_HOSTS")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .map(PathBuf::from)
            .or_else(|| home.map(|h| Path::new(&h).join(".ssh").join("known_hosts")))
            .ok_or("no --server-pub provided and no known_hosts found")?;
        let kh_text = read_file_text_bounded(&kh_path, MAX_CONFIG_FILE_BYTES)
            .ok_or("no --server-pub provided and known_hosts unreadable")?;
        lookup_known_host_ed25519(&kh_text, &host, port)?
            .ok_or("no Ed25519 host key in known_hosts (pass --server-pub <64-hex>)")?
    };

    Ok(ResolvedCliTarget {
        host,
        port,
        key_or_agent,
        server_pub,
    })
}

#[inline(never)]
fn parse_fwd_spec(spec: &str) -> Result<(String, u16, String, u16), CliErr> {
    let mut it = spec.split(':');
    let a = it.next().ok_or("invalid forward spec")?;
    let b = it.next().ok_or("invalid forward spec")?;
    let c = it.next().ok_or("invalid forward spec")?;
    let (bind_ip, bind_p_s, dst_h, dst_p_s) = match (it.next(), it.next()) {
        (None, _) => ("127.0.0.1", a, b, c),
        (Some(d), None) => (a, b, c, d),
        _ => return Err(CliErr::Msg("forward spec must be [bind_ip:]port:dst_host:dst_port")),
    };
    let bind_p = parse_u16_arg(bind_p_s)?;
    let dst_p = parse_u16_arg(dst_p_s)?;
    if bind_ip.is_empty() || dst_h.is_empty() || dst_p == 0 {
        return Err(CliErr::Msg("invalid forward spec"));
    }
    Ok((bind_ip.to_owned(), bind_p, dst_h.to_owned(), dst_p))
}

fn split_remote_cp_spec(arg: &str) -> Option<(String, String)> {
    if arg.len() >= 2 && arg.as_bytes()[1] == b':' && arg.as_bytes()[0].is_ascii_alphabetic() {
        return None;
    }
    let mut colon_positions = arg.match_indices(':').map(|(i, _)| i);
    let first = colon_positions.next()?;
    if let Some(second) = colon_positions.next() {
        if arg[first + 1..second].parse::<u16>().is_ok() {
            return Some((arg[..second].to_owned(), arg[second + 1..].to_owned()));
        }
    }
    Some((arg[..first].to_owned(), arg[first + 1..].to_owned()))
}

fn push_u64_ascii(buf: &mut Vec<u8>, mut n: u64) {
    let mut tmp = [0u8; 20];
    let mut idx = 20usize;
    loop {
        idx -= 1;
        tmp[idx] = b'0' + (n % 10) as u8;
        n /= 10;
        if n == 0 {
            break;
        }
    }
    buf.extend_from_slice(&tmp[idx..]);
}

fn build_log_burst(lines_count: usize) -> (Vec<u8>, Vec<(usize, usize)>) {
    let mut raw_all = Vec::with_capacity(lines_count * 84);
    let mut ranges = Vec::with_capacity(lines_count);
    for i in 0..lines_count as u64 {
        let start = raw_all.len();
        raw_all.extend_from_slice(b"2026-12-29T09:45:00Z INFO [build] compiling crate_");
        push_u64_ascii(&mut raw_all, i);
        raw_all.extend_from_slice(b" status=200 latency_ms=");
        push_u64_ascii(&mut raw_all, i % 89);
        raw_all.extend_from_slice(b"\r\n");
        ranges.push((start, raw_all.len()));
    }
    (raw_all, ranges)
}

fn pct_tenths(saved: usize, total: usize) -> (u64, u64) {
    if total == 0 {
        return (0, 0);
    }
    let tenths = ((saved as u64) * 1000 + (total as u64) / 2) / (total as u64);
    (tenths / 10, tenths % 10)
}

#[inline(never)]
fn feed_hs_frags(
    reasm: &mut HandshakeReassembler,
    peer: u64,
    frags: &[Vec<u8>],
    now: u64,
) -> Result<(u8, u64, Vec<u8>, usize), CliErr> {
    let mut wire = 0usize;
    let mut out = None;
    for f in frags {
        wire += f.len();
        if let Some(m) = reasm.push(peer, f, now)? {
            out = Some(m);
        }
    }
    let (mt, id, body) = out.ok_or("handshake reassembly")?;
    Ok((mt, id, body, wire))
}

#[inline(never)]
fn establish_pq_pair(
    c_id: &IdentityKey,
    s_id: IdentityKey,
    nonce: [u8; 16],
    require_cookie: bool,
) -> Result<(ServerSession, ClientSession, usize, usize), CliErr> {
    let srv_pub = s_id.public;
    let mut hub = Mote2DaemonHub::new(s_id, [0x99; 32], require_cookie, vec![c_id.public], vec![]);

    let mut cookie = [0u8; 16];
    let mut cookie_bytes = 0usize;
    let mut wire = 0usize;
    let (hs, sh_frags) = loop {
        let now = if cookie_bytes == 0 && require_cookie {
            1000
        } else {
            2000
        };
        let (hs, ch_frags) = ClientHandshakeV2::start(
            c_id,
            srv_pub,
            [0x33; 32],
            [0x34; 32],
            [0x35; 32],
            nonce,
            cookie,
            CAP_ALL_INTERACTIVE,
            "main",
            &[],
        )?;
        let (_, hs_id, ch_body, w1) = feed_hs_frags(&mut hub.reassembler, 1001, &ch_frags, now)?;
        let resp = hub.on_client_hello2(
            &ch_body, hs_id, 1001, [0x44; 32], [0x45; 32], [0x66; 16], now, 500,
        )?;
        if now == 1000 {
            cookie_bytes = resp[0].len();
            cookie = decode_cookie_retry(&resp[0])?.1;
            continue;
        }
        wire += w1;
        break (hs, resp);
    };

    let mut cli_reasm = HandshakeReassembler::new();
    let (_, _, sh_body, w2) = feed_hs_frags(&mut cli_reasm, 2002, &sh_frags, 3000)?;
    let (cli_keys, _, cc_frags) = hs.finish(&sh_body, 3000)?;
    let (_, _, cc_body, w3) = feed_hs_frags(&mut hub.reassembler, 1001, &cc_frags, 4000)?;
    let (srv_keys, cli_pub, confirm_mac) =
        hub.take_confirmed_interactive(&cc_body, 1001, 4000, 500)?;
    let srv = ServerSession::from_v2(srv_keys, 1001, cli_pub, confirm_mac, 24, 80, 4000);
    let cli = ClientSession::from_v2(cli_keys, srv_pub, cc_frags[0].clone(), 24, 80, 4000);
    Ok((srv, cli, wire + w2 + w3, cookie_bytes))
}

#[inline(never)]
fn pump_pair_once(
    srv: &mut ServerSession,
    cli: &mut ClientSession,
    t_s: u64,
    t_c: u64,
    t_s2: u64,
) -> Result<(usize, usize), CliErr> {
    let mut s_wire = 0usize;
    for p in srv.poll_tx(t_s)? {
        s_wire += p.len();
        cli.on_packet(&p, t_c)?;
    }
    let mut c_wire = 0usize;
    for p in cli.poll_tx(t_c)? {
        c_wire += p.len();
        srv.on_packet(&p, 1001, t_s2)?;
    }
    Ok((s_wire, c_wire))
}

#[inline(never)]
fn run_benchmark_report() -> Result<(), CliErr> {
    println!("Mote Unified Post-Quantum Benchmark Report [v0.2.0-beta.1]");
    println!("==========================================================");

    let c_id = IdentityKey::from_seed([0x11; 32]);
    let t_start = Instant::now();
    let (mut srv, mut cli, handshake_bytes, cookie_bytes) =
        establish_pq_pair(&c_id, IdentityKey::from_seed([0x22; 32]), [0x55; 16], true)?;
    let t_hs_us = t_start.elapsed().as_micros() as u64;

    let (raw_all, line_ranges) = build_log_burst(2000);
    let t_feed = Instant::now();
    for &(s, e) in &line_ranges {
        srv.feed_pty_output(&raw_all[s..e]);
    }
    let feed_us = t_feed.elapsed().as_micros() as u64;
    let raw_zstd = compress_raw_no_dict(&raw_all, 3)?;

    let t_sync = Instant::now();
    let (diff_wire, ack_wire) = pump_pair_once(&mut srv, &mut cli, 100_000, 300_000, 500_000)?;
    let sync_us = t_sync.elapsed().as_micros() as u64;

    let _ = cli.request_scrollback(0, 24);
    let (sb_s, sb_c) = pump_pair_once(&mut srv, &mut cli, 505_000, 510_000, 520_000)?;
    let (sb_s2, _) = pump_pair_once(&mut srv, &mut cli, 530_000, 540_000, 550_000)?;
    let sb_wire = sb_s + sb_c + sb_s2;

    let all_rows_match = (0..24u64).all(|r| cli.viewport.row_text(r) == srv.sync.term.row_text(r));
    let total_raw = raw_all.len();
    let steady_bidir = diff_wire + ack_wire;
    let (raw_w, raw_f) = pct_tenths(total_raw.saturating_sub(steady_bidir), total_raw);
    let (zstd_w, zstd_f) = pct_tenths(raw_zstd.len().saturating_sub(steady_bidir), raw_zstd.len());

    println!(
        "Scenario: 2,000-line build log burst on 24x80 terminal\n\
         \x20 Raw SSH byte stream:            {total_raw} bytes\n\
         \x20 Raw stream + zstd (-C equiv):   {} bytes\n\
         \x20 Stateless DoS retry cookie:     {cookie_bytes} bytes\n\
         \x20 PQ ML-KEM-768+X25519 handshake: {handshake_bytes} bytes ({t_hs_us} us, <=1200B MTU)\n\
         \x20 Mote steady-state (diff+ACK):   {steady_bidir} bytes (diff={diff_wire}, ack={ack_wire}, {sync_us} us)\n\
         \x20 Mote lazy scrollback (24 ln):   {sb_wire} bytes (on demand only)\n\
         \x20 VT feed 2,000 lines time:       {feed_us} us\n\
         \x20 Savings vs raw SSH (steady):    {raw_w}.{raw_f}%\n\
         \x20 Savings vs zstd stream:         {zstd_w}.{zstd_f}%\n\
         \x20 Coalesced intermediate feeds:   {}\n\
         \x20 Server scrollback retained:     {} lines\n\
         \x20 All 24 viewport rows exact?:    {all_rows_match}",
        raw_zstd.len(),
        srv.stats.coalesced_updates,
        cli.viewport.scrollback_len
    );
    if !all_rows_match {
        return Err(CliErr::Msg("viewport mismatch!"));
    }

    const HS_ITERS: usize = 50;
    let mut hs_ns = [0u64; HS_ITERS];
    for (i, slot) in hs_ns.iter_mut().enumerate() {
        let t0 = Instant::now();
        let _ = establish_pq_pair(
            &c_id,
            IdentityKey::from_seed([0x22; 32]),
            [i as u8; 16],
            false,
        )?;
        *slot = t0.elapsed().as_nanos() as u64;
    }
    sort_u64_small(&mut hs_ns);
    let hs_med_ns = hs_ns[HS_ITERS / 2];

    const VT_ITERS: usize = 100;
    let mut vt_ns = [0u64; VT_ITERS];
    let mut vt_bench = VirtualTerminal::new(24, 80);
    for slot in &mut vt_ns {
        let t0 = Instant::now();
        for &(s, e) in &line_ranges {
            vt_bench.feed(&raw_all[s..e]);
        }
        *slot = t0.elapsed().as_nanos() as u64;
    }
    sort_u64_small(&mut vt_ns);
    let vt_med_ns = vt_ns[VT_ITERS / 2];
    let vt_mb_s = if vt_med_ns > 0 {
        ((total_raw as u128 * 1_000_000_000u128) / (vt_med_ns as u128 * 1_048_576u128)) as u64
    } else {
        0
    };

    const SYNC_ITERS: usize = 1000;
    let mut sync_ns = vec![0u64; SYNC_ITERS];
    let mut sim_t = 1_000_000u64;
    let mut total_sync_wire = 0usize;
    let mut line_buf = Vec::with_capacity(96);
    for (i, slot) in sync_ns.iter_mut().enumerate() {
        line_buf.clear();
        line_buf.extend_from_slice(b"2026-12-29T09:45:01Z INFO [sync] step=");
        push_u64_ascii(&mut line_buf, i as u64);
        line_buf.extend_from_slice(b" ok\r\n");
        let t0 = Instant::now();
        srv.feed_pty_output(&line_buf);
        sim_t += 50_000;
        let (sw, cw) = pump_pair_once(&mut srv, &mut cli, sim_t, sim_t + 1_000, sim_t + 2_000)?;
        total_sync_wire += sw + cw;
        *slot = t0.elapsed().as_nanos() as u64;
    }
    sort_u64_small(&mut sync_ns);
    let sync_med_ns = sync_ns[SYNC_ITERS / 2];
    let sync_p95_ns = sync_ns[(SYNC_ITERS * 95) / 100];

    println!(
        "\nSteady-State Warmed Microbenchmarks (Rust Production PQ):\n\
         \x20 PQ handshake (50x med):         {}.{} us\n\
         \x20 VT feed 2,000 lines (100x med): {}.{} us (~{vt_mb_s} MB/s)\n\
         \x20 Incremental sync RTT (1000x):   {}.{} us med / {}.{} us p95 ({} B/sync avg)",
        hs_med_ns / 1000,
        (hs_med_ns % 1000) / 100,
        vt_med_ns / 1000,
        (vt_med_ns % 1000) / 100,
        sync_med_ns / 1000,
        (sync_med_ns % 1000) / 100,
        sync_p95_ns / 1000,
        (sync_p95_ns % 1000) / 100,
        total_sync_wire / SYNC_ITERS
    );
    Ok(())
}

#[cold]
#[inline(never)]
fn print_usage() {
    eprintln!(
        "mote v0.2.0-beta.1 — Post-quantum, ultra-low-bandwidth roaming remote shell\n\
         Usage:\n\
         \x20 mote [opts] [user@]<host[:port]> [-- <cmd>]     SSH-style connect (auto ~/.ssh/config + UDP->TCP fallback)\n\
         \x20 mote daemon --key <f> --auth <f> [--udp ip:p] [--tcp ip:p] [--shell sh]\n\
         \x20 mote cp [opts] <local> <host[:port]>:<remote>   Encrypted SHA-256 verified upload\n\
         \x20 mote cp [opts] <host[:port]>:<remote> <local>   Encrypted SHA-256 verified download\n\
         \x20 mote forward -L|-R <spec> <host[:port]> [opts]  Encrypted TCP port forwarding\n\
         \x20 mote keygen <file>                              Create 0600 Ed25519 key\n\
         \x20 mote serve <ip:port> <key> <auth_keys> [shell]  Single-session PQ UDP PTY server\n\
         \x20 mote connect <host:port> <key|agent> <pub_hex>  Interactive PQ UDP client (--tcp / -s <name>)\n\
         \x20 mote exec-serve <ip:port> <key> <auth_keys>     Single-session PQ TCP exec server\n\
         \x20 mote exec <host:port> <key|agent> <pub_hex> <cmd>\n\
         \x20 mote bench                                      Run unified PQ benchmark"
    );
}

#[inline(never)]
fn run_forward_resolved(
    local_spec: Option<&str>,
    remote_spec: Option<&str>,
    host_arg: &str,
    opts: &CommonSshOpts<'_>,
) -> Result<ExitCode, CliErr> {
    let r = resolve_ssh_style_target(host_arg, 4443, opts)?;
    let target = format_host_port(&r.host, r.port);
    let stop = Arc::new(AtomicBool::new(false));
    if let Some(ls) = local_spec {
        let (bip, bp, dh, dp) = parse_fwd_spec(ls)?;
        let bind_addr = parse_sock_addr(&format_host_port(&bip, bp))?;
        run_local_port_forward(bind_addr, &dh, dp, &target, &r.key_or_agent, r.server_pub, stop)?;
        Ok(ExitCode::SUCCESS)
    } else if let Some(rs) = remote_spec {
        let (bip, bp, dh, dp) = parse_fwd_spec(rs)?;
        run_remote_port_forward(&bip, bp, &dh, dp, &target, &r.key_or_agent, r.server_pub, stop)?;
        Ok(ExitCode::SUCCESS)
    } else {
        Err(CliErr::Msg("specify -L or -R"))
    }
}

#[inline(never)]
fn cmd_daemon(args: &[String]) -> Result<ExitCode, CliErr> {
    let mut udp_bind: Option<SocketAddr> = Some("0.0.0.0:4242".parse().unwrap());
    let mut tcp_bind: Option<SocketAddr> = Some("0.0.0.0:4443".parse().unwrap());
    let mut key_path: Option<&str> = None;
    let mut auth_path: Option<&str> = None;
    let mut shell = default_shell().to_owned();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--udp" if i + 1 < args.len() => {
                udp_bind = Some(parse_sock_addr(&args[i + 1])?);
                i += 2;
            }
            "--no-udp" => {
                udp_bind = None;
                i += 1;
            }
            "--tcp" if i + 1 < args.len() => {
                tcp_bind = Some(parse_sock_addr(&args[i + 1])?);
                i += 2;
            }
            "--no-tcp" => {
                tcp_bind = None;
                i += 1;
            }
            "--key" | "-k" if i + 1 < args.len() => {
                key_path = Some(&args[i + 1]);
                i += 2;
            }
            "--auth" | "-a" if i + 1 < args.len() => {
                auth_path = Some(&args[i + 1]);
                i += 2;
            }
            "--shell" if i + 1 < args.len() => {
                shell = args[i + 1].clone();
                i += 2;
            }
            _ => return Err(CliErr::Msg("usage: mote daemon --key <f> --auth <f>")),
        }
    }
    let (Some(kp), Some(ap)) = (key_path, auth_path) else {
        return Err(CliErr::Msg("usage: mote daemon --key <f> --auth <f>"));
    };
    let srv_id = load_identity_any(kp)?;
    let auth = load_authorized_keys_any(ap)?;
    run_daemon(DaemonConfig {
        udp_bind,
        tcp_bind,
        server_id_seed: srv_id.seed_bytes(),
        authorized_clients: auth,
        trusted_cas: Vec::new(),
        shell,
        stop: Arc::new(AtomicBool::new(false)),
    })?;
    Ok(ExitCode::SUCCESS)
}

#[inline(never)]
fn cmd_cp(args: &[String]) -> Result<ExitCode, CliErr> {
    let mut opts = CommonSshOpts::default();
    let mut pos: Vec<&str> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        if opts.try_consume(args, &mut i)? {
            continue;
        }
        pos.push(&args[i]);
        i += 1;
    }
    if pos.len() != 2 {
        return Err(CliErr::Msg("usage: mote cp [-i key|agent] [--server-pub hex] <src> <dst>"));
    }
    let (is_upload, host_spec, remote_path, local_path) =
        match (split_remote_cp_spec(pos[0]), split_remote_cp_spec(pos[1])) {
            (None, Some((h, rp))) => (true, h, rp, pos[0]),
            (Some((h, rp)), None) => (false, h, rp, pos[1]),
            _ => return Err(CliErr::Msg("specify exactly one remote side (host:path)")),
        };
    let r = resolve_ssh_style_target(&host_spec, 4443, &opts)?;
    let target = format_host_port(&r.host, r.port);
    let (label, (bytes, sha)) = if is_upload {
        (
            "uploaded",
            run_cp_upload(local_path, &target, &remote_path, &r.key_or_agent, r.server_pub)?,
        )
    } else {
        (
            "downloaded",
            run_cp_download(&target, &remote_path, local_path, &r.key_or_agent, r.server_pub)?,
        )
    };
    eprintln!("mote cp: {label} {bytes} bytes sha256={}", hex_encode(&sha));
    Ok(ExitCode::SUCCESS)
}

#[inline(never)]
fn cmd_forward(args: &[String]) -> Result<ExitCode, CliErr> {
    let mut opts = CommonSshOpts::default();
    let mut local_spec: Option<&str> = None;
    let mut remote_spec: Option<&str> = None;
    let mut host_arg: Option<&str> = None;

    let mut i = 0;
    while i < args.len() {
        if opts.try_consume(args, &mut i)? {
            continue;
        }
        match args[i].as_str() {
            "-L" if i + 1 < args.len() => {
                local_spec = Some(&args[i + 1]);
                i += 2;
            }
            "-R" if i + 1 < args.len() => {
                remote_spec = Some(&args[i + 1]);
                i += 2;
            }
            other if host_arg.is_none() => {
                host_arg = Some(other);
                i += 1;
            }
            _ => return Err(CliErr::Msg("usage: mote forward -L|-R <spec> <host[:port]>")),
        }
    }
    let host = host_arg.ok_or("usage: mote forward -L|-R <spec> <host[:port]>")?;
    run_forward_resolved(local_spec, remote_spec, host, &opts)
}

#[inline(never)]
fn cmd_ssh_style_default(args: &[String]) -> Result<ExitCode, CliErr> {
    let mut opts = CommonSshOpts::default();
    let mut tcp_port_opt: Option<u16> = None;
    let mut force_tcp = false;
    let mut session = "main";
    let mut local_fwd: Option<&str> = None;
    let mut remote_fwd: Option<&str> = None;
    let mut host_arg: Option<&str> = None;
    let mut cmd_parts: Vec<&str> = Vec::new();
    let mut after_sep = false;

    let mut i = 0;
    while i < args.len() {
        if after_sep {
            cmd_parts.push(&args[i]);
            i += 1;
            continue;
        }
        if opts.try_consume(args, &mut i)? {
            continue;
        }
        match args[i].as_str() {
            "--" => {
                after_sep = true;
                i += 1;
            }
            "--tcp" => {
                force_tcp = true;
                i += 1;
            }
            "--tcp-port" if i + 1 < args.len() => {
                tcp_port_opt = Some(parse_u16_arg(&args[i + 1])?);
                i += 2;
            }
            "-s" | "--session" if i + 1 < args.len() => {
                session = &args[i + 1];
                i += 2;
            }
            "-L" if i + 1 < args.len() => {
                local_fwd = Some(&args[i + 1]);
                i += 2;
            }
            "-R" if i + 1 < args.len() => {
                remote_fwd = Some(&args[i + 1]);
                i += 2;
            }
            "-h" | "--help" => {
                print_usage();
                return Ok(ExitCode::SUCCESS);
            }
            other if host_arg.is_none() && !other.starts_with('-') => {
                host_arg = Some(other);
                i += 1;
            }
            other if host_arg.is_some() => {
                cmd_parts.push(other);
                i += 1;
            }
            _ => {
                print_usage();
                return Ok(ExitCode::from(2));
            }
        }
    }

    let Some(harg) = host_arg else {
        print_usage();
        return Ok(ExitCode::from(2));
    };
    if local_fwd.is_some() || remote_fwd.is_some() {
        return run_forward_resolved(local_fwd, remote_fwd, harg, &opts);
    }

    let is_exec = !cmd_parts.is_empty();
    let default_port = if is_exec || force_tcp { 4443 } else { 4242 };
    let r = resolve_ssh_style_target(harg, default_port, &opts)?;
    let target = format_host_port(&r.host, r.port);

    let code = if is_exec {
        let cmd = cmd_parts.join(" ");
        let stdin_data = read_piped_stdin_bounded()?;
        run_mote2_tcp_exec_client_with_stdin(&target, &r.key_or_agent, r.server_pub, &cmd, &stdin_data)?
    } else if force_tcp {
        run_live_tcp_client(&target, &r.key_or_agent, r.server_pub, session)?
    } else {
        let fallback_target = format_host_port(&r.host, tcp_port_opt.unwrap_or(4443));
        run_live_client_with_options(&target, &r.key_or_agent, r.server_pub, session, Some(&fallback_target))?
    };
    Ok(ExitCode::from(code))
}

#[inline(never)]
fn run_cli(args: &[String]) -> Result<ExitCode, CliErr> {
    if args.is_empty() || args[0] == "bench" {
        run_benchmark_report()?;
        return Ok(ExitCode::SUCCESS);
    }
    match args[0].as_str() {
        "daemon" => cmd_daemon(&args[1..]),
        "cp" => cmd_cp(&args[1..]),
        "forward" => cmd_forward(&args[1..]),
        "bench-v2" => {
            run_mote2_benchmark_report()?;
            Ok(ExitCode::SUCCESS)
        }
        "exec-serve" => {
            if args.len() < 4 {
                return Err(CliErr::Msg("usage: mote exec-serve <ip:port> <key> <auth_keys>"));
            }
            let addr = parse_sock_addr(&args[1])?;
            let auth = load_authorized_keys_any(&args[3])?;
            let srv_id = load_identity_any(&args[2])?;
            run_mote2_tcp_exec_server(addr, srv_id, auth, Vec::new())?;
            Ok(ExitCode::SUCCESS)
        }
        "exec" => {
            if args.len() < 5 {
                return Err(CliErr::Msg("usage: mote exec <host:port> <key|agent> <pub_hex> <cmd>"));
            }
            let expected_srv = parse_hex_32(&args[3])?;
            let stdin_data = read_piped_stdin_bounded()?;
            let code = run_mote2_tcp_exec_client_with_stdin(
                &args[1],
                &args[2],
                expected_srv,
                &args[4],
                &stdin_data,
            )?;
            Ok(ExitCode::from(code))
        }
        "keygen" => {
            let path = args.get(1).ok_or("usage: mote keygen <key_file>")?;
            let pk = generate_identity_file(path)?;
            println!("public={}", hex_encode(&pk));
            Ok(ExitCode::SUCCESS)
        }
        "serve" => {
            if args.len() < 4 {
                return Err(CliErr::Msg("usage: mote serve <ip:port> <key> <auth_keys> [shell]"));
            }
            let addr = parse_sock_addr(&args[1])?;
            let shell = args.get(4).map(String::as_str).unwrap_or(default_shell());
            let auth = load_authorized_keys_any(&args[3])?;
            let srv_id = load_identity_any(&args[2])?;
            run_live_server(addr, shell, srv_id, &auth)?;
            Ok(ExitCode::SUCCESS)
        }
        "connect" => {
            if args.len() < 4 {
                return Err(CliErr::Msg(
                    "usage: mote connect <host:port> <key|agent> <pub_hex> [--tcp] [-s <name>]",
                ));
            }
            let expected_srv = parse_hex_32(&args[3])?;
            let mut use_tcp = false;
            let mut session = "main";
            let mut i = 4;
            while i < args.len() {
                match args[i].as_str() {
                    "--tcp" => {
                        use_tcp = true;
                        i += 1;
                    }
                    "-s" | "--session" if i + 1 < args.len() => {
                        session = &args[i + 1];
                        i += 2;
                    }
                    _ => i += 1,
                }
            }
            let code = if use_tcp {
                run_live_tcp_client(&args[1], &args[2], expected_srv, session)?
            } else {
                run_live_client_with_options(&args[1], &args[2], expected_srv, session, None)?
            };
            Ok(ExitCode::from(code))
        }
        _ => cmd_ssh_style_default(args),
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run_cli(&args) {
        Ok(code) => code,
        Err(e) => {
            print_cli_err(e);
            ExitCode::FAILURE
        }
    }
}
