use std::net::SocketAddr;
use std::process::ExitCode;
use std::time::Instant;

use mote::crypto::IdentityKey;
use mote::dict::compress_raw_no_dict;
use mote::mote2_crypto::{
    decode_cookie_retry, ClientHandshakeV2, HandshakeReassembler, CAP_ALL_INTERACTIVE,
};
use mote::mote2_features::Mote2DaemonHub;
use mote::mote2_runtime::{
    load_authorized_keys_any, load_identity_any, run_mote2_benchmark_report,
    run_mote2_tcp_exec_client, run_mote2_tcp_exec_server,
};
use mote::pty_sys::default_shell;
use mote::runtime::{generate_identity_file, parse_hex_32, run_live_client, run_live_server};
use mote::session::{ClientSession, ServerSession};
use mote::varint::hex_encode;
use mote::vt::VirtualTerminal;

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

fn establish_pq_pair(
    c_id: &IdentityKey,
    s_id: IdentityKey,
    nonce: [u8; 16],
    require_cookie: bool,
) -> Result<(ServerSession, ClientSession, usize, usize), String> {
    let srv_pub = s_id.public;
    let mut hub = Mote2DaemonHub::new(s_id, [0x99; 32], require_cookie, vec![c_id.public], vec![]);

    let mut cookie = [0u8; 16];
    let mut cookie_bytes = 0usize;
    if require_cookie {
        let (_, ch0_frags) = ClientHandshakeV2::start(
            c_id,
            srv_pub,
            [0x33; 32],
            [0x34; 32],
            [0x35; 32],
            nonce,
            [0u8; 16],
            CAP_ALL_INTERACTIVE,
            "main",
            &[],
        )
        .map_err(|e| format!("{e}"))?;
        let mut ch0 = None;
        for f in &ch0_frags {
            if let Some(m) = hub.reassembler.push(1001, f, 1000).map_err(|e| format!("{e}"))? {
                ch0 = Some(m);
            }
        }
        let (_, hs0, body0) = ch0.ok_or("ch0 reassembly")?;
        let retry = hub
            .on_client_hello2(&body0, hs0, 1001, [0x44; 32], [0x45; 32], [0x66; 16], 1000, 500)
            .map_err(|e| format!("{e}"))?;
        cookie_bytes = retry[0].len();
        let (_, c) = decode_cookie_retry(&retry[0]).map_err(|e| format!("{e}"))?;
        cookie = c;
    }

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
    )
    .map_err(|e| format!("{e}"))?;
    let mut wire = 0usize;
    let mut ch_msg = None;
    for f in &ch_frags {
        wire += f.len();
        if let Some(m) = hub.reassembler.push(1001, f, 2000).map_err(|e| format!("{e}"))? {
            ch_msg = Some(m);
        }
    }
    let (_, hs_id, ch_body) = ch_msg.ok_or("ch reassembly")?;
    let sh_frags = hub
        .on_client_hello2(&ch_body, hs_id, 1001, [0x44; 32], [0x45; 32], [0x66; 16], 2000, 500)
        .map_err(|e| format!("{e}"))?;
    let mut cli_reasm = HandshakeReassembler::new();
    let mut sh_msg = None;
    for f in &sh_frags {
        wire += f.len();
        if let Some(m) = cli_reasm.push(2002, f, 3000).map_err(|e| format!("{e}"))? {
            sh_msg = Some(m);
        }
    }
    let (_, _, sh_body) = sh_msg.ok_or("sh reassembly")?;
    let (cli_keys, _, cc_frags) = hs.finish(&sh_body, 3000).map_err(|e| format!("{e}"))?;
    let mut cc_msg = None;
    for f in &cc_frags {
        wire += f.len();
        if let Some(m) = hub.reassembler.push(1001, f, 4000).map_err(|e| format!("{e}"))? {
            cc_msg = Some(m);
        }
    }
    let (_, _, cc_body) = cc_msg.ok_or("cc reassembly")?;
    let (srv_keys, cli_pub, confirm_mac) = hub
        .take_confirmed_interactive(&cc_body, 1001, 4000, 500)
        .map_err(|e| format!("{e}"))?;
    let srv = ServerSession::from_v2(srv_keys, 1001, cli_pub, confirm_mac, 24, 80, 4000);
    let cli = ClientSession::from_v2(cli_keys, srv_pub, cc_frags[0].clone(), 24, 80, 4000);
    Ok((srv, cli, wire, cookie_bytes))
}

fn run_benchmark_report() -> Result<(), String> {
    println!("Mote Unified Post-Quantum Benchmark Report [v0.1.0-alpha.1]");
    println!("===========================================================");

    let c_id = IdentityKey::from_seed([0x11; 32]);
    let t_start = Instant::now();
    let (mut srv, mut cli, handshake_bytes, cookie_bytes) =
        establish_pq_pair(&c_id, IdentityKey::from_seed([0x22; 32]), [0x55; 16], true)?;
    let t_hs_us = t_start.elapsed().as_micros();

    let (raw_all, line_ranges) = build_log_burst(2000);
    let t_feed = Instant::now();
    for &(s, e) in &line_ranges {
        srv.feed_pty_output(&raw_all[s..e]);
    }
    let feed_us = t_feed.elapsed().as_micros();
    let raw_zstd = compress_raw_no_dict(&raw_all, 3).map_err(|e| format!("{e}"))?;

    let t_sync = Instant::now();
    let s_pkts = srv.poll_tx(100_000).map_err(|e| format!("{e}"))?;
    let mut diff_wire = 0usize;
    for p in &s_pkts {
        diff_wire += p.len();
        cli.on_packet(p, 300_000).map_err(|e| format!("{e}"))?;
    }
    let c_pkts = cli.poll_tx(300_000).map_err(|e| format!("{e}"))?;
    let mut ack_wire = 0usize;
    for p in &c_pkts {
        ack_wire += p.len();
        srv.on_packet(p, 1001, 500_000).map_err(|e| format!("{e}"))?;
    }
    let sync_us = t_sync.elapsed().as_micros();

    let _ = cli.request_scrollback(0, 24);
    let mut sb_wire = 0usize;
    for p in cli.poll_tx(510_000).map_err(|e| format!("{e}"))? {
        sb_wire += p.len();
        srv.on_packet(&p, 1001, 520_000).map_err(|e| format!("{e}"))?;
    }
    for p in srv.poll_tx(530_000).map_err(|e| format!("{e}"))? {
        sb_wire += p.len();
        cli.on_packet(&p, 540_000).map_err(|e| format!("{e}"))?;
    }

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
        return Err("viewport mismatch!".into());
    }

    // Warmed microbenchmarks
    const HS_ITERS: usize = 50;
    let mut hs_samples_ns = Vec::with_capacity(HS_ITERS);
    for i in 0..HS_ITERS {
        let t0 = Instant::now();
        let _ = establish_pq_pair(
            &c_id,
            IdentityKey::from_seed([0x22; 32]),
            [i as u8; 16],
            false,
        )?;
        hs_samples_ns.push(t0.elapsed().as_nanos() as u64);
    }
    hs_samples_ns.sort_unstable();
    let hs_med_ns = hs_samples_ns[HS_ITERS / 2];

    const VT_ITERS: usize = 100;
    let mut vt_samples_ns = Vec::with_capacity(VT_ITERS);
    let mut vt_bench = VirtualTerminal::new(24, 80);
    for _ in 0..VT_ITERS {
        let t0 = Instant::now();
        for &(s, e) in &line_ranges {
            vt_bench.feed(&raw_all[s..e]);
        }
        vt_samples_ns.push(t0.elapsed().as_nanos() as u64);
    }
    vt_samples_ns.sort_unstable();
    let vt_med_ns = vt_samples_ns[VT_ITERS / 2];
    let vt_mb_s = if vt_med_ns > 0 {
        (total_raw as u128 * 1_000_000_000u128) / (vt_med_ns as u128 * 1_048_576u128)
    } else {
        0
    };

    const SYNC_ITERS: usize = 1000;
    let mut sync_samples_ns = Vec::with_capacity(SYNC_ITERS);
    let mut sim_t = 1_000_000u64;
    let mut total_sync_wire = 0usize;
    let mut line_buf = Vec::with_capacity(96);
    for i in 0..SYNC_ITERS as u64 {
        line_buf.clear();
        line_buf.extend_from_slice(b"2026-12-29T09:45:01Z INFO [sync] step=");
        push_u64_ascii(&mut line_buf, i);
        line_buf.extend_from_slice(b" ok\r\n");
        let t0 = Instant::now();
        srv.feed_pty_output(&line_buf);
        sim_t += 50_000;
        let sp = srv.poll_tx(sim_t).map_err(|e| format!("{e}"))?;
        for p in &sp {
            total_sync_wire += p.len();
            cli.on_packet(p, sim_t + 1_000).map_err(|e| format!("{e}"))?;
        }
        let cp = cli.poll_tx(sim_t + 1_000).map_err(|e| format!("{e}"))?;
        for p in &cp {
            total_sync_wire += p.len();
            srv.on_packet(p, 1001, sim_t + 2_000).map_err(|e| format!("{e}"))?;
        }
        sync_samples_ns.push(t0.elapsed().as_nanos() as u64);
    }
    sync_samples_ns.sort_unstable();
    let sync_med_ns = sync_samples_ns[SYNC_ITERS / 2];
    let sync_p95_ns = sync_samples_ns[(SYNC_ITERS * 95) / 100];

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

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() || args[0] == "bench" {
        return match run_benchmark_report() {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("mote: {e}");
                ExitCode::FAILURE
            }
        };
    }
    match args[0].as_str() {
        "bench-v2" => match run_mote2_benchmark_report() {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("mote: {e}");
                ExitCode::FAILURE
            }
        },
        "exec-serve" => {
            if args.len() < 4 {
                eprintln!(
                    "usage: mote exec-serve <bind_ip:port> <server_key_file> <authorized_keys_file>"
                );
                return ExitCode::from(2);
            }
            let Ok(addr) = args[1].parse::<SocketAddr>() else {
                eprintln!("mote: invalid bind address: {}", args[1]);
                return ExitCode::from(2);
            };
            let auth = match load_authorized_keys_any(&args[3]) {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("mote: {e}");
                    return ExitCode::FAILURE;
                }
            };
            let srv_id = match load_identity_any(&args[2]) {
                Ok(k) => k,
                Err(e) => {
                    eprintln!("mote: {e}");
                    return ExitCode::FAILURE;
                }
            };
            match run_mote2_tcp_exec_server(addr, srv_id, auth, Vec::new()) {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => {
                    eprintln!("mote: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        "exec" => {
            if args.len() < 5 {
                eprintln!(
                    "usage: mote exec <host:port> <key_file|agent> <pinned_server_pub_hex> <command>"
                );
                return ExitCode::from(2);
            }
            let expected_srv = match parse_hex_32(&args[3]) {
                Ok(k) => k,
                Err(e) => {
                    eprintln!("mote: invalid server pubkey hex: {e}");
                    return ExitCode::from(2);
                }
            };
            match run_mote2_tcp_exec_client(&args[1], &args[2], expected_srv, &args[4]) {
                Ok(code) => ExitCode::from(code),
                Err(e) => {
                    eprintln!("mote: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        "keygen" => {
            let Some(path) = args.get(1) else {
                eprintln!("usage: mote keygen <key_file>");
                return ExitCode::from(2);
            };
            match generate_identity_file(path) {
                Ok(pk) => {
                    println!("public={}", hex_encode(&pk));
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("mote: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        "serve" => {
            if args.len() < 4 {
                eprintln!(
                    "usage: mote serve <bind_ip:port> <server_key_file> <authorized_keys_file> [shell]"
                );
                return ExitCode::from(2);
            }
            let Ok(addr) = args[1].parse::<SocketAddr>() else {
                eprintln!("mote: invalid bind address: {}", args[1]);
                return ExitCode::from(2);
            };
            let shell: &str = args.get(4).map(|s| s.as_str()).unwrap_or(default_shell());
            let auth = match load_authorized_keys_any(&args[3]) {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("mote: {e}");
                    return ExitCode::FAILURE;
                }
            };
            let srv_id = match load_identity_any(&args[2]) {
                Ok(k) => k,
                Err(e) => {
                    eprintln!("mote: {e}");
                    return ExitCode::FAILURE;
                }
            };
            match run_live_server(addr, shell, srv_id, &auth) {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => {
                    eprintln!("mote: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        "connect" => {
            if args.len() < 4 {
                eprintln!(
                    "usage: mote connect <host:port> <key_file|agent> <pinned_server_pub_hex>"
                );
                return ExitCode::from(2);
            }
            let expected_srv = match parse_hex_32(&args[3]) {
                Ok(k) => k,
                Err(e) => {
                    eprintln!("mote: invalid server pubkey hex: {e}");
                    return ExitCode::from(2);
                }
            };
            match run_live_client(&args[1], &args[2], expected_srv) {
                Ok(code) => ExitCode::from(code),
                Err(e) => {
                    eprintln!("mote: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        _ => {
            eprintln!("usage: mote [bench | keygen <file> | serve <ip:port> <key> <auth_keys> [shell] | connect <host:port> <key|agent> <server_pub_hex> | exec-serve <ip:port> <key> <auth_keys> | exec <host:port> <key|agent> <server_pub_hex> <cmd>]");
            ExitCode::from(2)
        }
    }
}
