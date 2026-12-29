use std::net::SocketAddr;
use std::process::ExitCode;
use std::time::Instant;

use mote::crypto::IdentityKey;
use mote::dict::compress_raw_no_dict;
use mote::mote2_runtime::{
    load_authorized_keys_any, load_identity_any, run_mote2_benchmark_report,
    run_mote2_tcp_exec_client, run_mote2_tcp_exec_server,
};
use mote::pty_sys::default_shell;
use mote::runtime::{
    generate_identity_file, load_authorized_keys_file, load_identity_file, parse_hex_32,
    run_live_client, run_live_server,
};
use mote::session::{ClientHandshake, HandshakeGate};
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

fn run_benchmark_report() -> Result<(), String> {
    println!("MOTE/1 (Next-SSH) Low-Bandwidth Benchmark Report [Rust Production]");
    println!("==================================================================");

    let t_start = Instant::now();
    let c_id = IdentityKey::from_seed([0x11; 32]);
    let s_id = IdentityKey::from_seed([0x22; 32]);
    let auth = [c_id.public];
    let mut gate = HandshakeGate::new();

    let (hs, ch_pkt) =
        ClientHandshake::start(&c_id, s_id.public, [0x33; 32], [0x55; 16], 24, 80, 1000);
    let sh_pkt = gate
        .on_client_hello(
            &s_id,
            &auth,
            &ch_pkt,
            0x4D4F_5445_0000_0001,
            [0x44; 32],
            [0x66; 16],
            2000,
        )
        .map_err(|e| format!("{e}"))?;
    let (mut cli, cc_pkt) = hs.finish(&sh_pkt, 3000).map_err(|e| format!("{e}"))?;
    let mut srv = gate
        .on_client_confirm(&cc_pkt, 1001, 24, 80, 4000)
        .map_err(|e| format!("{e}"))?;

    let handshake_bytes = ch_pkt.len() + sh_pkt.len() + cc_pkt.len();
    let t_hs_us = t_start.elapsed().as_micros();

    // Pre-build identical 2,000 log lines so VT timing measures pure emulation, not String formatting.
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

    // Lazy scrollback fetch of 24 lines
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
    let total_with_hs = handshake_bytes + steady_bidir;
    let (raw_w, raw_f) = pct_tenths(total_raw.saturating_sub(steady_bidir), total_raw);
    let (zstd_w, zstd_f) = pct_tenths(raw_zstd.len().saturating_sub(steady_bidir), raw_zstd.len());

    println!(
        "Scenario: 2,000-line build log burst on 24x80 terminal\n\
         \x20 Raw SSH byte stream:            {total_raw} bytes\n\
         \x20 Raw stream + zstd (-C equiv):   {} bytes\n\
         \x20 MOTE/1 3-msg mutual handshake:  {handshake_bytes} bytes ({t_hs_us} us)\n\
         \x20 MOTE/1 steady-state (diff+ACK): {steady_bidir} bytes (diff={diff_wire}, ack={ack_wire}, {sync_us} us)\n\
         \x20 MOTE/1 total incl. handshake:   {total_with_hs} bytes\n\
         \x20 MOTE/1 lazy scrollback (24 ln): {sb_wire} bytes (on demand only)\n\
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

    // Steady-state microbenchmarks (warmed, avoiding one-shot cold startup bias)
    const HS_ITERS: usize = 50;
    let mut hs_samples_ns = Vec::with_capacity(HS_ITERS);
    for i in 0..HS_ITERS {
        let mut g = HandshakeGate::new();
        let n_c = [i as u8; 16];
        let n_s = [(i as u8).wrapping_add(0x80); 16];
        let t0 = Instant::now();
        let (h, ch) = ClientHandshake::start(&c_id, s_id.public, [0x33; 32], n_c, 24, 80, 1000);
        let sh = g
            .on_client_hello(&s_id, &auth, &ch, 100 + i as u64, [0x44; 32], n_s, 2000)
            .map_err(|e| format!("{e}"))?;
        let (_c, cc) = h.finish(&sh, 3000).map_err(|e| format!("{e}"))?;
        let _s = g
            .on_client_confirm(&cc, 1001, 24, 80, 4000)
            .map_err(|e| format!("{e}"))?;
        hs_samples_ns.push(t0.elapsed().as_nanos() as u64);
    }
    hs_samples_ns.sort_unstable();
    let hs_med_ns = hs_samples_ns[HS_ITERS / 2];

    const VT_ITERS: usize = 100;
    let mut vt_samples_ns = Vec::with_capacity(VT_ITERS);
    let mut vt_check = 0u64;
    for _ in 0..VT_ITERS {
        let mut term = VirtualTerminal::new(24, 80);
        let t0 = Instant::now();
        for &(s, e) in &line_ranges {
            term.feed(&raw_all[s..e]);
        }
        vt_samples_ns.push(t0.elapsed().as_nanos() as u64);
        vt_check ^= term.scrollback_len();
    }
    vt_samples_ns.sort_unstable();
    let vt_med_ns = vt_samples_ns[VT_ITERS / 2].max(1);
    let vt_mbps = (total_raw as u128 * 1_000) / (vt_med_ns as u128);

    const SYNC_ITERS: usize = 1000;
    let mut sync_samples_ns = Vec::with_capacity(SYNC_ITERS);
    let mut total_sync_wire = 0usize;
    let mut now_us = 1_000_000u64;
    for i in 0..SYNC_ITERS {
        let (s, e) = line_ranges[i % line_ranges.len()];
        srv.feed_pty_output(&raw_all[s..e]);
        now_us += 25_000;
        let t0 = Instant::now();
        let sp = srv.poll_tx(now_us).map_err(|err| format!("{err}"))?;
        for p in &sp {
            total_sync_wire += p.len();
            cli.on_packet(p, now_us + 500)
                .map_err(|err| format!("{err}"))?;
        }
        let cp = cli.poll_tx(now_us + 500).map_err(|err| format!("{err}"))?;
        for p in &cp {
            total_sync_wire += p.len();
            srv.on_packet(p, 1001, now_us + 1000)
                .map_err(|err| format!("{err}"))?;
        }
        sync_samples_ns.push(t0.elapsed().as_nanos() as u64);
    }
    let steady_match = (0..24u64).all(|r| cli.viewport.row_text(r) == srv.sync.term.row_text(r));
    if !steady_match || vt_check == u64::MAX {
        return Err("steady-state viewport mismatch!".into());
    }
    sync_samples_ns.sort_unstable();
    let sync_med_ns = sync_samples_ns[SYNC_ITERS / 2];
    let sync_p95_ns = sync_samples_ns[(SYNC_ITERS * 95) / 100];
    let avg_wire = total_sync_wire / SYNC_ITERS;

    println!(
        "Steady-State Microbenchmarks (warmed):\n\
         \x20 Handshake 3-msg (50x med):       {}.{} us\n\
         \x20 VT feed 2,000 lines (100x med):  {}.{} us (~{} MB/s)\n\
         \x20 Sync round-trip (1000x med/p95): {}.{} / {}.{} us ({avg_wire} bytes/sync, exact={steady_match})",
        hs_med_ns / 1000,
        (hs_med_ns % 1000) / 100,
        vt_med_ns / 1000,
        (vt_med_ns % 1000) / 100,
        vt_mbps,
        sync_med_ns / 1000,
        (sync_med_ns % 1000) / 100,
        sync_p95_ns / 1000,
        (sync_p95_ns % 1000) / 100,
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
            let auth = match load_authorized_keys_file(&args[3]) {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("mote: {e}");
                    return ExitCode::FAILURE;
                }
            };
            let srv_id = match load_identity_file(&args[2]) {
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
                    "usage: mote connect <ip:port> <client_key_file> <pinned_server_pub_hex>"
                );
                return ExitCode::from(2);
            }
            let Ok(addr) = args[1].parse::<SocketAddr>() else {
                eprintln!("mote: invalid remote address: {}", args[1]);
                return ExitCode::from(2);
            };
            let expected_srv = match parse_hex_32(&args[3]) {
                Ok(k) => k,
                Err(e) => {
                    eprintln!("mote: invalid server pubkey hex: {e}");
                    return ExitCode::from(2);
                }
            };
            let cli_id = match load_identity_file(&args[2]) {
                Ok(k) => k,
                Err(e) => {
                    eprintln!("mote: {e}");
                    return ExitCode::FAILURE;
                }
            };
            match run_live_client(addr, cli_id, expected_srv) {
                Ok(code) => ExitCode::from(code),
                Err(e) => {
                    eprintln!("mote: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        _ => {
            eprintln!("usage: mote [bench | bench-v2 | keygen <file> | serve <ip:port> <key> <auth_keys> [shell] | connect <ip:port> <key> <server_pub_hex> | exec-serve <ip:port> <key> <auth_keys> | exec <host:port> <key|agent> <server_pub_hex> <cmd>]");
            ExitCode::from(2)
        }
    }
}
