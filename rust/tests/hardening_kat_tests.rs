//! Deterministic adversarial parser fuzz-corpus tests, panic-safety checks,
//! and Known-Answer Test (KAT) vectors for Mote wire formats & cryptographic structures.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};

use mote::crypto::IdentityKey;
use mote::frame::decode_frames;
use mote::mote2_crypto::{
    decode_and_verify_client_hello2, decode_and_verify_server_hello2, decode_client_confirm2,
    decode_cookie_retry, encode_client_confirm2, encode_cookie_retry, HandshakeReassembler,
    MoteCert, CAP_EXEC,
};
use mote::mote2_features::{
    decode_mote2_frame, encode_mote2_frame, Mote2DaemonHub, Mote2Frame, TcpFrameBuffer,
    CHAN_KIND_BULK_CP,
};
use mote::openssh_compat::{
    format_openssh_fingerprint_sha256, lookup_known_host_ed25519, parse_authorized_keys_mixed,
    parse_openssh_ed25519_private_key_with_passphrase, parse_target_spec, resolve_ssh_config,
};
use mote::pairing::{decode_ephemeral_grant, mint_ephemeral_grant, PairInvite};
use mote::privsep::{decode_privsep_bootstrap, encode_privsep_bootstrap, ExecBrokerClient};
use mote::sync::{apply_state_diff, capture_viewport, StateSyncServer, ViewportState};
use mote::v03_ops::{
    unpack_dir_archive, validate_archive_rel_path, verify_audit_jsonl, PersistentAuditLog,
};
use mote::varint::hex_encode;
use mote::vt::VirtualTerminal;
use zeroize::Zeroizing;

static SEQ: AtomicU64 = AtomicU64::new(0);

fn unique_tmp_dir(tag: &str) -> std::path::PathBuf {
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let p = std::env::temp_dir().join(format!("mote_kat_{tag}_{}_{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&p);
    std::fs::create_dir_all(&p).expect("create kat tmp dir");
    p
}

struct XorShift64(u64);
impl XorShift64 {
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
    fn fill(&mut self, dst: &mut [u8]) {
        for b in dst.iter_mut() {
            *b = (self.next_u64() & 0xFF) as u8;
        }
    }
}

#[test]
fn fuzz_all_untrusted_parsers_no_panic() {
    let unpack_dir = unique_tmp_dir("fuzz_unpack");
    let srv_pub = IdentityKey::from_seed([0x42; 32]).public;
    let cli_pub = IdentityKey::from_seed([0x24; 32]).public;

    // Explicit edge-case regression seeds (including single-quote slice bug regression!)
    let edge_seeds: &[&[u8]] = &[
        b"",
        b"'",
        b"\"",
        b"''",
        b"\"\"",
        b"mote join '",
        b"mote join \"",
        b"mote://pair?",
        b"mote://pair?h=127.0.0.1:1&p=AAA&c=BBB&e=0",
        b"mote_grant_v1.",
        b"MOTEDIR1",
        b"MPB1\x04",
        b"MPB1\x06",
        b"{\"seq\":0}",
        b"\x1b[999999;999999H\x1b]52;c;AAAA\x07\x1b[?1049h\x1b[2J\x1b[38;2;255;0;128m",
        b"\xff\xfe\xfd\x80\xc0\xaf\xe0\x80\xaf",
        b"-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----\n",
        b"Host *\n  Port 99999999999999999999\n  HostName [::1]:4443\n",
        b"@revoked [example.com]:4443 ssh-ed25519 AAAA\n",
        b"../../../etc/passwd",
        b"/abs/path",
        b"foo\0bar",
    ];

    let mut rng = XorShift64(0xDEAD_BEEF_CAFE_BABE);
    let mut hub = Mote2DaemonHub::new(
        IdentityKey::from_seed([0x42; 32]),
        [0x55; 32],
        true,
        vec![cli_pub],
        vec![],
    );

    let run_one = |data: &[u8], hub: &mut Mote2DaemonHub| {
        let _ = decode_frames(data);
        let _ = decode_mote2_frame(data);
        let _ = decode_cookie_retry(data);
        let _ = decode_client_confirm2(data);
        let _ = decode_and_verify_client_hello2(data);
        let _ = decode_and_verify_server_hello2(data, &srv_pub, &cli_pub);
        let _ = MoteCert::decode(data);
        let _ = decode_privsep_bootstrap(data);

        let mut tb = TcpFrameBuffer::new();
        let _ = tb.push_and_drain(data);
        let mut reasm = HandshakeReassembler::new();
        let _ = reasm.push(1, data, 10_000);
        let _ = hub.on_client_hello2(
            data,
            1,
            1,
            [0x11; 32],
            [0x22; 32],
            [0x33; 16],
            10_000,
            1_700_000_000,
        );
        let _ = hub.on_client_confirm2(data, 1, 10_005, 1_700_000_000);

        let mut vt = VirtualTerminal::new(24, 80);
        vt.feed(data);

        if let Ok(s) = core::str::from_utf8(data) {
            let _ = parse_openssh_ed25519_private_key_with_passphrase(s, Some(b"fuzzpass"));
            let _ = parse_authorized_keys_mixed(s);
            let _ = lookup_known_host_ed25519(s, "example.com", 4443);
            let _ = resolve_ssh_config(s, "prod");
            let _ = parse_target_spec(s, 4443);
            let _ = PairInvite::parse_uri(s);
            let _ = decode_ephemeral_grant(s, 1_700_000_000);
            let _ = validate_archive_rel_path(s);
            let _ = verify_audit_jsonl(s, &srv_pub);
        }
        let _ = unpack_dir_archive(data, &unpack_dir);
    };

    for seed in edge_seeds {
        run_one(seed, &mut hub);
    }

    // 1,500 deterministic PRNG inputs spanning sizes 1..=2048 bytes + structured header mutations
    let mut buf = Vec::with_capacity(2048);
    for i in 0..1500u32 {
        let len = match i % 5 {
            0 => (rng.next_u64() as usize) % 16 + 1,
            1 => (rng.next_u64() as usize) % 128 + 1,
            2 => (rng.next_u64() as usize) % 512 + 1,
            _ => (rng.next_u64() as usize) % 2048 + 1,
        };
        buf.resize(len, 0);
        rng.fill(&mut buf);

        // Bias some inputs toward real magic prefixes so deeper parser branches execute
        if i % 7 == 0 && buf.len() >= 8 {
            buf[..8].copy_from_slice(b"MOTEDIR1");
        } else if i % 11 == 0 && buf.len() >= 4 {
            buf[..4].copy_from_slice(b"MPB1");
        } else if i % 13 == 0 && buf.len() >= 2 {
            buf[0] = 0x1B;
            buf[1] = b'[';
        }
        run_one(&buf, &mut hub);
    }

    let _ = std::fs::remove_dir_all(&unpack_dir);
}

#[test]
fn deterministic_wire_and_crypto_kat_vectors() {
    // 1. Deterministic Ed25519 identity + OpenSSH fingerprint KAT
    let subj = IdentityKey::from_seed([0x11; 32]);
    let ca = IdentityKey::from_seed([0x22; 32]);
    let subj_hex = hex_encode(&subj.public);
    let subj_fp = format_openssh_fingerprint_sha256(&subj.public);
    assert_eq!(subj_hex.len(), 64);
    assert!(subj_fp.starts_with("SHA256:"));

    // 2. Deterministic MoteCert KAT + bit-flip tamper rejection on EVERY wire byte
    let cert = MoteCert::issue(
        &ca,
        subj.public,
        42,
        1_700_000_000,
        1_700_003_600,
        CAP_EXEC,
        "uname",
    )
    .expect("sign KAT cert");
    let cert_wire = cert.encode().expect("encode KAT cert");
    // 1(ver) + 32(subj) + 32(iss) + 8(serial) + 8(after) + 8(before) + 4(caps) + 2(plen) + 5("uname") + 64(sig) = 164
    assert_eq!(cert_wire.len(), 164);
    assert_eq!(cert_wire[0], 1);
    let dec_cert = MoteCert::decode(&cert_wire).expect("decode KAT cert");
    dec_cert
        .verify(&[ca.public], 1_700_000_500)
        .expect("verify KAT cert");
    assert!(
        dec_cert.verify(&[ca.public], 1_700_003_600).is_err(),
        "cert must reject exact expiry boundary"
    );
    for byte_idx in 0..cert_wire.len() {
        let mut tampered = cert_wire.clone();
        tampered[byte_idx] ^= 0x01;
        let ok = MoteCert::decode(&tampered)
            .and_then(|c| c.verify(&[ca.public], 1_700_000_500))
            .is_ok();
        assert!(!ok, "tampered MoteCert byte {byte_idx} must fail verification");
    }

    // 3. Deterministic CookieRetry & ClientConfirm2 wire KAT
    let retry = encode_cookie_retry(&[0xAA; 16], &[0xBB; 16]);
    assert_eq!(retry.len(), 34);
    assert_eq!(
        decode_cookie_retry(&retry).unwrap(),
        ([0xAA; 16], [0xBB; 16])
    );
    let cc = encode_client_confirm2(0x0102_0304_0506_0708, &[0xCC; 32]);
    assert_eq!(cc.len(), 42);
    assert_eq!(
        decode_client_confirm2(&cc).unwrap(),
        (0x0102_0304_0506_0708, [0xCC; 32])
    );

    // 4. MPB1 privsep bootstrap KAT (IPv4 = 43 bytes)
    let brk = ExecBrokerClient {
        addr: "127.0.0.1:45678".parse::<SocketAddr>().unwrap(),
        token: Zeroizing::new([0x33; 32]),
    };
    let mpb1 = encode_privsep_bootstrap(&brk).expect("encode MPB1");
    assert_eq!(mpb1.len(), 43);
    assert_eq!(&mpb1[0..5], b"MPB1\x04");
    assert_eq!(&mpb1[5..9], &[127, 0, 0, 1]);
    assert_eq!(&mpb1[9..11], &45678u16.to_be_bytes());
    let mpb1_dec = decode_privsep_bootstrap(&mpb1).expect("decode MPB1");
    assert_eq!(mpb1_dec.addr, brk.addr);
    assert_eq!(*mpb1_dec.token, *brk.token);

    // 5. PairInvite URI canonical encoding KAT
    let invite = PairInvite {
        host_port: "198.51.100.10:4449".to_owned(),
        server_pub: subj.public,
        token: Zeroizing::new([0x77; 16]),
        expires_unix: 1_800_000_000,
        daemon_udp_port: 4242,
        daemon_tcp_port: 4443,
    };
    let uri = invite.encode_uri().expect("encode pair URI");
    assert!(uri.starts_with("mote://pair?h=198.51.100.10:4449&p="));
    assert!(!uri.contains("&u="));
    assert!(!uri.contains("&t="));
    let parsed = PairInvite::parse_uri(&uri).expect("parse pair URI");
    assert_eq!(parsed.server_pub, invite.server_pub);
    assert_eq!(*parsed.token, *invite.token);
    assert_eq!(parsed.expires_unix, 1_800_000_000);

    // 6. Ephemeral MOTE_GRANT round-trip + expiry check
    let (grant_str, minted_cert) =
        mint_ephemeral_grant(&ca, 300, CAP_EXEC, "uname").expect("mint grant");
    let dec_g =
        decode_ephemeral_grant(&grant_str, minted_cert.valid_after_s + 10).expect("decode grant");
    assert_eq!(dec_g.cert.allowed_cmd_prefix, "uname");
    assert_eq!(dec_g.cert.caps_mask, CAP_EXEC);
    assert!(
        decode_ephemeral_grant(&grant_str, minted_cert.valid_before_s).is_err(),
        "grant must expire at exact valid_before_s"
    );

    // 7. Mote2Frame wire round-trip KAT
    let frames = vec![
        Mote2Frame::ExecReq {
            req_id: 7,
            command: "uname -sr".to_owned(),
        },
        Mote2Frame::ChanOpen {
            chan_id: 9,
            kind: CHAN_KIND_BULK_CP,
            target_host: "/tmp/file.bin".to_owned(),
            target_port: 1,
        },
        Mote2Frame::ChanData {
            chan_id: 9,
            offset: 1024,
            eof: false,
            data: vec![1, 2, 3, 4],
        },
        Mote2Frame::ChanClose {
            chan_id: 9,
            code: 0,
        },
    ];
    for f in frames {
        let mut enc = Vec::new();
        encode_mote2_frame(&f, &mut enc);
        let dec = decode_mote2_frame(&enc).expect("decode Mote2Frame");
        assert_eq!(dec, f);
    }

    // 8. PersistentAuditLog Ed25519 hash-chain KAT + tamper check
    let dir = unique_tmp_dir("audit_kat");
    let log_path = dir.join("audit.jsonl");
    let log = PersistentAuditLog::open_verified(&log_path, &subj.public).expect("open audit");
    log.record(&subj, 1_700_000_001, 100, "actor1", "exec", "uname -sr");
    log.record(&subj, 1_700_000_002, 101, "actor1", "exec_denied", "id");
    drop(log);
    let txt = std::fs::read_to_string(&log_path).expect("read audit");
    assert_eq!(verify_audit_jsonl(&txt, &subj.public).unwrap(), 2);
    let tampered = txt.replace("uname -sr", "uname -a!");
    assert!(verify_audit_jsonl(&tampered, &subj.public).is_err());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn vt_and_state_sync_heavy_escape_convergence() {
    let mut srv = StateSyncServer::new(24, 80);
    let mut cli = ViewportState::empty(24, 80);

    let chunks: &[&[u8]] = &[
        b"\x1b[2J\x1b[H\x1b[1;32mBuild start\x1b[0m\r\n",
        b"line with CJK \xe4\xb8\xad\xe6\x96\x87 and truecolor \x1b[38;2;12;200;255mOK\x1b[0m\r\n",
        b"\x1b[?1049h\x1b[HALT SCREEN TUI\x1b[24;1HStatus bar",
        b"\x1b[?1049lBack to primary screen\r\n",
        b"\x1b]0;malicious title\x07\x1b[6n\x1b[cNormal text after queries\r\n",
    ];
    for ch in chunks {
        srv.feed(ch);
        let (diff, snap) = srv.prepare_diff(0);
        assert!(apply_state_diff(&mut cli, &diff));
        srv.mark_emitted(snap);
        assert!(srv.on_client_ack(diff.target_gen));
    }
    srv.resize(30, 100);
    srv.feed(b"Post-resize line\r\n");
    let (diff, snap) = srv.prepare_diff(0);
    assert!(apply_state_diff(&mut cli, &diff));
    srv.mark_emitted(snap);
    assert!(srv.on_client_ack(diff.target_gen));

    let srv_vp = capture_viewport(&srv.term, srv.current_gen, false);
    assert_eq!(cli.rows, 30);
    assert_eq!(cli.cols, 100);
    for r in 0..30 {
        assert_eq!(
            srv_vp.row_text(r).trim_end(),
            cli.row_text(r).trim_end(),
            "VT row {r} diverged between server and client"
        );
    }
}
