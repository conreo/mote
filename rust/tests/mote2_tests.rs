use hmac::{Hmac, Mac};
use mote::crypto::{IdentityKey, MAX_UDP_PACKET};
use mote::mote2_crypto::{
    ct_eq_16, ct_eq_32, decode_cookie_retry, mlkem768_encaps_deterministic, AuditLog,
    ClientHandshakeV2, CookieAuthority, HandshakeReassembler, Mote2CryptoError, MoteCert,
    SealV2Flags, CAP_AGENT_STREAM, CAP_ALL_INTERACTIVE, CAP_EXEC, CAP_PORT_FWD, CAP_READ_ONLY,
    HS2_MSG_CLIENT_HELLO, PKT_V2_HANDSHAKE_FRAG, V2_REKEY_TIME_US,
};
use mote::mote2_features::{
    decode_mote2_frame, encode_mote2_frame, encode_tcp_frame, format_agent_record_json, BlobStore,
    Mote2DaemonHub, Mote2Frame, TcpFrameBuffer, CHAN_KIND_TCP_FWD, MAX_BLOB_STORE_BYTES,
    MAX_DAEMON_SESSIONS, OWNER_AGENT, OWNER_HUMAN, PROVISIONAL_V2_TTL_US, STREAM_STDIN,
    V2_FRAME_AGENT_SYNC,
};
use mote::mote2_runtime::{run_mote2_tcp_exec_server, run_noninteractive_exec};
use mote::openssh_compat::{
    base64_decode, base64_encode, format_openssh_ed25519_private_key, format_openssh_ed25519_pub,
    parse_authorized_keys_mixed, parse_openssh_ed25519_private_key, parse_openssh_ed25519_pub,
    parse_target_spec, resolve_ssh_config, verify_known_hosts, OpenSshError,
};
use mote::varint::{encode_varint, CodecError};
use sha1::Sha1;

type HmacSha1 = Hmac<Sha1>;

#[test]
fn mote2_pq_handshake_cookie_rekey_cert_multiplayer_and_audit() {
    let srv_id = IdentityKey::from_seed([0x21; 32]);
    let ca_id = IdentityKey::from_seed([0x31; 32]);
    let cli_id = IdentityKey::from_seed([0x41; 32]);
    let agent_id = IdentityKey::from_seed([0x51; 32]);
    let srv_pub = srv_id.public;
    let ca_pub = ca_id.public;

    let mut hub = Mote2DaemonHub::new(srv_id, [0x99; 32], true, vec![cli_id.public], vec![ca_pub]);

    // R5: Different expected_server_pub MUST change ClientHello2 signing input
    let (_, sig_a) = ClientHandshakeV2::prepare_external(
        cli_id.public,
        srv_pub,
        [0xA1; 32],
        [0xA2; 32],
        [0xA3; 32],
        [0xB1; 16],
        [0u8; 16],
        CAP_EXEC,
        "prod",
        &[],
    )
    .unwrap();
    let (_, sig_b) = ClientHandshakeV2::prepare_external(
        cli_id.public,
        [0x77; 32],
        [0xA1; 32],
        [0xA2; 32],
        [0xA3; 32],
        [0xB1; 16],
        [0u8; 16],
        CAP_EXEC,
        "prod",
        &[],
    )
    .unwrap();
    assert_ne!(sig_a, sig_b);

    // R15: Oversized cert prefix (> 256B) rejected before signing
    assert_eq!(
        MoteCert::issue(&ca_id, cli_id.public, 9, 100, 200, CAP_EXEC, &"a".repeat(257)),
        Err(Mote2CryptoError::PacketTooLarge)
    );

    // 1. Stateless anti-DoS cookie challenge (34B, zero provisional state)
    let (_, frags0) = ClientHandshakeV2::start(
        &cli_id,
        srv_pub,
        [0xA1; 32],
        [0xA2; 32],
        [0xA3; 32],
        [0xB1; 16],
        [0u8; 16],
        CAP_ALL_INTERACTIVE,
        "prod",
        &[],
    )
    .unwrap();
    assert_eq!(frags0.len(), 2);
    for f in &frags0 {
        assert!(f.len() <= MAX_UDP_PACKET);
    }
    let mut ch0 = None;
    for f in &frags0 {
        if let Some(m) = hub.reassembler.push(777, f, 1000).unwrap() {
            ch0 = Some(m);
        }
    }
    let (_, hsid0, ch0_b) = ch0.unwrap();
    let retry = hub
        .on_client_hello2(&ch0_b, hsid0, 777, [0xC1; 32], [0xC2; 32], [0xC3; 16], 1000, 500)
        .unwrap();
    assert_eq!(retry.len(), 1);
    assert_eq!(retry[0].len(), 34);
    assert!(hub.provisional.is_empty());
    let (echo_nonce, cookie) = decode_cookie_retry(&retry[0]).unwrap();
    assert!(ct_eq_16(&echo_nonce, &[0xB1; 16]));

    // 2. Retry with valid cookie + R12 cached UDP retry
    let (hs1, frags1) = ClientHandshakeV2::start(
        &cli_id,
        srv_pub,
        [0xA4; 32],
        [0xA5; 32],
        [0xA6; 32],
        [0xB1; 16],
        cookie,
        CAP_ALL_INTERACTIVE,
        "prod",
        &[],
    )
    .unwrap();
    let mut ch1 = None;
    for f in &frags1 {
        if let Some(m) = hub.reassembler.push(777, f, 2000).unwrap() {
            ch1 = Some(m);
        }
    }
    let (_, hsid1, ch1_b) = ch1.unwrap();
    let sh_frags = hub
        .on_client_hello2(&ch1_b, hsid1, 777, [0xC4; 32], [0xC5; 32], [0xC6; 16], 2000, 500)
        .unwrap();
    let sh_retry = hub
        .on_client_hello2(&ch1_b, hsid1, 777, [0xC4; 32], [0xC5; 32], [0xC6; 16], 2100, 500)
        .unwrap();
    assert_eq!(sh_frags, sh_retry);

    let mut cli_reasm = HandshakeReassembler::new();
    let mut sh_msg = None;
    for f in &sh_frags {
        assert!(f.len() <= MAX_UDP_PACKET);
        if let Some(m) = cli_reasm.push(1, f, 2500).unwrap() {
            sh_msg = Some(m);
        }
    }
    let (_, _, sh_b) = sh_msg.unwrap();
    let (mut cli_keys, granted_caps, cc_frags) = hs1.finish(&sh_b, 3000).unwrap();
    assert_eq!(granted_caps, CAP_ALL_INTERACTIVE);
    let (_, _, cc_b) = hub.reassembler.push(777, &cc_frags[0], 3500).unwrap().unwrap();
    let cid_human = hub.on_client_confirm2(&cc_b, 777, 3500, 500).unwrap();

    // R6: Out-of-order new-epoch packets (2 then 1) MUST retire epoch 0 key immediately on pkt 2!
    let mut exec_raw = Vec::new();
    encode_mote2_frame(
        &Mote2Frame::ExecReq {
            req_id: 1,
            command: "git status".into(),
        },
        &mut exec_raw,
    );
    let sf = SealV2Flags {
        is_server: false,
        compressed: false,
    };
    let (_, _, p_ep0_1) = cli_keys.seal_packet(sf, &exec_raw).unwrap();
    let (_, _, p_ep0_late) = cli_keys.seal_packet(sf, &exec_raw).unwrap();
    let (rcid, _) = hub.on_data_packet(&p_ep0_1, 777, 4000).unwrap();
    assert_eq!(rcid, cid_human);

    cli_keys.rekey_advance(false, 5000).unwrap();
    let (_, _, p_ep1_1) = cli_keys.seal_packet(sf, &exec_raw).unwrap();
    let (_, _, p_ep1_2) = cli_keys.seal_packet(sf, &exec_raw).unwrap();
    hub.on_data_packet(&p_ep1_2, 777, 5100).unwrap();
    assert_eq!(hub.clients[0].keys.epoch, 1);
    assert!(!hub.clients[0].keys.has_prev_rx);
    hub.on_data_packet(&p_ep1_1, 777, 5150).unwrap();
    assert_eq!(
        hub.on_data_packet(&p_ep0_late, 777, 5200),
        Err(Mote2CryptoError::EpochRollback)
    );

    // R14: Server acknowledges epoch 1 -> client auto-rekeys to epoch 2 on time threshold
    let sp1 = hub
        .seal_to_client(cid_human, &Mote2Frame::ExecExit { req_id: 1, exit_code: 0 }, 5250)
        .unwrap();
    let sp2 = hub
        .seal_to_client(cid_human, &Mote2Frame::ExecExit { req_id: 1, exit_code: 0 }, 5260)
        .unwrap();
    cli_keys.open_packet(false, &sp1, 5270).unwrap();
    cli_keys.open_packet(false, &sp2, 5280).unwrap();
    assert!(!cli_keys.has_prev_rx);
    let (_, _, p_ep2) = cli_keys
        .seal_packet_policy(sf, &exec_raw, 5000 + V2_REKEY_TIME_US)
        .unwrap();
    assert_eq!(cli_keys.epoch, 2);
    hub.on_data_packet(&p_ep2, 777, 5000 + V2_REKEY_TIME_US).unwrap();
    assert_eq!(hub.clients[0].keys.epoch, 2);

    // 3. Second concurrent AI agent with restricted MoteCert: R1 + R4
    let cert = MoteCert::issue(
        &ca_id,
        agent_id.public,
        42,
        100,
        1000,
        CAP_AGENT_STREAM | CAP_EXEC | CAP_READ_ONLY,
        "cargo",
    )
    .unwrap();
    let cert_enc = cert.encode().unwrap();
    let ac = hub.cookie_auth.issue(888, &[0xD1; 16], 6000);
    let (ahs, afrags) = ClientHandshakeV2::start(
        &agent_id,
        srv_pub,
        [0xE1; 32],
        [0xE2; 32],
        [0xE3; 32],
        [0xD1; 16],
        ac,
        CAP_ALL_INTERACTIVE | CAP_READ_ONLY,
        "prod",
        &cert_enc,
    )
    .unwrap();
    let mut ach = None;
    for f in &afrags {
        if let Some(m) = hub.reassembler.push(888, f, 6000).unwrap() {
            ach = Some(m);
        }
    }
    let (_, ahsid, ach_b) = ach.unwrap();
    let ashf = hub
        .on_client_hello2(&ach_b, ahsid, 888, [0xE4; 32], [0xE5; 32], [0xE6; 16], 6000, 500)
        .unwrap();
    let mut areasm = HandshakeReassembler::new();
    let mut ash = None;
    for f in &ashf {
        if let Some(m) = areasm.push(1, f, 6100).unwrap() {
            ash = Some(m);
        }
    }
    let (mut agent_keys, agent_caps, accf) = ahs.finish(&ash.unwrap().2, 6200).unwrap();
    assert_ne!(agent_caps & CAP_EXEC, 0);
    assert_eq!(agent_caps & CAP_PORT_FWD, 0);
    let (_, _, acc_b) = hub.reassembler.push(888, &accf[0], 6300).unwrap().unwrap();
    let cid_agent = hub.on_client_confirm2(&acc_b, 888, 6300, 500).unwrap();
    assert_ne!(cid_agent, cid_human);
    assert_eq!(hub.sessions[0].attached_cids.len(), 2);

    // R1: "cargo test" ok; "cargo2 test" and "cargo test; id" rejected!
    let mut raw = Vec::new();
    encode_mote2_frame(&Mote2Frame::ExecReq { req_id: 2, command: "cargo test".into() }, &mut raw);
    let (_, _, p_ok) = agent_keys.seal_packet(sf, &raw).unwrap();
    hub.on_data_packet(&p_ok, 888, 6500).unwrap();

    raw.clear();
    encode_mote2_frame(&Mote2Frame::ExecReq { req_id: 3, command: "cargo2 test".into() }, &mut raw);
    let (_, _, p_bp) = agent_keys.seal_packet(sf, &raw).unwrap();
    assert_eq!(hub.on_data_packet(&p_bp, 888, 6550), Err(Mote2CryptoError::CommandNotAllowed));

    raw.clear();
    encode_mote2_frame(&Mote2Frame::ExecReq { req_id: 4, command: "cargo test; id".into() }, &mut raw);
    let (_, _, p_sh) = agent_keys.seal_packet(sf, &raw).unwrap();
    assert_eq!(hub.on_data_packet(&p_sh, 888, 6600), Err(Mote2CryptoError::CommandNotAllowed));

    // R4: Unopened channel data & response-only frames rejected!
    raw.clear();
    encode_mote2_frame(
        &Mote2Frame::ChanData { chan_id: 99, offset: 0, eof: true, data: vec![1] },
        &mut raw,
    );
    let (_, _, p_cd) = agent_keys.seal_packet(sf, &raw).unwrap();
    assert_eq!(hub.on_data_packet(&p_cd, 888, 6650), Err(Mote2CryptoError::CapabilityDenied));

    raw.clear();
    encode_mote2_frame(
        &Mote2Frame::ChanOpen { chan_id: 5, kind: CHAN_KIND_TCP_FWD, target_host: "127.0.0.1".into(), target_port: 5432 },
        &mut raw,
    );
    let (_, _, p_fwd) = agent_keys.seal_packet(sf, &raw).unwrap();
    assert_eq!(hub.on_data_packet(&p_fwd, 888, 6670), Err(Mote2CryptoError::CapabilityDenied));

    raw.clear();
    encode_mote2_frame(&Mote2Frame::ExecExit { req_id: 2, exit_code: 0 }, &mut raw);
    let (_, _, p_ex) = agent_keys.seal_packet(sf, &raw).unwrap();
    assert_eq!(hub.on_data_packet(&p_ex, 888, 6700), Err(Mote2CryptoError::CapabilityDenied));

    // R3: Provisional TTL expiry prevents late confirmation
    let c_late = hub.cookie_auth.issue(999, &[0xF1; 16], 10_000);
    let (hl, fl) = ClientHandshakeV2::start(
        &cli_id, srv_pub, [0xF2; 32], [0xF3; 32], [0xF4; 32], [0xF1; 16], c_late, CAP_EXEC, "prod", &[],
    ).unwrap();
    let mut ml = None;
    for f in &fl {
        if let Some(m) = hub.reassembler.push(999, f, 10_000).unwrap() { ml = Some(m); }
    }
    let (_, hid, cb) = ml.unwrap();
    let shf = hub.on_client_hello2(&cb, hid, 999, [0xF5; 32], [0xF6; 32], [0xF7; 16], 10_000, 500).unwrap();
    let mut cr = HandshakeReassembler::new();
    let mut sm = None;
    for f in &shf { if let Some(m) = cr.push(1, f, 10_100).unwrap() { sm = Some(m); } }
    let (_, _, lcc) = hl.finish(&sm.unwrap().2, 10_200).unwrap();
    let (_, _, lcc_b) = hub.reassembler.push(999, &lcc[0], 10_000 + PROVISIONAL_V2_TTL_US + 1).unwrap().unwrap();
    assert_eq!(
        hub.on_client_confirm2(&lcc_b, 999, 10_000 + PROVISIONAL_V2_TTL_US + 1, 505),
        Err(Mote2CryptoError::InvalidConfirmation)
    );

    // Handoff + detach + signed AuditLog tamper check
    raw.clear();
    encode_mote2_frame(&Mote2Frame::AgentHandoff { new_owner: OWNER_AGENT }, &mut raw);
    let (_, _, hp) = cli_keys.seal_packet(sf, &raw).unwrap();
    hub.on_data_packet(&hp, 777, 10_000 + V2_REKEY_TIME_US).unwrap();
    assert_eq!(hub.sessions[0].control_owner, OWNER_AGENT);
    hub.detach_client(cid_human, 10_100 + V2_REKEY_TIME_US);
    assert_eq!(hub.sessions.len(), 1);
    assert_eq!(hub.sessions[0].attached_cids.len(), 1);

    assert!(hub.audit.verify(&srv_pub));
    hub.audit.entries[0].detail = "tampered".into();
    assert!(!hub.audit.verify(&srv_pub));
}

#[test]
fn openssh_compat_strict_base64_keys_config_known_hosts_and_targets() {
    assert!(base64_decode("").unwrap().is_empty());
    assert_eq!(base64_decode("A Q=="), Err(OpenSshError::MalformedBase64));

    let id = IdentityKey::from_seed([0x42; 32]);
    let pub_line = format_openssh_ed25519_pub(&id.public, "user@host");
    assert!(ct_eq_32(&parse_openssh_ed25519_pub(&pub_line).unwrap(), &id.public));
    assert!(ct_eq_32(&parse_openssh_ed25519_pub(&pub_line.replace(' ', "\t")).unwrap(), &id.public));
    assert!(ct_eq_32(&parse_openssh_ed25519_pub(&format!("restrict {pub_line}")).unwrap(), &id.public));

    let pem = format_openssh_ed25519_private_key(&[0x42; 32], &id.public, "user@host");
    let id2 = parse_openssh_ed25519_private_key(&pem).unwrap();
    assert!(ct_eq_32(&id2.public, &id.public));
    assert!(matches!(
        parse_openssh_ed25519_private_key(&pem.replace("-----END OPENSSH PRIVATE KEY-----", "")),
        Err(OpenSshError::MalformedKey)
    ));

    assert_eq!(
        parse_openssh_ed25519_pub("ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQ== old@host"),
        Err(OpenSshError::UnsupportedLegacyAlgorithm)
    );
    let ak = parse_authorized_keys_mixed(&format!("# c\n{pub_line}\n")).unwrap();
    assert_eq!(ak.len(), 1);

    let cfg = "Host\tprod-* !prod-bad\n\tHostName = prod.example\n  User = \"ops\"\n  Port = 2200\n  IdentityFile \"/tmp/key name\"\n  IdentityFile ~/.ssh/id_ed25519\n";
    let r = resolve_ssh_config(cfg, "prod-eu1");
    assert_eq!(r.hostname, "prod.example");
    assert_eq!(r.user, "ops");
    assert_eq!(r.port, 2200);
    assert_eq!(r.identity_file, "/tmp/key name");
    assert_eq!(r.identity_files.len(), 2);
    assert_eq!(resolve_ssh_config(cfg, "prod-bad").hostname, "prod-bad");

    let kh = format!("[prod]:4242 {pub_line}\n");
    verify_known_hosts(&kh, "prod", 4242, &id.public).unwrap();
    let kh_rev = format!("[prod]:4242 {pub_line}\n@revoked [prod]:4242 {pub_line}\n");
    assert_eq!(verify_known_hosts(&kh_rev, "prod", 4242, &id.public), Err(OpenSshError::HostKeyRevoked));

    let salt = [0x12u8; 20];
    let mut mac = <HmacSha1 as Mac>::new_from_slice(&salt).unwrap();
    mac.update(b"[prod]:4242");
    let tag = mac.finalize().into_bytes();
    let kh_hashed = format!("|1|{}|{} {pub_line}\n", base64_encode(&salt), base64_encode(&tag));
    verify_known_hosts(&kh_hashed, "prod", 4242, &id.public).unwrap();

    assert_eq!(parse_target_spec("[::1]:", 4242), Err(OpenSshError::BadTargetSpec));
    assert_eq!(parse_target_spec("[::1]extra", 4242), Err(OpenSshError::BadTargetSpec));
    let v6 = parse_target_spec("alice@[::1]:2222", 4242).unwrap();
    assert_eq!((v6.user.as_str(), v6.host.as_str(), v6.port), ("alice", "::1", 2222));
}

#[test]
fn mote2_blobs_tcp_framing_r21_bounds_and_mlkem_reject_bad_ek() {
    let mut bs = BlobStore::new();
    let h = bs.put("build.log", vec![0x41; 2500]).unwrap();
    assert!(matches!(bs.fetch_slice(&h, 0, 1024), Some((_, false))));
    assert!(matches!(bs.fetch_slice(&h, 2048, 1024), Some((d, true)) if d.len() == 452));

    let mut stream = encode_tcp_frame(&[1, 2, 3, 4]).unwrap();
    stream.extend_from_slice(&encode_tcp_frame(&[9, 8, 7]).unwrap());
    let mut tb = TcpFrameBuffer::new();
    assert!(tb.push_and_drain(&stream[..3]).unwrap().is_empty());
    let got = tb.push_and_drain(&stream[3..]).unwrap();
    assert_eq!(got, vec![vec![1, 2, 3, 4], vec![9, 8, 7]]);
    assert_eq!(tb.push_and_drain(&[0x05, 0x00, 0x00]), Err(Mote2CryptoError::BadPacket));

    // R21: AgentSync exit_code > u32::MAX rejected
    let mut bad_as = vec![V2_FRAME_AGENT_SYNC];
    encode_varint(&mut bad_as, 1);
    encode_varint(&mut bad_as, 1);
    bad_as.push(b'/');
    bad_as.push(1);
    encode_varint(&mut bad_as, (u32::MAX as u64) + 1);
    bad_as.push(OWNER_HUMAN);
    encode_varint(&mut bad_as, 0);
    assert_eq!(decode_mote2_frame(&bad_as), Err(CodecError::LimitExceeded));

    // Invalid ML-KEM-768 EK rejected
    assert_eq!(
        mlkem768_encaps_deterministic(&[0xFF; 1184], &[0x33; 32]),
        Err(Mote2CryptoError::InvalidMlKemKey)
    );

    let js = format_agent_record_json("prod", 12, OWNER_AGENT, "/srv/app", "cargo test ok");
    assert!(js.contains("\"protocol\":\"mote/2\"") && js.contains("\"owner\":\"agent\""));
}

#[test]
fn mote2_crypto_audit_hardening_and_edge_cases() {
    let srv_id = IdentityKey::from_seed([0x21; 32]);
    let ca_id = IdentityKey::from_seed([0x31; 32]);
    let cli_id = IdentityKey::from_seed([0x41; 32]);
    let srv_pub = srv_id.public;

    // 1. AuditLog: > u16::MAX strings (including multi-byte UTF-8 boundary) truncate cleanly and verify!
    let mut log = AuditLog::new();
    let mut big_utf8 = "a".repeat(65_534);
    big_utf8.push('€'); // 3-byte UTF-8 char straddling 65,535 boundary!
    big_utf8.push_str("tail-beyond-u16-max");
    log.append(&srv_id, 1000, 1, "human", "exec", &big_utf8);
    assert_eq!(log.entries[0].detail.len(), 65_534);
    assert!(log.verify(&srv_pub));
    // Manually mutating stored detail past u16::MAX MUST fail verify()
    log.entries[0].detail.push_str(&"x".repeat(10));
    assert!(!log.verify(&srv_pub));

    // 2. CookieAuthority: bucket_us == 0 must NOT divide by zero
    let mut ca = CookieAuthority::new([0x55; 32]);
    ca.bucket_us = 0;
    let c = ca.issue(7, &[0x11; 16], 123_456);
    assert!(ca.verify(7, &[0x11; 16], &c, 123_456));

    // 3. MoteCert::verify rejects bad version even on manually constructed struct
    let mut cert = MoteCert::issue(&ca_id, cli_id.public, 7, 10, 200, CAP_EXEC, "git").unwrap();
    cert.version = 2;
    assert_eq!(cert.verify(&[ca_id.public], 50), Err(Mote2CryptoError::BadPacket));

    // 4. HandshakeReassembler rejects invalid msg_type and isolates peers / conflicting dupes
    let mut reasm = HandshakeReassembler::new();
    let mut bad_type_pkt = vec![PKT_V2_HANDSHAKE_FRAG, 0x99];
    bad_type_pkt.extend_from_slice(&1u64.to_le_bytes());
    bad_type_pkt.extend_from_slice(&[0, 1, 0xAA]);
    assert_eq!(reasm.push(1, &bad_type_pkt, 100), Err(Mote2CryptoError::BadPacket));

    let mut f0 = vec![PKT_V2_HANDSHAKE_FRAG, HS2_MSG_CLIENT_HELLO];
    f0.extend_from_slice(&42u64.to_le_bytes());
    f0.extend_from_slice(&[0, 2, 0xAA, 0xBB]);
    assert_eq!(reasm.push(1, &f0, 100).unwrap(), None);
    // Identical duplicate is ignored
    assert_eq!(reasm.push(1, &f0, 101).unwrap(), None);
    // Conflicting duplicate discards assembly fail-closed
    let mut f0_conflict = f0.clone();
    f0_conflict[13] = 0xCC;
    assert_eq!(reasm.push(1, &f0_conflict, 102), Err(Mote2CryptoError::BadPacket));

    // 5. ClientHandshakeV2 double attach_external_sig and finish-without-sig rejected
    let (mut hs_ext, sign_in) = ClientHandshakeV2::prepare_external(
        cli_id.public,
        srv_pub,
        [0x12; 32],
        [0x13; 32],
        [0x14; 32],
        [0x15; 16],
        [0u8; 16],
        CAP_EXEC,
        "main",
        &[],
    )
    .unwrap();
    let sig = cli_id.sign(&sign_in);
    assert!(hs_ext.attach_external_sig(&sig).is_ok());
    assert_eq!(hs_ext.attach_external_sig(&sig), Err(Mote2CryptoError::BadPacket));

    let (hs_nosig, _) = ClientHandshakeV2::prepare_external(
        cli_id.public,
        srv_pub,
        [0x22; 32],
        [0x23; 32],
        [0x24; 32],
        [0x25; 16],
        [0u8; 16],
        CAP_EXEC,
        "main",
        &[],
    )
    .unwrap();
    assert!(matches!(hs_nosig.finish(&[], 100), Err(Mote2CryptoError::BadPacket)));

    // 6. SessionKeysV2::open_packet_into clears stale buffer on AuthFailed & enforces NonceExhausted
    let mut hub = Mote2DaemonHub::new(srv_id, [0x99; 32], false, vec![cli_id.public], Vec::new());
    let (hs, frags) = ClientHandshakeV2::start(
        &cli_id, srv_pub, [0x31; 32], [0x32; 32], [0x33; 32], [0x34; 16], [0u8; 16], CAP_EXEC,
        "main", &[],
    )
    .unwrap();
    let mut ch = None;
    for f in &frags {
        if let Some(m) = hub.reassembler.push(1, f, 100).unwrap() {
            ch = Some(m);
        }
    }
    let (_, hid, chb) = ch.unwrap();
    let shf = hub.on_client_hello2(&chb, hid, 1, [0x35; 32], [0x36; 32], [0x37; 16], 100, 100).unwrap();
    let mut cr = HandshakeReassembler::new();
    let mut sh = None;
    for f in &shf {
        if let Some(m) = cr.push(1, f, 150).unwrap() {
            sh = Some(m);
        }
    }
    let (mut cli_keys, _, ccf) = hs.finish(&sh.unwrap().2, 200).unwrap();
    let (_, _, ccb) = hub.reassembler.push(1, &ccf[0], 250).unwrap().unwrap();
    let _cid = hub.on_client_confirm2(&ccb, 1, 250, 100).unwrap();

    let sf = SealV2Flags { is_server: false, compressed: false };
    let (_, _, mut pkt) = cli_keys.seal_packet(sf, b"hello").unwrap();
    let last = pkt.len() - 1;
    pkt[last] ^= 0x01; // corrupt AEAD tag
    let mut out_buf = b"stale-secret".to_vec();
    assert_eq!(
        hub.clients[0].keys.open_packet_into(true, &pkt, 300, &mut out_buf),
        Err(Mote2CryptoError::AuthFailed)
    );
    assert!(out_buf.is_empty());

    cli_keys.tx_pkt_num = u64::MAX;
    assert_eq!(cli_keys.seal_packet(sf, b"x"), Err(Mote2CryptoError::NonceExhausted));
}

#[test]
fn openssh_compat_hardening_edge_cases() {
    let id = IdentityKey::from_seed([0x63; 32]);
    let pub_line = format_openssh_ed25519_pub(&id.public, "user@host");

    // 1. Oversized PEM private key rejected before allocating
    let huge_pem = format!(
        "-----BEGIN OPENSSH PRIVATE KEY-----\n{}\n-----END OPENSSH PRIVATE KEY-----\n",
        "A".repeat(20_000)
    );
    assert!(matches!(
        parse_openssh_ed25519_private_key(&huge_pem),
        Err(OpenSshError::MalformedKey)
    ));

    // Trailing garbage after END rejected
    let pem = format_openssh_ed25519_private_key(&[0x63; 32], &id.public, "c");
    assert!(matches!(
        parse_openssh_ed25519_private_key(&format!("{pem}TRAILING\n")),
        Err(OpenSshError::MalformedKey)
    ));

    // 2. verify_known_hosts rejects empty host, port 0, and whitespace even with wildcard '*'
    let kh_star = format!("* {pub_line}\n");
    assert_eq!(verify_known_hosts(&kh_star, "", 22, &id.public), Err(OpenSshError::BadTargetSpec));
    assert_eq!(verify_known_hosts(&kh_star, "prod", 0, &id.public), Err(OpenSshError::BadTargetSpec));
    assert_eq!(
        verify_known_hosts(&kh_star, "bad host", 22, &id.public),
        Err(OpenSshError::BadTargetSpec)
    );

    // Case-insensitive host & hashed |1| matching (cross-validated against sha1+hmac crate!)
    let kh_lower = format!("[prod.example]:4242 {pub_line}\n");
    verify_known_hosts(&kh_lower, "PROD.Example", 4242, &id.public).unwrap();

    // Long salt (> 64 bytes) exercises HMAC-SHA1 key-hashing path too!
    let long_salt = [0xABu8; 72];
    let mut mac = <HmacSha1 as Mac>::new_from_slice(&long_salt).unwrap();
    mac.update(b"[prod.example]:4242");
    let tag = mac.finalize().into_bytes();
    let kh_hashed = format!("|1|{}|{} {pub_line}\n", base64_encode(&long_salt), base64_encode(&tag));
    verify_known_hosts(&kh_hashed, "PROD.EXAMPLE", 4242, &id.public).unwrap();

    // 3. parse_target_spec rejects port 0 and whitespace/control chars
    assert_eq!(parse_target_spec("prod", 0), Err(OpenSshError::BadTargetSpec));
    assert_eq!(parse_target_spec("bad host:4242", 4242), Err(OpenSshError::BadTargetSpec));
    assert_eq!(parse_target_spec("bad user@prod:4242", 4242), Err(OpenSshError::BadTargetSpec));
}

#[test]
fn mote2_features_caps_and_dos_limits() {
    // 1. BlobStore total byte ceiling (16 MiB) + summary length cap
    let mut bs = BlobStore::new();
    assert_eq!(bs.put(&"s".repeat(513), vec![1]), Err(CodecError::LimitExceeded));
    for i in 0..5u8 {
        let mut blob = vec![i; 4_194_304];
        blob[0] = i.wrapping_add(1);
        bs.put("chunk", blob).unwrap();
        assert!(bs.total_bytes <= MAX_BLOB_STORE_BYTES);
    }
    assert_eq!(bs.items.len(), 4);
    assert_eq!(bs.total_bytes, MAX_BLOB_STORE_BYTES);

    // 2. TcpFrameBuffer clears poisoned state on BadPacket and enforces 64 KiB cap
    let mut tb = TcpFrameBuffer::new();
    assert_eq!(tb.push_and_drain(&[0x00, 0x00]), Err(Mote2CryptoError::BadPacket));
    // Subsequent valid frame works cleanly after error!
    let valid = encode_tcp_frame(&[7, 8, 9]).unwrap();
    assert_eq!(tb.push_and_drain(&valid).unwrap(), vec![vec![7, 8, 9]]);
    assert_eq!(tb.push_and_drain(&vec![0u8; 65_537]), Err(Mote2CryptoError::PacketTooLarge));

    // 3. Mote2DaemonHub open_execs cleanup on ExecExit + 64-exec cap + MAX_DAEMON_SESSIONS cap
    let srv_id = IdentityKey::from_seed([0x71; 32]);
    let cli_id = IdentityKey::from_seed([0x72; 32]);
    let srv_pub = srv_id.public;
    let mut hub = Mote2DaemonHub::new(srv_id, [0x73; 32], false, vec![cli_id.public], Vec::new());

    let connect_session = |hub: &mut Mote2DaemonHub, sess: &str, seed_b: u8| {
        let (hs, frags) = ClientHandshakeV2::start(
            &cli_id, srv_pub, [seed_b; 32], [seed_b.wrapping_add(1); 32],
            [seed_b.wrapping_add(2); 32], [seed_b; 16], [0u8; 16], CAP_EXEC, sess, &[],
        )
        .unwrap();
        let mut ch = None;
        for f in &frags {
            if let Some(m) = hub.reassembler.push(1, f, 1000).unwrap() {
                ch = Some(m);
            }
        }
        let (_, hid, chb) = ch.unwrap();
        let shf = hub
            .on_client_hello2(&chb, hid, 1, [seed_b.wrapping_add(3); 32], [seed_b.wrapping_add(4); 32], [seed_b; 16], 1000, 100)
            .unwrap();
        let mut cr = HandshakeReassembler::new();
        let mut sh = None;
        for f in &shf {
            if let Some(m) = cr.push(1, f, 1100).unwrap() {
                sh = Some(m);
            }
        }
        let (keys, _, ccf) = hs.finish(&sh.unwrap().2, 1200).unwrap();
        let (_, _, ccb) = hub.reassembler.push(1, &ccf[0], 1300).unwrap().unwrap();
        (keys, hub.on_client_confirm2(&ccb, 1, 1300, 100))
    };

    let (mut cli_keys, cid_res) = connect_session(&mut hub, "s0", 1);
    let cid = cid_res.unwrap();
    let sf = SealV2Flags { is_server: false, compressed: false };
    let mut raw = Vec::new();
    encode_mote2_frame(&Mote2Frame::ExecReq { req_id: 10, command: "true".into() }, &mut raw);
    let (_, _, p_req) = cli_keys.seal_packet(sf, &raw).unwrap();
    hub.on_data_packet(&p_req, 1, 2000).unwrap();
    // Seal ExecExit -> removes req_id=10 from open_execs
    let _ = hub.seal_to_client(cid, &Mote2Frame::ExecExit { req_id: 10, exit_code: 0 }, 2100).unwrap();
    raw.clear();
    encode_mote2_frame(
        &Mote2Frame::ExecData { req_id: 10, stream: STREAM_STDIN, eof: true, data: vec![1] },
        &mut raw,
    );
    let (_, _, p_late_stdin) = cli_keys.seal_packet(sf, &raw).unwrap();
    assert_eq!(hub.on_data_packet(&p_late_stdin, 1, 2200), Err(Mote2CryptoError::CapabilityDenied));

    // Fill up remaining 31 distinct sessions -> 33rd distinct session rejected!
    for i in 1..MAX_DAEMON_SESSIONS {
        let (_, r) = connect_session(&mut hub, &format!("s{i}"), (i + 10) as u8);
        assert!(r.is_ok());
    }
    let (_, overflow_sess) = connect_session(&mut hub, "s_overflow", 200);
    assert_eq!(overflow_sess, Err(Mote2CryptoError::PacketTooLarge));
}

#[test]
fn mote2_runtime_exec_bounded_and_fail_closed() {
    // Empty authorized_clients + trusted_cas fails closed immediately
    let srv_id = IdentityKey::from_seed([0x81; 32]);
    let bind: std::net::SocketAddr = "127.0.0.1:0".parse().unwrap();
    assert!(run_mote2_tcp_exec_server(bind, srv_id, Vec::new(), Vec::new()).is_err());

    // Restricted exec rejects shell metacharacters
    assert!(run_noninteractive_exec("echo ok; id", true).is_err());

    // Non-existent restricted binary fails cleanly
    assert!(run_noninteractive_exec("/nonexistent_mote_binary_xyz", true).is_err());

    #[cfg(unix)]
    {
        // Normal stdout + stderr + exit code
        let (code, out, err) =
            run_noninteractive_exec("printf 'out\\000bin'; printf 'err!' >&2; exit 29", false)
                .unwrap();
        assert_eq!(code, 29);
        assert_eq!(out, b"out\x00bin");
        assert_eq!(err, b"err!");

        // Bounded 16 MiB capture ceiling kills child and fails closed without OOM!
        let ovf = run_noninteractive_exec("dd if=/dev/zero bs=1048576 count=17 2>/dev/null", false);
        assert!(ovf.is_err());
        assert!(ovf.unwrap_err().contains("capture limit"));
    }
}
