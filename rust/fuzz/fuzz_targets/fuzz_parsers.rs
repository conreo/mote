#![no_main]

use libfuzzer_sys::fuzz_target;
use mote::frame::decode_frames;
use mote::mote2_crypto::{
    decode_and_verify_client_hello2, decode_and_verify_server_hello2, decode_client_confirm2,
    decode_cookie_retry, HandshakeReassembler, MoteCert,
};
use mote::mote2_features::{decode_mote2_frame, TcpFrameBuffer};
use mote::openssh_compat::{
    lookup_known_host_ed25519, parse_authorized_keys_mixed,
    parse_openssh_ed25519_private_key_with_passphrase, parse_target_spec, resolve_ssh_config,
};
use mote::pairing::{decode_ephemeral_grant, PairInvite};
use mote::privsep::decode_privsep_bootstrap;
use mote::v03_ops::{unpack_dir_archive, validate_archive_rel_path, verify_audit_jsonl};
use mote::vt::VirtualTerminal;

fuzz_target!(|data: &[u8]| {
    // 1. Wire frame & MOTE/2 control/handshake decoders
    let _ = decode_frames(data);
    let _ = decode_mote2_frame(data);
    let _ = decode_cookie_retry(data);
    let _ = decode_client_confirm2(data);
    let _ = decode_and_verify_client_hello2(data);
    let _ = decode_and_verify_server_hello2(data, &[0x11; 32], &[0x22; 32]);
    let _ = MoteCert::decode(data);
    let _ = decode_privsep_bootstrap(data);

    // 2. TCP stream framer & UDP handshake reassembler
    let mut tb = TcpFrameBuffer::new();
    let _ = tb.push_and_drain(data);
    let mut reasm = HandshakeReassembler::new();
    let _ = reasm.push(1, data, 1000);

    // 3. VT ANSI/UTF-8 terminal parser
    let mut vt = VirtualTerminal::new(24, 80);
    vt.feed(data);

    // 4. Text / OpenSSH / Pairing / Grant / Audit / Archive parsers
    if let Ok(s) = core::str::from_utf8(data) {
        let _ = parse_openssh_ed25519_private_key_with_passphrase(s, Some(b"fuzzpass"));
        let _ = parse_authorized_keys_mixed(s);
        let _ = lookup_known_host_ed25519(s, "example.com", 4443);
        let _ = resolve_ssh_config(s, "prod");
        let _ = parse_target_spec(s, 4443);
        let _ = PairInvite::parse_uri(s);
        let _ = decode_ephemeral_grant(s, 1_700_000_000);
        let _ = validate_archive_rel_path(s);
        let _ = verify_audit_jsonl(s, &[0x11; 32]);
    }
    let tmp = std::env::temp_dir().join("mote-fuzz-unpack-never-escape");
    let _ = unpack_dir_archive(data, &tmp);
});
