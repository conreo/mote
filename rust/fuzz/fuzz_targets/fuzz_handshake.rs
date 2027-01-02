#![no_main]

use libfuzzer_sys::fuzz_target;
use mote::crypto::IdentityKey;
use mote::mote2_crypto::{
    decode_and_verify_client_hello2, decode_and_verify_server_hello2, decode_client_confirm2,
    decode_cookie_retry, HandshakeReassembler,
};
use mote::mote2_features::Mote2DaemonHub;

fuzz_target!(|data: &[u8]| {
    let srv_id = IdentityKey::from_seed([0x42; 32]);
    let cli_id = IdentityKey::from_seed([0x24; 32]);

    let _ = decode_cookie_retry(data);
    let _ = decode_client_confirm2(data);
    let _ = decode_and_verify_client_hello2(data);
    let _ = decode_and_verify_server_hello2(data, &srv_id.public, &cli_id.public);

    // Exercise pre-auth UDP reassembly + hub handshake state machine
    let mut reasm = HandshakeReassembler::new();
    let _ = reasm.push(1, data, 10_000);
    if data.len() > 4 {
        let mid = data.len() / 2;
        let _ = reasm.push(2, &data[..mid], 10_001);
        let _ = reasm.push(2, &data[mid..], 10_002);
    }

    let mut hub = Mote2DaemonHub::new(
        srv_id,
        [0x55; 32],
        true,
        vec![cli_id.public],
        vec![],
    );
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
});
