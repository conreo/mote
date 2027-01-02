#![no_main]

use libfuzzer_sys::fuzz_target;
use mote::mote2_crypto::MoteCert;
use mote::pairing::{decode_ephemeral_grant, PairInvite};
use mote::privsep::decode_privsep_bootstrap;
use mote::v03_ops::{unpack_dir_archive, validate_archive_rel_path, verify_audit_jsonl};

fuzz_target!(|data: &[u8]| {
    let _ = MoteCert::decode(data);
    let _ = decode_privsep_bootstrap(data);

    if let Ok(s) = core::str::from_utf8(data) {
        let _ = PairInvite::parse_uri(s);
        let _ = decode_ephemeral_grant(s, 1_700_000_000);
        let _ = validate_archive_rel_path(s);
        let _ = verify_audit_jsonl(s, &[0x22; 32]);
    }

    let tmp = std::env::temp_dir().join("mote-fuzz-archive-sandbox");
    let _ = std::fs::create_dir_all(&tmp);
    let _ = unpack_dir_archive(data, &tmp);
    let _ = std::fs::remove_dir_all(&tmp);
});
