#![no_main]

use libfuzzer_sys::fuzz_target;
use mote::sync::{apply_state_diff, StateSyncServer, ViewportState};
use mote::vt::VirtualTerminal;

fuzz_target!(|data: &[u8]| {
    let mut vt = VirtualTerminal::new(24, 80);
    vt.feed(data);

    // Exercise state-sync server diff -> client apply convergence under arbitrary PTY bytes
    if data.len() >= 2 {
        let rows = (data[0] as u64 % 60).max(1);
        let cols = (data[1] as u64 % 160).max(1);
        let mut srv = StateSyncServer::new(rows, cols);
        let mut cli = ViewportState::empty(rows, cols);
        let body = &data[2..];
        let mid = body.len() / 2;
        srv.feed(&body[..mid]);
        let (d1, snap1) = srv.prepare_diff(0);
        if apply_state_diff(&mut cli, &d1) {
            srv.mark_emitted(snap1);
            srv.on_client_ack(d1.target_gen);
        }
        srv.feed(&body[mid..]);
        let (d2, snap2) = srv.prepare_diff(0);
        if apply_state_diff(&mut cli, &d2) {
            srv.mark_emitted(snap2);
            srv.on_client_ack(d2.target_gen);
        }
    }
});
