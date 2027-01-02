//! Security Audit Fix Batch B Behavioral Regression Suite (E4):
//! - SEC-3 [HIGH]: OpenSSH `restrict` fails closed (`no-pty`, `no-port-forwarding`,
//!   `no-bulk-cp`, `no-agent-forwarding`), with explicit positive overrides (`pty`,
//!   `port-forwarding`, `bulk-cp`, `agent-forwarding`) and signed `policy_denied` audit events.
//! - SEC-4 [HIGH]: `command="..."` strips `CAP_PTY | CAP_BULK_CP`, blocking interactive/raw PTY
//!   and `mote cp` with signed `policy_denied` (`"command-restricted"`) audit events.
//! - SEC-5 [HIGH]: Live `SIGHUP` policy tightening enforced inside existing `ControlMaster` mux
//!   sessions (new requests + active sub-channels) and active standalone `exec` / `unix_fwd`.
//! - SEC-7 [HIGH]: `--authorized-keys-command` `openat(..., O_NOFOLLOW)` ancestor walk,
//!   group-/world-write rejection, Linux/Android `fexecve` zero-TOCTOU execution, and fail-closed
//!   root default policy (`validate_auth_cmd_root_policy`).
//! - P5 [LOW]: Bracketed IPv6 support and malformed-bracket rejection in `parse_fwd_spec`, plus
//!   live `-L <port>:[::1]:<port>` with `permitopen="[::1]:<port>"`.

use std::collections::VecDeque;
use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::{
    atomic::{AtomicBool, AtomicU64, Ordering},
    Arc,
};
use std::thread;
use std::time::{Duration, Instant};

use zeroize::Zeroizing;

use mote::crypto::IdentityKey;
use mote::daemon::{
    run_cp_download, run_cp_upload, run_daemon_with_options, run_local_port_forward, DaemonConfig,
    DaemonOptions,
};
use mote::mote2_crypto::{
    ClientHandshakeV2, HandshakeReassembler, Mote2CryptoError, SealV2Flags, SessionKeysV2,
    CAP_ALL_INTERACTIVE, CAP_BULK_CP, CAP_PORT_FWD, CAP_PTY,
};
use mote::mote2_features::{
    decode_mote2_frame, encode_mote2_frame, encode_tcp_frame, Mote2DaemonHub, Mote2Frame,
    TcpFrameBuffer, CHAN_KIND_AGENT_FWD, CHAN_KIND_MUX_PING,
};
#[cfg(unix)]
use mote::mote2_features::{CHAN_KIND_BULK_CP, CHAN_KIND_TCP_FWD};
#[cfg(unix)]
use mote::mote2_runtime::run_mote2_tcp_exec_client_streaming;
use mote::openssh_compat::{
    format_openssh_ed25519_pub, parse_authorized_keys_with_users, parse_fwd_spec, OpenSshError,
};
use mote::v03_ops::{
    run_raw_pty_scripted, validate_auth_cmd_root_policy, verify_audit_jsonl,
};
#[cfg(unix)]
use mote::v03_ops::{
    execute_authorized_keys_command, run_unix_socket_forward, validate_authorized_keys_command,
    AuthCmdConfig,
};
use mote::varint::hex_encode;

static TMP_SEQ: AtomicU64 = AtomicU64::new(1);

fn unique_tmp_dir(tag: &str) -> PathBuf {
    let n = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let base = if std::env::temp_dir().to_string_lossy().len() < 40 {
        std::env::temp_dir()
    } else {
        PathBuf::from("/tmp")
    };
    let dir = base.join(format!("mote_sb_{tag}_{}_{n}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).expect("chmod 0700 tmp dir");
    }
    dir
}

fn free_tcp_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .expect("bind ephemeral port")
        .local_addr()
        .unwrap()
        .port()
}

fn wait_tcp_ready(port: u16, timeout: Duration) {
    let dl = Instant::now() + timeout;
    while Instant::now() < dl {
        if TcpStream::connect(("127.0.0.1", port)).is_ok() {
            return;
        }
        thread::sleep(Duration::from_millis(15));
    }
    panic!("TCP port 127.0.0.1:{port} did not become ready in {timeout:?}");
}

fn spawn_tagged_echo_server_addr(
    bind: &str,
    tag: &'static [u8],
    stop: Arc<AtomicBool>,
) -> std::io::Result<(u16, thread::JoinHandle<()>)> {
    let lst = TcpListener::bind(bind)?;
    let port = lst.local_addr()?.port();
    lst.set_nonblocking(true)?;
    let h = thread::spawn(move || {
        while !stop.load(Ordering::Relaxed) {
            match lst.accept() {
                Ok((mut s, _)) => {
                    let _ = s.set_nonblocking(false);
                    let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
                    let _ = s.set_write_timeout(Some(Duration::from_secs(5)));
                    thread::spawn(move || {
                        let mut buf = [0u8; 4096];
                        if let Ok(n) = s.read(&mut buf) {
                            if n > 0 {
                                let _ = s.write_all(tag);
                                let _ = s.write_all(&buf[..n]);
                                let _ = s.flush();
                            }
                        }
                    });
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });
    Ok((port, h))
}

/// Minimal PQ TCP client helper for direct encrypted MOTE/2 protocol & mux frame testing.
struct RawPqTcpClient {
    conn: TcpStream,
    keys: SessionKeysV2,
    tb: TcpFrameBuffer,
    pending: VecDeque<Vec<u8>>,
    epoch: Instant,
}

impl RawPqTcpClient {
    fn connect(
        addr: SocketAddr,
        cli_id: &IdentityKey,
        srv_pub: [u8; 32],
        nonce_seed: u8,
    ) -> Result<Self, String> {
        let mut conn = TcpStream::connect_timeout(&addr, Duration::from_secs(5))
            .map_err(|e| format!("connect: {e}"))?;
        conn.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        conn.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
        conn.set_nodelay(true).unwrap();

        let (hs, ch_frags) = ClientHandshakeV2::start(
            cli_id,
            srv_pub,
            [nonce_seed.wrapping_add(1); 32],
            [nonce_seed.wrapping_add(2); 32],
            [nonce_seed.wrapping_add(3); 32],
            [nonce_seed.wrapping_add(4); 16],
            [0u8; 16],
            CAP_ALL_INTERACTIVE,
            "main",
            &[],
        )
        .map_err(|e| format!("hs start: {e}"))?;
        for f in &ch_frags {
            let framed = encode_tcp_frame(f).map_err(|e| e.to_string())?;
            conn.write_all(&framed).map_err(|e| format!("write ch: {e}"))?;
        }
        conn.flush().map_err(|e| format!("flush ch: {e}"))?;

        let epoch = Instant::now();
        let mut tb = TcpFrameBuffer::new();
        let mut pending: VecDeque<Vec<u8>> = VecDeque::new();
        let mut reasm = HandshakeReassembler::new();
        let mut rx = [0u8; 4096];
        let sh_body = loop {
            if pending.is_empty() {
                let n = conn.read(&mut rx).map_err(|e| format!("read sh: {e}"))?;
                if n == 0 {
                    return Err("eof waiting for ServerHello2".into());
                }
                for p in tb.push_and_drain(&rx[..n]).map_err(|e| e.to_string())? {
                    pending.push_back(p);
                }
            }
            if let Some(pkt) = pending.pop_front() {
                let now_us = epoch.elapsed().as_micros() as u64;
                if let Some((_, _, body)) = reasm
                    .push(1, &pkt, now_us)
                    .map_err(|e| format!("reasm sh: {e}"))?
                {
                    break body;
                }
            }
        };

        let (keys, _, cc_frags) = hs
            .finish(&sh_body, epoch.elapsed().as_micros() as u64)
            .map_err(|e| format!("hs finish: {e}"))?;
        for f in &cc_frags {
            let framed = encode_tcp_frame(f).map_err(|e| e.to_string())?;
            conn.write_all(&framed).map_err(|e| format!("write cc: {e}"))?;
        }
        conn.flush().map_err(|e| format!("flush cc: {e}"))?;
        Ok(Self {
            conn,
            keys,
            tb,
            pending,
            epoch,
        })
    }

    fn send_raw_payload(&mut self, raw: &[u8]) -> Result<(), String> {
        let mut pkt = Vec::new();
        self.keys
            .seal_packet_into(
                SealV2Flags {
                    is_server: false,
                    compressed: false,
                },
                raw,
                &mut pkt,
            )
            .map_err(|e| e.to_string())?;
        let framed = encode_tcp_frame(&pkt).map_err(|e| e.to_string())?;
        self.conn
            .write_all(&framed)
            .map_err(|e| format!("write pkt: {e}"))?;
        self.conn.flush().map_err(|e| format!("flush pkt: {e}"))
    }

    fn send_frame(&mut self, frame: &Mote2Frame) -> Result<(), String> {
        let mut raw = Vec::new();
        encode_mote2_frame(frame, &mut raw);
        self.send_raw_payload(&raw)
    }

    fn recv_frame(&mut self) -> Result<Option<Mote2Frame>, String> {
        let mut rx = [0u8; 4096];
        while self.pending.is_empty() {
            let n = match self.conn.read(&mut rx) {
                Ok(0) => return Ok(None),
                Ok(n) => n,
                Err(e) => return Err(format!("read frame: {e}")),
            };
            for p in self
                .tb
                .push_and_drain(&rx[..n])
                .map_err(|e| e.to_string())?
            {
                self.pending.push_back(p);
            }
        }
        let pkt = self.pending.pop_front().unwrap();
        let now_us = self.epoch.elapsed().as_micros() as u64;
        let mut plain = Vec::new();
        self.keys
            .open_tcp_packet_into(false, &pkt, now_us, &mut plain)
            .map_err(|e| e.to_string())?;
        let frame = decode_mote2_frame(&plain).map_err(|e| format!("decode frame: {e:?}"))?;
        Ok(Some(frame))
    }

    fn open_mux(&mut self) -> Result<(), String> {
        self.send_frame(&Mote2Frame::ChanOpen {
            chan_id: 0,
            kind: CHAN_KIND_MUX_PING,
            target_host: "mux".into(),
            target_port: 1,
        })?;
        match self.recv_frame()? {
            Some(Mote2Frame::ChanData {
                chan_id: 0, data, ..
            }) if data == b"MUX1" => Ok(()),
            other => Err(format!("expected MUX1 greeting, got {other:?}")),
        }
    }
}

// ============================================================================
// SEC-3 [HIGH]: OpenSSH `restrict` Fail-Closed + Explicit Positive Overrides
// ============================================================================

#[test]
fn sec3_restrict_fail_closed_and_positive_overrides() {
    let k_restrict = IdentityKey::from_seed([0xB1; 32]);
    let k_override = IdentityKey::from_seed([0xB2; 32]);
    let k_no_ag = IdentityKey::from_seed([0xB3; 32]);
    let pub_r = format_openssh_ed25519_pub(&k_restrict.public, "restricted");
    let pub_o = format_openssh_ed25519_pub(&k_override.public, "override");
    let pub_a = format_openssh_ed25519_pub(&k_no_ag.public, "noag");

    // 1. Parser matrix: `restrict` denies all 4; explicit overrides selectively re-enable.
    let parsed_r = parse_authorized_keys_with_users(&format!("restrict {pub_r}\n"), false).unwrap();
    let pr = &parsed_r.key_policies[0].policy;
    assert!(pr.no_pty);
    assert!(pr.no_port_forwarding);
    assert!(pr.no_bulk_cp);
    assert!(pr.no_agent_forwarding);
    assert_eq!(pr.cap_deny_mask(), CAP_PTY | CAP_PORT_FWD | CAP_BULK_CP);

    let parsed_pty =
        parse_authorized_keys_with_users(&format!("restrict,pty {pub_r}\n"), false).unwrap();
    let pp = &parsed_pty.key_policies[0].policy;
    assert!(!pp.no_pty);
    assert!(pp.no_port_forwarding);
    assert!(pp.no_bulk_cp);
    assert!(pp.no_agent_forwarding);

    let parsed_ag = parse_authorized_keys_with_users(
        &format!("restrict,agent-forwarding,bulk-cp {pub_r}\n"),
        false,
    )
    .unwrap();
    let pa = &parsed_ag.key_policies[0].policy;
    assert!(pa.no_pty);
    assert!(pa.no_port_forwarding);
    assert!(!pa.no_bulk_cp);
    assert!(!pa.no_agent_forwarding);

    let parsed_na =
        parse_authorized_keys_with_users(&format!("no-agent-forwarding {pub_a}\n"), false).unwrap();
    let pna = &parsed_na.key_policies[0].policy;
    assert!(pna.no_agent_forwarding);
    assert!(!pna.no_pty && !pna.no_port_forwarding && !pna.no_bulk_cp);

    // Reject conflicting & duplicate options fail-closed
    for bad in [
        format!("restrict,restrict {pub_r}"),
        format!("no-pty,pty {pub_r}"),
        format!("pty,no-pty {pub_r}"),
        format!("restrict,no-pty,pty {pub_r}"),
        format!("no-port-forwarding,port-forwarding {pub_r}"),
        format!("no-bulk-cp,bulk-cp {pub_r}"),
        format!("no-agent-forwarding,agent-forwarding {pub_r}"),
        format!("no-agent-forwarding,no-agent-forwarding {pub_r}"),
    ] {
        assert_eq!(
            parse_authorized_keys_with_users(&bad, false),
            Err(OpenSshError::UnsupportedAuthorizedKeyOption),
            "conflicting/duplicate option must fail closed: {bad}"
        );
    }

    // 2. Hub-level `CHAN_KIND_AGENT_FWD` denial logs `policy_denied` / `no-agent-forwarding`
    {
        let srv_id = IdentityKey::from_seed([0xB9; 32]);
        let mut hub = Mote2DaemonHub::new(
            IdentityKey::from_seed([0xB9; 32]),
            [0x19; 32],
            false,
            parsed_r.ed_keys.clone(),
            Vec::new(),
        );
        hub.key_policies = parsed_r.key_policies.clone();
        let (hs, _) = ClientHandshakeV2::start(
            &k_restrict,
            srv_id.public,
            [1; 32],
            [2; 32],
            [3; 32],
            [4; 16],
            [0; 16],
            CAP_ALL_INTERACTIVE,
            "main",
            &[],
        )
        .unwrap();
        let sh_frags = hub
            .on_client_hello2(&hs.ch_bytes, 1, 10, [5; 32], [6; 32], [7; 16], 1000, 100)
            .unwrap();
        let mut r1 = HandshakeReassembler::new();
        let sh_body = sh_frags
            .into_iter()
            .find_map(|f| r1.push(1, &f, 1100).unwrap().map(|(_, _, b)| b))
            .unwrap();
        let (mut cli_keys, _, cc_frags) = hs.finish(&sh_body, 1200).unwrap();
        let mut r2 = HandshakeReassembler::new();
        let cc_body = cc_frags
            .into_iter()
            .find_map(|f| r2.push(1, &f, 1300).unwrap().map(|(_, _, b)| b))
            .unwrap();
        hub.on_client_confirm2(&cc_body, 10, 1400, 100).unwrap();

        let mut raw = Vec::new();
        encode_mote2_frame(
            &Mote2Frame::ChanOpen {
                chan_id: 9,
                kind: CHAN_KIND_AGENT_FWD,
                target_host: String::new(),
                target_port: 0,
            },
            &mut raw,
        );
        let (_, _, pkt) = cli_keys
            .seal_packet(
                SealV2Flags {
                    is_server: false,
                    compressed: false,
                },
                &raw,
            )
            .unwrap();
        assert_eq!(
            hub.on_data_packet(&pkt, 10, 1500),
            Err(Mote2CryptoError::CapabilityDenied)
        );
        assert!(
            hub.audit
                .entries
                .iter()
                .any(|e| e.event_kind == "policy_denied" && e.detail == "no-agent-forwarding"),
            "hub must emit policy_denied/no-agent-forwarding"
        );
    }

    // 3. Live E2E daemon enforcement for `restrict` and `restrict,port-forwarding,permitopen=...`
    let dir = unique_tmp_dir("sec3");
    let srv_seed = [0xBA; 32];
    let srv_id = IdentityKey::from_seed(srv_seed);
    let kp_r = dir.join("restrict.key");
    let kp_o = dir.join("override.key");
    fs::write(&kp_r, hex_encode(&[0xB1; 32])).unwrap();
    fs::write(&kp_o, hex_encode(&[0xB2; 32])).unwrap();

    let echo_stop = Arc::new(AtomicBool::new(false));
    let (allowed_port, h_allow) =
        spawn_tagged_echo_server_addr("127.0.0.1:0", b"OK:", echo_stop.clone()).unwrap();
    let (denied_port, h_deny) =
        spawn_tagged_echo_server_addr("127.0.0.1:0", b"NO:", echo_stop.clone()).unwrap();

    let auth_path = dir.join("authorized_keys");
    let audit_path = dir.join("audit.jsonl");
    let auth_text = format!(
        "restrict {pub_r}\n\
         restrict,port-forwarding,permitopen=\"127.0.0.1:{allowed_port}\" {pub_o}\n"
    );
    fs::write(&auth_path, &auth_text).unwrap();
    let parsed = parse_authorized_keys_with_users(&auth_text, false).unwrap();

    let tcp_port = free_tcp_port();
    let daemon_stop = Arc::new(AtomicBool::new(false));
    let ds = daemon_stop.clone();
    let ap_c = auth_path.clone();
    let aud_c = audit_path.clone();
    let daemon_h = thread::spawn(move || {
        run_daemon_with_options(
            DaemonConfig {
                udp_bind: None,
                tcp_bind: Some(SocketAddr::from(([127, 0, 0, 1], tcp_port))),
                server_id_seed: Zeroizing::new(srv_seed),
                authorized_clients: parsed.ed_keys,
                trusted_cas: Vec::new(),
                shell: mote::pty_sys::resolve_default_shell(),
                stop: ds,
            },
            DaemonOptions {
                authorized_sk_clients: parsed.sk_keys,
                key_users: parsed.key_users,
                key_policies: parsed.key_policies,
                auth_path: Some(ap_c),
                audit_log_path: Some(aud_c),
                drain_timeout_secs: Some(1),
                ..DaemonOptions::default()
            },
        )
        .unwrap();
    });
    wait_tcp_ready(tcp_port, Duration::from_secs(5));
    let target = format!("127.0.0.1:{tcp_port}");
    let srv_addr = SocketAddr::from(([127, 0, 0, 1], tcp_port));

    let src_file = dir.join("up.txt");
    let dst_file = dir.join("up_dst.txt");
    fs::write(&src_file, b"restrict-test").unwrap();

    // Key 1 (`restrict`): cp, -L, raw PTY, and standalone + mux -A agent fwd ALL fail closed
    assert!(run_cp_upload(
        src_file.to_str().unwrap(),
        &target,
        dst_file.to_str().unwrap(),
        kp_r.to_str().unwrap(),
        srv_id.public,
    )
    .is_err());
    assert!(!dst_file.exists());

    {
        let lport = free_tcp_port();
        let fstop = Arc::new(AtomicBool::new(false));
        let fs_c = fstop.clone();
        let t = target.clone();
        let k = kp_r.to_string_lossy().into_owned();
        let sp = srv_id.public;
        let fh = thread::spawn(move || {
            let _ = run_local_port_forward(
                SocketAddr::from(([127, 0, 0, 1], lport)),
                "127.0.0.1",
                allowed_port,
                &t,
                &k,
                sp,
                fs_c,
            );
        });
        wait_tcp_ready(lport, Duration::from_secs(5));
        let mut s = TcpStream::connect(("127.0.0.1", lport)).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let _ = s.write_all(b"denied");
        let _ = s.shutdown(std::net::Shutdown::Write);
        let mut got = Vec::new();
        let _ = s.read_to_end(&mut got);
        assert!(got.is_empty(), "restrict must block -L forward");
        fstop.store(true, Ordering::Relaxed);
        let _ = fh.join();
    }

    {
        let pty_res =
            run_raw_pty_scripted(&target, kp_r.to_str().unwrap(), srv_id.public, &[], b"exit\n");
        let denied = match pty_res {
            Err(_) => true,
            Ok((code, out)) => code == 13 && out.is_empty(),
        };
        assert!(denied, "restrict must block raw PTY");
    }

    // Standalone CHAN_KIND_AGENT_FWD denied with ChanClose(code=13)
    {
        let mut cli = RawPqTcpClient::connect(srv_addr, &k_restrict, srv_id.public, 10).unwrap();
        cli.send_frame(&Mote2Frame::ChanOpen {
            chan_id: 7,
            kind: CHAN_KIND_AGENT_FWD,
            target_host: String::new(),
            target_port: 0,
        })
        .unwrap();
        let resp = cli.recv_frame().unwrap();
        assert_eq!(
            resp,
            Some(Mote2Frame::ChanClose {
                chan_id: 7,
                code: 13
            }),
            "restrict must deny standalone CHAN_KIND_AGENT_FWD"
        );
    }

    // Mux CHAN_KIND_AGENT_FWD also denied with ChanClose(code=13)
    {
        let mut cli = RawPqTcpClient::connect(srv_addr, &k_restrict, srv_id.public, 20).unwrap();
        cli.open_mux().unwrap();
        cli.send_frame(&Mote2Frame::ChanOpen {
            chan_id: 8,
            kind: CHAN_KIND_AGENT_FWD,
            target_host: String::new(),
            target_port: 0,
        })
        .unwrap();
        let resp = cli.recv_frame().unwrap();
        assert_eq!(
            resp,
            Some(Mote2Frame::ChanClose {
                chan_id: 8,
                code: 13
            }),
            "restrict must deny mux CHAN_KIND_AGENT_FWD"
        );
    }

    // Key 2 (`restrict,port-forwarding,permitopen="127.0.0.1:allowed_port"`):
    // allows ONLY allowed_port while denying denied_port, PTY, cp, and agent fwd!
    {
        let lport = free_tcp_port();
        let fstop = Arc::new(AtomicBool::new(false));
        let fs_c = fstop.clone();
        let t = target.clone();
        let k = kp_o.to_string_lossy().into_owned();
        let sp = srv_id.public;
        let fh = thread::spawn(move || {
            let _ = run_local_port_forward(
                SocketAddr::from(([127, 0, 0, 1], lport)),
                "127.0.0.1",
                allowed_port,
                &t,
                &k,
                sp,
                fs_c,
            );
        });
        wait_tcp_ready(lport, Duration::from_secs(5));
        let mut s = TcpStream::connect(("127.0.0.1", lport)).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        s.write_all(b"ping").unwrap();
        let _ = s.shutdown(std::net::Shutdown::Write);
        let mut got = Vec::new();
        s.read_to_end(&mut got).unwrap();
        assert_eq!(got, b"OK:ping");
        fstop.store(true, Ordering::Relaxed);
        let _ = fh.join();
    }
    {
        let lport = free_tcp_port();
        let fstop = Arc::new(AtomicBool::new(false));
        let fs_c = fstop.clone();
        let t = target.clone();
        let k = kp_o.to_string_lossy().into_owned();
        let sp = srv_id.public;
        let fh = thread::spawn(move || {
            let _ = run_local_port_forward(
                SocketAddr::from(([127, 0, 0, 1], lport)),
                "127.0.0.1",
                denied_port,
                &t,
                &k,
                sp,
                fs_c,
            );
        });
        wait_tcp_ready(lport, Duration::from_secs(5));
        let mut s = TcpStream::connect(("127.0.0.1", lport)).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let _ = s.write_all(b"blocked");
        let _ = s.shutdown(std::net::Shutdown::Write);
        let mut got = Vec::new();
        let _ = s.read_to_end(&mut got);
        assert!(got.is_empty(), "permitopen must still block non-matching port");
        fstop.store(true, Ordering::Relaxed);
        let _ = fh.join();
    }
    assert!(run_cp_upload(
        src_file.to_str().unwrap(),
        &target,
        dst_file.to_str().unwrap(),
        kp_o.to_str().unwrap(),
        srv_id.public,
    )
    .is_err());
    {
        let pty_res =
            run_raw_pty_scripted(&target, kp_o.to_str().unwrap(), srv_id.public, &[], b"exit\n");
        let denied = match pty_res {
            Err(_) => true,
            Ok((code, out)) => code == 13 && out.is_empty(),
        };
        assert!(denied, "restrict,port-forwarding must keep PTY denied");
    }
    {
        let mut cli = RawPqTcpClient::connect(srv_addr, &k_override, srv_id.public, 30).unwrap();
        cli.send_frame(&Mote2Frame::ChanOpen {
            chan_id: 11,
            kind: CHAN_KIND_AGENT_FWD,
            target_host: String::new(),
            target_port: 0,
        })
        .unwrap();
        assert_eq!(
            cli.recv_frame().unwrap(),
            Some(Mote2Frame::ChanClose {
                chan_id: 11,
                code: 13
            })
        );
    }

    thread::sleep(Duration::from_millis(80));
    daemon_stop.store(true, Ordering::Relaxed);
    let _ = daemon_h.join();
    echo_stop.store(true, Ordering::Relaxed);
    let _ = h_allow.join();
    let _ = h_deny.join();

    let audit_txt = fs::read_to_string(&audit_path).expect("read audit.jsonl");
    verify_audit_jsonl(&audit_txt, &srv_id.public).expect("verify audit chain");
    assert!(
        audit_txt.contains("\"detail\":\"no-agent-forwarding\""),
        "expected no-agent-forwarding in audit log:\n{audit_txt}"
    );
    assert!(audit_txt.contains("\"detail\":\"no-bulk-cp\""));
    assert!(audit_txt.contains("\"detail\":\"no-pty\""));
    assert!(audit_txt.contains("\"detail\":\"no-port-forwarding\""));
    let _ = fs::remove_dir_all(&dir);
}

// ============================================================================
// SEC-4 [HIGH]: `command="..."` Cannot Bypass via PTY or `mote cp`
// ============================================================================

#[test]
fn sec4_command_restricted_key_blocks_pty_and_cp_with_signed_audit() {
    let dir = unique_tmp_dir("sec4");
    let srv_seed = [0xC1; 32];
    let cli_seed = [0xC2; 32];
    let srv_id = IdentityKey::from_seed(srv_seed);
    let cli_id = IdentityKey::from_seed(cli_seed);
    let kp_cli = dir.join("cmd.key");
    fs::write(&kp_cli, hex_encode(&cli_seed)).unwrap();

    let auth_text = format!(
        "command=\"echo restricted_ok\" {}\n",
        format_openssh_ed25519_pub(&cli_id.public, "cmdonly")
    );
    let parsed = parse_authorized_keys_with_users(&auth_text, false).unwrap();
    assert_eq!(
        parsed.key_policies[0].policy.cap_deny_mask(),
        CAP_PTY | CAP_BULK_CP
    );

    let auth_path = dir.join("authorized_keys");
    let audit_path = dir.join("audit.jsonl");
    fs::write(&auth_path, &auth_text).unwrap();

    let tcp_port = free_tcp_port();
    let daemon_stop = Arc::new(AtomicBool::new(false));
    let ds = daemon_stop.clone();
    let ap_c = auth_path.clone();
    let aud_c = audit_path.clone();
    let daemon_h = thread::spawn(move || {
        run_daemon_with_options(
            DaemonConfig {
                udp_bind: None,
                tcp_bind: Some(SocketAddr::from(([127, 0, 0, 1], tcp_port))),
                server_id_seed: Zeroizing::new(srv_seed),
                authorized_clients: parsed.ed_keys,
                trusted_cas: Vec::new(),
                shell: mote::pty_sys::resolve_default_shell(),
                stop: ds,
            },
            DaemonOptions {
                authorized_sk_clients: parsed.sk_keys,
                key_users: parsed.key_users,
                key_policies: parsed.key_policies,
                auth_path: Some(ap_c),
                audit_log_path: Some(aud_c),
                drain_timeout_secs: Some(1),
                ..DaemonOptions::default()
            },
        )
        .unwrap();
    });
    wait_tcp_ready(tcp_port, Duration::from_secs(5));
    let target = format!("127.0.0.1:{tcp_port}");
    let srv_addr = SocketAddr::from(([127, 0, 0, 1], tcp_port));

    // 1. Allowed command succeeds
    #[cfg(unix)]
    {
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = run_mote2_tcp_exec_client_streaming::<std::io::Empty, _, _>(
            &target,
            kp_cli.to_str().unwrap(),
            srv_id.public,
            "echo restricted_ok",
            &[],
            None,
            &mut out,
            &mut err,
        )
        .expect("echo restricted_ok must succeed");
        assert_eq!(code, 0);
        assert_eq!(String::from_utf8_lossy(&out).trim(), "restricted_ok");
    }

    // 2. mote cp upload & download fail closed
    let src_file = dir.join("secret.txt");
    let dst_file = dir.join("stolen.txt");
    fs::write(&src_file, b"classified").unwrap();
    assert!(run_cp_upload(
        src_file.to_str().unwrap(),
        &target,
        dst_file.to_str().unwrap(),
        kp_cli.to_str().unwrap(),
        srv_id.public,
    )
    .is_err());
    assert!(!dst_file.exists());
    assert!(run_cp_download(
        &target,
        src_file.to_str().unwrap(),
        dst_file.to_str().unwrap(),
        kp_cli.to_str().unwrap(),
        srv_id.public,
    )
    .is_err());
    assert!(!dst_file.exists());

    // 3. Raw PTY fails closed
    {
        let pty_res = run_raw_pty_scripted(
            &target,
            kp_cli.to_str().unwrap(),
            srv_id.public,
            &[],
            b"echo BYPASS\nexit\n",
        );
        let denied = match pty_res {
            Err(_) => true,
            Ok((code, out)) => code == 13 && !String::from_utf8_lossy(&out).contains("BYPASS"),
        };
        assert!(denied, "command= key must be denied raw PTY");
    }

    // 4. Interactive TCP PTY (first frame tag < 0x20) fails closed with ChanClose(code=13)
    {
        let mut cli = RawPqTcpClient::connect(srv_addr, &cli_id, srv_id.public, 40).unwrap();
        cli.send_raw_payload(&[0x01, 0x00]).unwrap();
        assert_eq!(
            cli.recv_frame().unwrap(),
            Some(Mote2Frame::ChanClose {
                chan_id: 0,
                code: 13
            }),
            "command= key must be denied interactive TCP PTY"
        );
    }

    thread::sleep(Duration::from_millis(80));
    daemon_stop.store(true, Ordering::Relaxed);
    let _ = daemon_h.join();

    let audit_txt = fs::read_to_string(&audit_path).expect("read audit.jsonl");
    verify_audit_jsonl(&audit_txt, &srv_id.public).expect("verify audit chain");
    let cmd_restricted_hits = audit_txt
        .lines()
        .filter(|l| l.contains("\"event\":\"policy_denied\"") && l.contains("\"detail\":\"command-restricted\""))
        .count();
    assert!(
        cmd_restricted_hits >= 4,
        "expected >= 4 signed policy_denied/command-restricted audit events (cp up, cp down, raw pty, tcp pty), got {cmd_restricted_hits}:\n{audit_txt}"
    );
    let _ = fs::remove_dir_all(&dir);
}

// ============================================================================
// SEC-5 [HIGH]: Live `SIGHUP` Policy Tightening in ControlMaster & Standalone
// ============================================================================

#[cfg(unix)]
#[test]
fn sec5_sighup_live_policy_tightening_mux_and_standalone() {
    use std::io::{BufRead, BufReader};
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::os::unix::process::CommandExt;
    use std::process::{Command, Stdio};

    let dir = unique_tmp_dir("sec5");
    let bin = env!("CARGO_BIN_EXE_mote");
    let srv_seed = [0xD1; 32];
    let cli_seed = [0xD2; 32];
    let srv_id = IdentityKey::from_seed(srv_seed);
    let cli_id = IdentityKey::from_seed(cli_seed);
    let srv_pub_hex = hex_encode(&srv_id.public);
    let cli_pub_line = format_openssh_ed25519_pub(&cli_id.public, "mux-live");

    let srv_key = dir.join("host.key");
    let cli_key = dir.join("cli.key");
    let auth_path = dir.join("authorized_keys");
    let audit_path = dir.join("audit.jsonl");
    fs::write(&srv_key, hex_encode(&srv_seed)).unwrap();
    fs::write(&cli_key, hex_encode(&cli_seed)).unwrap();
    fs::write(&auth_path, format!("{cli_pub_line}\n")).unwrap();

    let echo_stop = Arc::new(AtomicBool::new(false));
    let (echo_port, echo_h) =
        spawn_tagged_echo_server_addr("127.0.0.1:0", b"ECHO:", echo_stop.clone()).unwrap();

    let tcp_port = free_tcp_port();
    let mut daemon = Command::new(bin)
        .args([
            "daemon",
            "--host-key",
            srv_key.to_str().unwrap(),
            "--auth",
            auth_path.to_str().unwrap(),
            "--audit-log",
            audit_path.to_str().unwrap(),
            "--no-udp",
            "--listen-tcp",
            &format!("127.0.0.1:{tcp_port}"),
            "--drain-timeout",
            "1",
            "--shell",
            "/bin/sh",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .process_group(0)
        .spawn()
        .expect("spawn daemon");
    wait_tcp_ready(tcp_port, Duration::from_secs(10));
    let target = format!("127.0.0.1:{tcp_port}");
    let srv_addr = SocketAddr::from(([127, 0, 0, 1], tcp_port));

    // --- Part A: Live ControlMaster (`-M -S`) + direct PQ mux session across SIGHUP ---
    let ctl_sock = dir.join("ctl.sock");
    let mut master = Command::new(bin)
        .args([
            "-M",
            "-N",
            "--batch",
            "-q",
            "-S",
            ctl_sock.to_str().unwrap(),
            "-i",
            cli_key.to_str().unwrap(),
            "--server-pub",
            &srv_pub_hex,
            &target,
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn ControlMaster");

    // Wait for ControlMaster socket to respond to -O check
    let dl = Instant::now() + Duration::from_secs(8);
    loop {
        let chk = Command::new(bin)
            .args(["-S", ctl_sock.to_str().unwrap(), "-O", "check", &target])
            .output()
            .unwrap();
        if chk.status.success() {
            break;
        }
        assert!(Instant::now() < dl, "ControlMaster did not become ready");
        thread::sleep(Duration::from_millis(30));
    }

    // Before SIGHUP: `uname` over ControlMaster succeeds
    let pre_exec = Command::new(bin)
        .args([
            "--batch",
            "-S",
            ctl_sock.to_str().unwrap(),
            &target,
            "--",
            "uname",
        ])
        .output()
        .unwrap();
    assert!(
        pre_exec.status.success(),
        "pre-SIGHUP mux exec uname must succeed: {:?}",
        String::from_utf8_lossy(&pre_exec.stderr)
    );

    // Also open a direct PQ mux session BEFORE SIGHUP so we can test CHAN_KIND_BULK_CP &
    // CHAN_KIND_TCP_FWD & ExecReq & active sub-channel eviction on SIGHUP directly!
    let mut raw_mux = RawPqTcpClient::connect(srv_addr, &cli_id, srv_id.public, 50).unwrap();
    raw_mux.open_mux().unwrap();
    // Start a long-running exec inside raw_mux that violates the upcoming `command="echo only"`
    raw_mux
        .send_frame(&Mote2Frame::ExecReq {
            req_id: 901,
            command: "sleep 30".into(),
        })
        .unwrap();

    // Start an active standalone `unix_fwd` BEFORE SIGHUP!
    let remote_usock = dir.join("remote_svc.sock");
    let local_usock = dir.join("local_fwd.sock");
    let u_listener = UnixListener::bind(&remote_usock).unwrap();
    let u_stop = Arc::new(AtomicBool::new(false));
    let us_c = u_stop.clone();
    let u_srv_h = thread::spawn(move || {
        let _ = u_listener.set_nonblocking(true);
        while !us_c.load(Ordering::Relaxed) {
            match u_listener.accept() {
                Ok((mut conn, _)) => {
                    let _ = conn.set_nonblocking(false);
                    let _ = conn.set_read_timeout(Some(Duration::from_secs(5)));
                    thread::spawn(move || {
                        let mut buf = [0u8; 256];
                        while let Ok(n) = conn.read(&mut buf) {
                            if n == 0 {
                                break;
                            }
                            if conn.write_all(&buf[..n]).is_err() {
                                break;
                            }
                            let _ = conn.flush();
                        }
                    });
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });

    let ufwd_stop = Arc::new(AtomicBool::new(false));
    let uf_c = ufwd_stop.clone();
    let lu_s = local_usock.to_string_lossy().into_owned();
    let ru_s = remote_usock.to_string_lossy().into_owned();
    let t_u = target.clone();
    let k_u = cli_key.to_string_lossy().into_owned();
    let sp_u = srv_id.public;
    let ufwd_h = thread::spawn(move || {
        let _ = run_unix_socket_forward(&lu_s, &ru_s, &t_u, &k_u, sp_u, &[], uf_c);
    });
    let udl = Instant::now() + Duration::from_secs(5);
    while !local_usock.exists() && Instant::now() < udl {
        thread::sleep(Duration::from_millis(15));
    }
    let mut u_client = UnixStream::connect(&local_usock).expect("connect local unix_fwd");
    u_client
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    u_client.write_all(b"unix-alive").unwrap();
    let mut u_reply = [0u8; 10];
    u_client.read_exact(&mut u_reply).unwrap();
    assert_eq!(&u_reply, b"unix-alive");

    // Also start an active standalone `exec` BEFORE SIGHUP!
    let mut live_exec = Command::new(bin)
        .args([
            "--batch",
            "-i",
            cli_key.to_str().unwrap(),
            "--server-pub",
            &srv_pub_hex,
            &target,
            "--",
            "echo EXEC_STARTED; sleep 30",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn standalone exec");
    let mut exec_reader = BufReader::new(live_exec.stdout.take().unwrap());
    let mut ready_line = String::new();
    exec_reader.read_line(&mut ready_line).unwrap();
    assert_eq!(ready_line.trim(), "EXEC_STARTED");

    // Tighten authorized_keys with `no-port-forwarding,no-bulk-cp,command="echo only"` + SIGHUP!
    fs::write(
        &auth_path,
        format!("no-port-forwarding,no-bulk-cp,command=\"echo only\" {cli_pub_line}\n"),
    )
    .unwrap();
    unsafe {
        libc::kill(daemon.id() as libc::pid_t, libc::SIGHUP);
    }
    thread::sleep(Duration::from_millis(200));

    // 1. Active standalone `unix_fwd` MUST be terminated on SIGHUP!
    let mut eof_buf = [0u8; 16];
    let _ = u_client.write_all(b"after-sighup");
    let u_after = u_client.read(&mut eof_buf);
    assert!(
        matches!(u_after, Ok(0) | Err(_)),
        "active unix_fwd must be terminated after SIGHUP tightening, got {u_after:?}"
    );
    ufwd_stop.store(true, Ordering::Relaxed);
    let _ = ufwd_h.join();

    // 2. Active standalone `exec` (`echo EXEC_STARTED; sleep 30`) MUST be terminated on SIGHUP!
    let exec_wait_dl = Instant::now() + Duration::from_secs(4);
    let exec_status = loop {
        if let Some(st) = live_exec.try_wait().unwrap() {
            break st;
        }
        assert!(
            Instant::now() < exec_wait_dl,
            "active standalone exec was not terminated on SIGHUP policy tightening"
        );
        thread::sleep(Duration::from_millis(25));
    };
    assert!(
        !exec_status.success(),
        "terminated standalone exec must not succeed"
    );

    // 3. Active `MuxExec` (req_id=901, `sleep 30`) inside `raw_mux` MUST be terminated on SIGHUP!
    let mut saw_901_denied = false;
    for _ in 0..8 {
        match raw_mux.recv_frame().unwrap() {
            Some(Mote2Frame::ExecExit {
                req_id: 901,
                exit_code: 126,
            }) => {
                saw_901_denied = true;
                break;
            }
            Some(Mote2Frame::ExecData { req_id: 901, .. }) => continue,
            other => panic!("unexpected frame while waiting for req 901 policy kill: {other:?}"),
        }
    }
    assert!(saw_901_denied, "active MuxExec must be killed with exit 126 on SIGHUP");

    // 4. Existing `ControlMaster` rejects new `exec uname`, allows `exec "echo only ok"`, rejects `-L`!
    let post_bad_exec = Command::new(bin)
        .args([
            "--batch",
            "-S",
            ctl_sock.to_str().unwrap(),
            &target,
            "--",
            "uname",
        ])
        .output()
        .unwrap();
    assert!(
        !post_bad_exec.status.success(),
        "existing ControlMaster must reject `exec uname` after SIGHUP tightening"
    );

    let post_ok_exec = Command::new(bin)
        .args([
            "--batch",
            "-S",
            ctl_sock.to_str().unwrap(),
            &target,
            "--",
            "echo only ok",
        ])
        .output()
        .unwrap();
    assert!(
        post_ok_exec.status.success(),
        "existing ControlMaster must still allow `echo only ok`, stderr={:?}",
        String::from_utf8_lossy(&post_ok_exec.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&post_ok_exec.stdout).trim(),
        "only ok"
    );

    // Existing `ControlMaster` rejects new `-L` forward!
    let lport = free_tcp_port();
    let mut fwd_cli = Command::new(bin)
        .args([
            "-N",
            "--batch",
            "-q",
            "-S",
            ctl_sock.to_str().unwrap(),
            "-L",
            &format!("127.0.0.1:{lport}:127.0.0.1:{echo_port}"),
            &target,
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn mux -L forward");
    wait_tcp_ready(lport, Duration::from_secs(5));
    let mut s = TcpStream::connect(("127.0.0.1", lport)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    let _ = s.write_all(b"should-block");
    let _ = s.shutdown(std::net::Shutdown::Write);
    let mut fwd_got = Vec::new();
    let _ = s.read_to_end(&mut fwd_got);
    assert!(
        fwd_got.is_empty(),
        "existing ControlMaster must reject new -L forward after SIGHUP, got {:?}",
        String::from_utf8_lossy(&fwd_got)
    );
    let _ = fwd_cli.kill();
    let _ = fwd_cli.wait();

    // 5. Existing `raw_mux` rejects new `CHAN_KIND_TCP_FWD` AND new `CHAN_KIND_BULK_CP`!
    raw_mux
        .send_frame(&Mote2Frame::ChanOpen {
            chan_id: 21,
            kind: CHAN_KIND_TCP_FWD,
            target_host: "127.0.0.1".into(),
            target_port: echo_port,
        })
        .unwrap();
    assert_eq!(
        raw_mux.recv_frame().unwrap(),
        Some(Mote2Frame::ChanClose {
            chan_id: 21,
            code: 13
        }),
        "existing mux must reject new CHAN_KIND_TCP_FWD after SIGHUP"
    );

    let cp_path = dir.join("mux_cp_blocked.txt");
    raw_mux
        .send_frame(&Mote2Frame::ChanOpen {
            chan_id: 22,
            kind: CHAN_KIND_BULK_CP,
            target_host: cp_path.to_string_lossy().into_owned(),
            target_port: 1, // CP_MODE_UPLOAD
        })
        .unwrap();
    match raw_mux.recv_frame().unwrap() {
        Some(Mote2Frame::ChanClose { chan_id: 22, code }) if code != 0 => {}
        other => panic!("existing mux must reject new CHAN_KIND_BULK_CP after SIGHUP, got {other:?}"),
    }
    assert!(!cp_path.exists());

    // --- Part B: Standalone `unix_fwd` specifically terminated when ONLY `permitopen=` is added ---
    fs::write(&auth_path, format!("{cli_pub_line}\n")).unwrap();
    unsafe {
        libc::kill(daemon.id() as libc::pid_t, libc::SIGHUP);
    }
    thread::sleep(Duration::from_millis(200));

    let local_usock2 = dir.join("local_fwd2.sock");
    let ufwd2_stop = Arc::new(AtomicBool::new(false));
    let uf2_c = ufwd2_stop.clone();
    let lu2_s = local_usock2.to_string_lossy().into_owned();
    let ru2_s = remote_usock.to_string_lossy().into_owned();
    let t_u2 = target.clone();
    let k_u2 = cli_key.to_string_lossy().into_owned();
    let sp_u2 = srv_id.public;
    let ufwd2_h = thread::spawn(move || {
        let _ = run_unix_socket_forward(&lu2_s, &ru2_s, &t_u2, &k_u2, sp_u2, &[], uf2_c);
    });
    let udl2 = Instant::now() + Duration::from_secs(5);
    while !local_usock2.exists() && Instant::now() < udl2 {
        thread::sleep(Duration::from_millis(15));
    }
    let mut u_client2 = UnixStream::connect(&local_usock2).expect("connect local unix_fwd 2");
    u_client2
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    u_client2.write_all(b"unix-perm2").unwrap();
    let mut u_reply2 = [0u8; 10];
    u_client2.read_exact(&mut u_reply2).unwrap();
    assert_eq!(&u_reply2, b"unix-perm2");

    // Add ONLY `permitopen="127.0.0.1:5432"` + SIGHUP -> active unix_fwd MUST be terminated!
    fs::write(
        &auth_path,
        format!("permitopen=\"127.0.0.1:5432\" {cli_pub_line}\n"),
    )
    .unwrap();
    unsafe {
        libc::kill(daemon.id() as libc::pid_t, libc::SIGHUP);
    }
    thread::sleep(Duration::from_millis(200));

    let _ = u_client2.write_all(b"after-permitopen");
    let u2_after = u_client2.read(&mut eof_buf);
    assert!(
        matches!(u2_after, Ok(0) | Err(_)),
        "active unix_fwd must be terminated when permitopen= is added on SIGHUP, got {u2_after:?}"
    );
    ufwd2_stop.store(true, Ordering::Relaxed);
    let _ = ufwd2_h.join();

    // Shut down ControlMaster, daemon, and servers cleanly
    let _ = Command::new(bin)
        .args(["-S", ctl_sock.to_str().unwrap(), "-O", "exit", &target])
        .output();
    let _ = master.kill();
    let _ = master.wait();
    drop(raw_mux);
    unsafe {
        libc::kill(-(daemon.id() as libc::pid_t), libc::SIGTERM);
    }
    let _ = daemon.wait();
    u_stop.store(true, Ordering::Relaxed);
    let _ = u_srv_h.join();
    echo_stop.store(true, Ordering::Relaxed);
    let _ = echo_h.join();

    let audit_txt = fs::read_to_string(&audit_path).expect("read audit.jsonl");
    verify_audit_jsonl(&audit_txt, &srv_id.public).expect("verify audit chain");
    assert!(
        audit_txt.contains("\"event\":\"policy_denied\""),
        "expected policy_denied entries in audit.jsonl:\n{audit_txt}"
    );
    assert!(
        audit_txt.contains("\"event\":\"session_revoked\""),
        "expected session_revoked entries for terminated standalone sessions:\n{audit_txt}"
    );
    let _ = fs::remove_dir_all(&dir);
}

// ============================================================================
// SEC-7 [HIGH]: `--authorized-keys-command` Hardening & Root Default Policy
// ============================================================================

#[test]
fn sec7_authorized_keys_command_hardening_and_root_policy() {
    // 1. Unit tests for root default policy (cross-platform)
    assert!(
        validate_auth_cmd_root_policy(0, None, false).is_err(),
        "root without --authorized-keys-command-user and without --allow-root-users must fail closed"
    );
    assert!(validate_auth_cmd_root_policy(0, Some("mote"), false).is_ok());
    assert!(validate_auth_cmd_root_policy(0, None, true).is_ok());
    assert!(validate_auth_cmd_root_policy(1000, None, false).is_ok());

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        let dir = unique_tmp_dir("sec7");

        // Good 0o700 dir + 0o700 script
        let good_dir = dir.join("good_0700");
        fs::create_dir(&good_dir).unwrap();
        fs::set_permissions(&good_dir, fs::Permissions::from_mode(0o700)).unwrap();
        let good_script = good_dir.join("auth.sh");
        fs::write(&good_script, "#!/bin/sh\nprintf 'ok:%s:%s\\n' \"$1\" \"$MOTE_AUTH_FINGERPRINT\"\n").unwrap();
        fs::set_permissions(&good_script, fs::Permissions::from_mode(0o700)).unwrap();
        assert!(
            validate_authorized_keys_command(&good_script).is_ok(),
            "0o700 dir + 0o700 script must pass validation"
        );

        // Execute via fexecve on Linux/Android and verify exact output
        let cli_id = IdentityKey::from_seed([0xE1; 32]);
        let cfg = AuthCmdConfig {
            command: good_script.clone(),
            user: None,
        };
        let out = execute_authorized_keys_command(&cfg, &cli_id.public, false)
            .expect("execute_authorized_keys_command via fexecve must succeed");
        let out_s = String::from_utf8(out).unwrap();
        assert!(
            out_s.starts_with(&format!("ok:{}:SHA256:", hex_encode(&cli_id.public))),
            "unexpected auth-cmd stdout: {out_s:?}"
        );

        // Reject symlinked ancestor dir
        let sym_dir = dir.join("sym_ancestor");
        std::os::unix::fs::symlink(&good_dir, &sym_dir).unwrap();
        assert!(
            validate_authorized_keys_command(&sym_dir.join("auth.sh")).is_err(),
            "symlinked ancestor dir must fail closed"
        );

        // Reject `..` path traversal component
        let dotdot = good_dir.join("..").join("good_0700").join("auth.sh");
        assert!(
            validate_authorized_keys_command(&dotdot).is_err(),
            "'..' component must fail closed"
        );

        // Reject 0o777 parent dir
        let dir_777 = dir.join("dir_777");
        fs::create_dir(&dir_777).unwrap();
        fs::set_permissions(&dir_777, fs::Permissions::from_mode(0o777)).unwrap();
        let s_777 = dir_777.join("auth.sh");
        fs::write(&s_777, "#!/bin/sh\nexit 0\n").unwrap();
        fs::set_permissions(&s_777, fs::Permissions::from_mode(0o700)).unwrap();
        assert!(
            validate_authorized_keys_command(&s_777).is_err(),
            "0o777 parent dir must fail closed"
        );

        // Reject 0o775 (group-writable) parent dir
        let dir_775 = dir.join("dir_775");
        fs::create_dir(&dir_775).unwrap();
        fs::set_permissions(&dir_775, fs::Permissions::from_mode(0o775)).unwrap();
        let s_775_parent = dir_775.join("auth.sh");
        fs::write(&s_775_parent, "#!/bin/sh\nexit 0\n").unwrap();
        fs::set_permissions(&s_775_parent, fs::Permissions::from_mode(0o700)).unwrap();
        assert!(
            validate_authorized_keys_command(&s_775_parent).is_err(),
            "0o775 parent dir must fail closed"
        );

        // Reject 0o775 (group-writable) script inside a 0o700 dir
        let s_775 = good_dir.join("group_writable.sh");
        fs::write(&s_775, "#!/bin/sh\nexit 0\n").unwrap();
        fs::set_permissions(&s_775, fs::Permissions::from_mode(0o775)).unwrap();
        assert!(
            validate_authorized_keys_command(&s_775).is_err(),
            "0o775 script must fail closed"
        );

        let _ = fs::remove_dir_all(&dir);
    }
}

// ============================================================================
// P5 [LOW]: Bracketed IPv6 `parse_fwd_spec` & Live `-L <port>:[::1]:<port>`
// ============================================================================

#[test]
fn p5_ipv6_parse_fwd_spec_and_live_permitopen_forward() {
    // 1. Unit tests for bracketed IPv6 parsing and malformed-bracket rejection
    assert_eq!(
        parse_fwd_spec("8080:[::1]:6379").unwrap(),
        ("127.0.0.1".into(), 8080, "::1".into(), 6379)
    );
    assert_eq!(
        parse_fwd_spec("[::1]:8080:[::1]:6379").unwrap(),
        ("::1".into(), 8080, "::1".into(), 6379)
    );
    assert_eq!(
        parse_fwd_spec("127.0.0.1:8080:[::1]:6379").unwrap(),
        ("127.0.0.1".into(), 8080, "::1".into(), 6379)
    );
    assert_eq!(
        parse_fwd_spec("[::1]:9000:[::1]:80").unwrap(),
        ("::1".into(), 9000, "::1".into(), 80)
    );
    assert_eq!(
        parse_fwd_spec("[::1]:8080:127.0.0.1:5432").unwrap(),
        ("::1".into(), 8080, "127.0.0.1".into(), 5432)
    );
    assert_eq!(
        parse_fwd_spec("8080:db.internal:5432").unwrap(),
        ("127.0.0.1".into(), 8080, "db.internal".into(), 5432)
    );

    for bad in [
        "8080:[::1:6379",
        "[::1:8080:[::1]:6379",
        "8080:::1]:6379",
        "8080:foo]:6379",
        "8080:[]:6379",
        "[]:8080:127.0.0.1:6379",
        "8080:[[::1]]:6379",
        "8080:[not-ipv6]:6379",
        "8080:[::1]x:6379",
        "8080:x[::1]:6379",
        "[8080]:127.0.0.1:6379",
        "8080:[::1]:0",
        "8080:[::1]:",
        ":8080:[::1]:6379",
    ] {
        assert!(
            parse_fwd_spec(bad).is_err(),
            "malformed bracketed fwd spec must fail closed: {bad:?}"
        );
    }

    // 2. Live E2E `-L <port>:[::1]:<port>` through real `mote` CLI with `permitopen="[::1]:<port>"`
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        use std::process::{Command, Stdio};

        let echo_stop = Arc::new(AtomicBool::new(false));
        let Ok((v6_echo_port, v6_echo_h)) =
            spawn_tagged_echo_server_addr("[::1]:0", b"V6OK:", echo_stop.clone())
        else {
            // Skip live IPv6 socket test only if host kernel disables IPv6 loopback.
            return;
        };

        let dir = unique_tmp_dir("p5");
        let bin = env!("CARGO_BIN_EXE_mote");
        let srv_seed = [0xF1; 32];
        let cli_seed = [0xF2; 32];
        let srv_id = IdentityKey::from_seed(srv_seed);
        let cli_id = IdentityKey::from_seed(cli_seed);
        let srv_pub_hex = hex_encode(&srv_id.public);

        let srv_key = dir.join("host.key");
        let cli_key = dir.join("cli.key");
        let auth_path = dir.join("authorized_keys");
        fs::write(&srv_key, hex_encode(&srv_seed)).unwrap();
        fs::write(&cli_key, hex_encode(&cli_seed)).unwrap();
        fs::write(
            &auth_path,
            format!(
                "restrict,port-forwarding,permitopen=\"[::1]:{v6_echo_port}\" {}\n",
                format_openssh_ed25519_pub(&cli_id.public, "v6fwd")
            ),
        )
        .unwrap();

        let tcp_port = free_tcp_port();
        let mut daemon = Command::new(bin)
            .args([
                "daemon",
                "--host-key",
                srv_key.to_str().unwrap(),
                "--auth",
                auth_path.to_str().unwrap(),
                "--no-udp",
                "--listen-tcp",
                &format!("127.0.0.1:{tcp_port}"),
                "--drain-timeout",
                "1",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .process_group(0)
            .spawn()
            .expect("spawn daemon for IPv6 fwd");
        wait_tcp_ready(tcp_port, Duration::from_secs(10));

        let local_port = free_tcp_port();
        let local_v6_port = TcpListener::bind("[::1]:0")
            .expect("bind ephemeral v6 port")
            .local_addr()
            .unwrap()
            .port();
        let mut fwd = Command::new(bin)
            .args([
                "-N",
                "--batch",
                "-q",
                "-i",
                cli_key.to_str().unwrap(),
                "--server-pub",
                &srv_pub_hex,
                "-L",
                &format!("{local_port}:[::1]:{v6_echo_port}"),
                "-L",
                &format!("[::1]:{local_v6_port}:[::1]:{v6_echo_port}"),
                &format!("127.0.0.1:{tcp_port}"),
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn mote -L <port>:[::1]:<port>");
        wait_tcp_ready(local_port, Duration::from_secs(8));

        let mut s = TcpStream::connect(("127.0.0.1", local_port)).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        s.write_all(b"ipv6-works").unwrap();
        let _ = s.shutdown(std::net::Shutdown::Write);
        let mut got = Vec::new();
        s.read_to_end(&mut got).unwrap();
        assert_eq!(got, b"V6OK:ipv6-works");

        let dl_v6 = Instant::now() + Duration::from_secs(5);
        let mut s6 = loop {
            match TcpStream::connect(("::1", local_v6_port)) {
                Ok(c) => break c,
                Err(_) if Instant::now() < dl_v6 => thread::sleep(Duration::from_millis(20)),
                Err(e) => panic!("connect [::1]:{local_v6_port} failed: {e}"),
            }
        };
        s6.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        s6.write_all(b"ipv6-bind-works").unwrap();
        let _ = s6.shutdown(std::net::Shutdown::Write);
        let mut got6 = Vec::new();
        s6.read_to_end(&mut got6).unwrap();
        assert_eq!(got6, b"V6OK:ipv6-bind-works");

        unsafe {
            libc::kill(fwd.id() as libc::pid_t, libc::SIGTERM);
        }
        let _ = fwd.wait();
        unsafe {
            libc::kill(-(daemon.id() as libc::pid_t), libc::SIGTERM);
        }
        let _ = daemon.wait();
        echo_stop.store(true, Ordering::Relaxed);
        let _ = v6_echo_h.join();
        let _ = fs::remove_dir_all(&dir);
    }
}
