//! Track 2 Behavioral Proof Suite:
//! 1. Per-key `authorized_keys` restrictions (`permitopen=`, `no-port-forwarding`, `no-pty`,
//!    `no-bulk-cp`, `command=`) parsed & enforced fail-closed with signed `policy_denied` audit entries.
//! 2. Dynamic `--authorized-keys-command` in BOTH standard mode and `--privsep` (`MAK1` broker),
//!    including security validation, non-zero exit fail-closed, 30s TTL cache, and `SIGHUP` flush.
//! 3. Live `V2_FRAME_EXEC_SIGNAL` (`0x2C`, `SIGINT`/`SIGTERM`) on streaming `exec` in BOTH direct
//!    and `--privsep` (`MPS2`) modes.
//! 4. Multi-forward (`-L` + `-L` + `-R` + `-D`) in a single invocation working concurrently.
//! 5. Graceful daemon drain (`--drain-timeout`) on `SIGTERM`.
//! 6. Service packaging validation (`packaging/launchd/dev.mote.moted.plist` & Windows script).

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
    run_cp_download, run_cp_upload, run_daemon_with_options, run_local_port_forward,
    run_remote_port_forward, DaemonConfig, DaemonOptions,
};
use mote::mote2_crypto::{
    ClientHandshakeV2, Mote2CryptoError, SealV2Flags, CAP_ALL_INTERACTIVE, CAP_BULK_CP, CAP_EXEC,
    CAP_PORT_FWD, CAP_PTY,
};
use mote::mote2_features::{
    decode_mote2_frame, encode_mote2_frame, Mote2DaemonHub, Mote2Frame, CHAN_KIND_TCP_FWD,
    EXEC_SIG_HUP, EXEC_SIG_INT, EXEC_SIG_KILL, EXEC_SIG_TERM, V2_FRAME_EXEC_SIGNAL,
};
#[cfg(unix)]
use mote::mote2_runtime::run_mote2_tcp_exec_client_streaming;
use mote::openssh_compat::{
    format_openssh_ed25519_pub, format_openssh_sk_ed25519_pub, parse_authorized_keys_with_users,
    parse_permitopen_spec, KeyPolicy, OpenSshError, PermitOpenRule,
};
use mote::privsep::IPC_AUTH_CMD_MAGIC;
#[cfg(unix)]
use mote::v03_ops::validate_authorized_keys_command;
use mote::v03_ops::{run_raw_pty_scripted, run_socks5_proxy, verify_audit_jsonl};
use mote::varint::{hex_encode, CodecError};

static TEST_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn unique_tmp_dir(tag: &str) -> PathBuf {
    let n = TEST_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("mote_t2_{tag}_{}_{n}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp test dir");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).expect("chmod 0700 test dir");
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

fn spawn_tagged_echo_server(
    tag: &'static [u8],
    stop: Arc<AtomicBool>,
) -> (u16, thread::JoinHandle<()>) {
    let lst = TcpListener::bind("127.0.0.1:0").expect("bind echo server");
    let port = lst.local_addr().unwrap().port();
    lst.set_nonblocking(true).unwrap();
    let h = thread::spawn(move || {
        while !stop.load(Ordering::Relaxed) {
            match lst.accept() {
                Ok((mut s, _)) => {
                    let _ = s.set_nonblocking(false);
                    let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
                    let _ = s.set_write_timeout(Some(Duration::from_secs(5)));
                    let t = tag;
                    thread::spawn(move || {
                        let mut buf = [0u8; 4096];
                        if let Ok(n) = s.read(&mut buf) {
                            if n > 0 {
                                let _ = s.write_all(t);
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
    (port, h)
}

fn socks5_exchange_ipv4(
    proxy_port: u16,
    dst_port: u16,
    payload: &[u8],
) -> Result<Vec<u8>, std::io::Error> {
    let mut s = TcpStream::connect(("127.0.0.1", proxy_port))?;
    s.set_read_timeout(Some(Duration::from_secs(5)))?;
    s.set_write_timeout(Some(Duration::from_secs(5)))?;
    // Greeting: SOCKS5, 1 method: No Auth
    s.write_all(&[0x05, 0x01, 0x00])?;
    let mut rep = [0u8; 2];
    s.read_exact(&mut rep)?;
    if rep != [0x05, 0x00] {
        return Err(std::io::Error::other("bad socks5 auth reply"));
    }
    // CONNECT 127.0.0.1:dst_port
    let pb = dst_port.to_be_bytes();
    s.write_all(&[0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, pb[0], pb[1]])?;
    let mut conn_rep = [0u8; 10];
    s.read_exact(&mut conn_rep)?;
    if conn_rep[1] != 0x00 {
        return Err(std::io::Error::other("socks5 connect rejected"));
    }
    s.write_all(payload)?;
    let _ = s.shutdown(std::net::Shutdown::Write);
    let mut out = Vec::new();
    s.read_to_end(&mut out)?;
    Ok(out)
}

// ============================================================================
// 1. Unit & Hub Tests: Per-Key Policy Parsing + PermitOpen Matching + Frame Codec
// ============================================================================

#[test]
fn authorized_keys_policy_parsing_and_hub_enforcement() {
    // PermitOpen valid specs & matching semantics
    let r1 = parse_permitopen_spec("127.0.0.1:5432").unwrap();
    assert!(r1.matches("127.0.0.1", 5432));
    assert!(!r1.matches("127.0.0.1", 5433));
    assert!(!r1.matches("127.0.0.2", 5432));

    let r2 = parse_permitopen_spec("[::1]:6379").unwrap();
    assert_eq!(r2, PermitOpenRule { host: "::1".into(), port: Some(6379) });
    assert!(r2.matches("::1", 6379));
    assert!(r2.matches("[::1]", 6379));
    // Matches expanded IPv6 form emitted by SOCKS5 fmt_ipv6_into
    assert!(r2.matches("0:0:0:0:0:0:0:1", 6379));
    assert!(!r2.matches("::1", 6380));

    let r3 = parse_permitopen_spec("DB.Internal:5432").unwrap();
    assert!(r3.matches("db.internal", 5432));
    assert!(r3.matches("DB.INTERNAL", 5432));
    assert!(!r3.matches("other.internal", 5432));

    let r4 = parse_permitopen_spec("127.0.0.1:*").unwrap();
    assert!(r4.matches("127.0.0.1", 1));
    assert!(r4.matches("127.0.0.1", 65535));
    assert!(!r4.matches("10.0.0.1", 80));

    let r5 = parse_permitopen_spec("*:443").unwrap();
    assert!(r5.matches("api.example.com", 443));
    assert!(r5.matches("127.0.0.1", 443));
    assert!(!r5.matches("api.example.com", 80));

    let r6 = parse_permitopen_spec("*:*").unwrap();
    assert!(r6.matches("any.host", 12345));

    // Malformed permitopen specs must fail closed
    for bad in [
        "",
        "127.0.0.1",
        "127.0.0.1:0",
        "127.0.0.1:99999",
        "127.0.0.1:abc",
        "127.0.0.1:",
        ":5432",
        "[]:5432",
        "::1:6379",
        "[::1:6379",
        "[not-ipv6]:6379",
        "*.internal:5432",
        "bad host:5432",
        "user@host:5432",
        "foo/bar:5432",
    ] {
        assert_eq!(
            parse_permitopen_spec(bad),
            Err(OpenSshError::UnsupportedAuthorizedKeyOption),
            "malformed permitopen must fail closed: {bad:?}"
        );
    }

    // Parse full authorized_keys with both ssh-ed25519 and sk-ssh-ed25519@openssh.com options
    let k_ed = IdentityKey::from_seed([0x11; 32]);
    let k_sk = IdentityKey::from_seed([0x22; 32]);
    let ed_pub = format_openssh_ed25519_pub(&k_ed.public, "ops@db");
    let sk_pub = format_openssh_sk_ed25519_pub(&k_sk.public, "ssh:prod", "yk@ops").unwrap();

    let text = format!(
        "restrict,port-forwarding,permitopen=\"127.0.0.1:5432\",permitopen=\"[::1]:6379\",no-pty,no-bulk-cp,command=\"echo ok\" {ed_pub}\n\
         verify-required,no-port-forwarding,command=\"uname -a\",user=deploy {sk_pub}\n"
    );
    let parsed = parse_authorized_keys_with_users(&text, false).expect("parse restricted keys");
    assert_eq!(parsed.ed_keys.len(), 1);
    assert_eq!(parsed.sk_keys.len(), 1);
    assert_eq!(parsed.key_users.len(), 1);
    assert_eq!(parsed.key_policies.len(), 2);

    let ed_pol = &parsed.key_policies[0].policy;
    assert_eq!(ed_pol.permit_open.len(), 2);
    assert!(ed_pol.no_pty);
    assert!(ed_pol.no_bulk_cp);
    assert!(!ed_pol.no_port_forwarding);
    assert!(ed_pol.no_agent_forwarding);
    assert_eq!(ed_pol.command.as_deref(), Some("echo ok"));
    assert_eq!(ed_pol.cap_deny_mask(), CAP_PTY | CAP_BULK_CP);

    let sk_pol = &parsed.key_policies[1].policy;
    assert!(sk_pol.no_port_forwarding);
    assert!(!sk_pol.no_pty);
    assert_eq!(sk_pol.command.as_deref(), Some("uname -a"));

    // Reject unquoted, metacharacter command=, duplicate command=, unknown options, conflicting duplicates
    for bad_line in [
        format!("permitopen=127.0.0.1:5432 {ed_pub}"),
        format!("command=\"\" {ed_pub}"),
        format!("command=\"echo ok; id\" {ed_pub}"),
        format!("command=\"a\",command=\"b\" {ed_pub}"),
        format!("environment=\"X=1\" {ed_pub}"),
        format!("no-pty {ed_pub}\n{ed_pub}\n"),
    ] {
        assert_eq!(
            parse_authorized_keys_with_users(&bad_line, false),
            Err(OpenSshError::UnsupportedAuthorizedKeyOption),
            "invalid options must fail closed: {bad_line}"
        );
    }

    // Verify Mote2DaemonHub enforces key_policy capabilities and permitopen on handshake & data
    let srv_id = IdentityKey::from_seed([0x33; 32]);
    let mut hub = Mote2DaemonHub::new(
        IdentityKey::from_seed([0x33; 32]),
        [0x77; 32],
        false,
        parsed.ed_keys.clone(),
        Vec::new(),
    );
    hub.key_policies = parsed.key_policies.clone();

    let (hs, _) = ClientHandshakeV2::start(
        &k_ed,
        srv_id.public,
        [0x41; 32],
        [0x42; 32],
        [0x43; 32],
        [0x44; 16],
        [0u8; 16],
        CAP_ALL_INTERACTIVE,
        "main",
        &[],
    )
    .unwrap();
    let sh_frags = hub
        .on_client_hello2(&hs.ch_bytes, 1, 10, [0x51; 32], [0x52; 32], [0x53; 16], 1000, 100)
        .unwrap();
    let mut reasm = mote::mote2_crypto::HandshakeReassembler::new();
    let mut sh_body = None;
    for f in sh_frags {
        if let Some((_, _, b)) = reasm.push(1, &f, 1100).unwrap() {
            sh_body = Some(b);
        }
    }
    let (mut cli_keys, _, cc_frags) = hs.finish(&sh_body.unwrap(), 1200).unwrap();
    let mut s_reasm = mote::mote2_crypto::HandshakeReassembler::new();
    let mut cc_body = None;
    for f in cc_frags {
        if let Some((_, _, b)) = s_reasm.push(1, &f, 1300).unwrap() {
            cc_body = Some(b);
        }
    }
    let cid = hub
        .on_client_confirm2(&cc_body.unwrap(), 10, 1400, 100)
        .unwrap();
    let link = hub.clients.iter().find(|c| c.cid == cid).unwrap();
    assert_eq!(link.granted_caps & CAP_PTY, 0, "no-pty must strip CAP_PTY");
    assert_eq!(link.granted_caps & CAP_BULK_CP, 0, "no-bulk-cp must strip CAP_BULK_CP");
    assert_ne!(link.granted_caps & CAP_PORT_FWD, 0);
    assert_ne!(link.granted_caps & CAP_EXEC, 0);
    assert_eq!(link.allowed_cmd_prefix, "echo ok");
    assert_eq!(link.key_policy, KeyPolicy {
        permit_open: ed_pol.permit_open.clone(),
        no_port_forwarding: false,
        no_pty: true,
        no_bulk_cp: true,
        no_agent_forwarding: true,
        command: Some("echo ok".into()),
    });

    // Allowed permitopen succeeds on hub, disallowed fails closed with policy_denied audit entry
    let seal = |ck: &mut mote::mote2_crypto::SessionKeysV2, frame: &Mote2Frame| -> Vec<u8> {
        let mut raw = Vec::new();
        encode_mote2_frame(frame, &mut raw);
        ck.seal_packet(
            SealV2Flags {
                is_server: false,
                compressed: false,
            },
            &raw,
        )
        .unwrap()
        .2
    };
    let p_ok = seal(
        &mut cli_keys,
        &Mote2Frame::ChanOpen {
            chan_id: 1,
            kind: CHAN_KIND_TCP_FWD,
            target_host: "127.0.0.1".into(),
            target_port: 5432,
        },
    );
    hub.on_data_packet(&p_ok, 10, 1500).expect("allowed permitopen");

    let p_deny = seal(
        &mut cli_keys,
        &Mote2Frame::ChanOpen {
            chan_id: 2,
            kind: CHAN_KIND_TCP_FWD,
            target_host: "127.0.0.1".into(),
            target_port: 9999,
        },
    );
    assert_eq!(
        hub.on_data_packet(&p_deny, 10, 1600),
        Err(Mote2CryptoError::CapabilityDenied)
    );
    assert!(hub
        .audit
        .entries
        .iter()
        .any(|e| e.event_kind == "policy_denied"));
}

#[test]
fn exec_signal_frame_codec_and_magic_reservations() {
    assert_eq!(V2_FRAME_EXEC_SIGNAL, 0x2C);
    assert_eq!(IPC_AUTH_CMD_MAGIC, b"MAK1");

    for sig in [EXEC_SIG_INT, EXEC_SIG_TERM, EXEC_SIG_HUP, EXEC_SIG_KILL] {
        let frame = Mote2Frame::ExecSignal {
            req_id: 42,
            signal: sig,
        };
        let mut enc = Vec::new();
        encode_mote2_frame(&frame, &mut enc);
        assert_eq!(enc[0], V2_FRAME_EXEC_SIGNAL);
        assert_eq!(decode_mote2_frame(&enc).unwrap(), frame);
    }

    // Reject unknown signal codes fail-closed
    for bad_sig in [0u8, 5, 9, 15, 255] {
        let raw = [V2_FRAME_EXEC_SIGNAL, 1, bad_sig];
        assert_eq!(decode_mote2_frame(&raw), Err(CodecError::InvalidTag(bad_sig)));
    }
    // Reject truncated and trailing bytes
    assert_eq!(
        decode_mote2_frame(&[V2_FRAME_EXEC_SIGNAL, 1]),
        Err(CodecError::UnexpectedEof)
    );
    assert_eq!(
        decode_mote2_frame(&[V2_FRAME_EXEC_SIGNAL, 1, EXEC_SIG_INT, 0]),
        Err(CodecError::TrailingBytes)
    );
}

// ============================================================================
// 2. Live E2E: authorized_keys Restrictions + Signed `policy_denied` Audit Log
// ============================================================================

#[test]
fn live_authorized_keys_restrictions_enforced_with_signed_audit() {
    let dir = unique_tmp_dir("policy_live");
    let srv_seed = [0x61; 32];
    let srv_id = IdentityKey::from_seed(srv_seed);

    let k_permit = IdentityKey::from_seed([0x62; 32]);
    let k_wild = IdentityKey::from_seed([0x63; 32]);
    let k_nofwd = IdentityKey::from_seed([0x64; 32]);
    let k_nopty = IdentityKey::from_seed([0x65; 32]);
    let k_nocp = IdentityKey::from_seed([0x66; 32]);
    let k_cmd = IdentityKey::from_seed([0x67; 32]);

    let write_key = |name: &str, seed: &[u8; 32]| -> String {
        let p = dir.join(name);
        fs::write(&p, hex_encode(seed)).unwrap();
        p.to_string_lossy().into_owned()
    };
    let kp_permit = write_key("permit.key", &[0x62; 32]);
    let kp_wild = write_key("wild.key", &[0x63; 32]);
    let kp_nofwd = write_key("nofwd.key", &[0x64; 32]);
    let kp_nopty = write_key("nopty.key", &[0x65; 32]);
    let kp_nocp = write_key("nocp.key", &[0x66; 32]);
    let kp_cmd = write_key("cmd.key", &[0x67; 32]);

    let echo_stop = Arc::new(AtomicBool::new(false));
    let (allowed_port, echo1_h) = spawn_tagged_echo_server(b"ALLOW:", echo_stop.clone());
    let (denied_port, echo2_h) = spawn_tagged_echo_server(b"DENY:", echo_stop.clone());
    let rev_disallowed_port = free_tcp_port();

    let auth_path = dir.join("authorized_keys");
    let audit_path = dir.join("audit.jsonl");
    let auth_text = format!(
        "permitopen=\"127.0.0.1:{allowed_port}\" {}\n\
         permitopen=\"*:*\" {}\n\
         no-port-forwarding {}\n\
         no-pty {}\n\
         no-bulk-cp {}\n\
         command=\"echo restricted_ok\" {}\n",
        format_openssh_ed25519_pub(&k_permit.public, "permit"),
        format_openssh_ed25519_pub(&k_wild.public, "wild"),
        format_openssh_ed25519_pub(&k_nofwd.public, "nofwd"),
        format_openssh_ed25519_pub(&k_nopty.public, "nopty"),
        format_openssh_ed25519_pub(&k_nocp.public, "nocp"),
        format_openssh_ed25519_pub(&k_cmd.public, "cmd"),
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

    // A1. permitopen="127.0.0.1:allowed_port": -L to allowed_port SUCCEEDS
    {
        let lport = free_tcp_port();
        let fstop = Arc::new(AtomicBool::new(false));
        let fs_c = fstop.clone();
        let t = target.clone();
        let k = kp_permit.clone();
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
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        s.write_all(b"hello-ok").unwrap();
        let _ = s.shutdown(std::net::Shutdown::Write);
        let mut got = Vec::new();
        s.read_to_end(&mut got).unwrap();
        assert_eq!(got, b"ALLOW:hello-ok");
        fstop.store(true, Ordering::Relaxed);
        let _ = fh.join();
    }

    // A2. permitopen="127.0.0.1:allowed_port": -L to denied_port FAILS CLOSED
    {
        let lport = free_tcp_port();
        let fstop = Arc::new(AtomicBool::new(false));
        let fs_c = fstop.clone();
        let t = target.clone();
        let k = kp_permit.clone();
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
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let _ = s.write_all(b"should-fail");
        let _ = s.shutdown(std::net::Shutdown::Write);
        let mut got = Vec::new();
        let _ = s.read_to_end(&mut got);
        assert!(
            got.is_empty(),
            "disallowed permitopen target must return 0 bytes, got {:?}",
            String::from_utf8_lossy(&got)
        );
        fstop.store(true, Ordering::Relaxed);
        let _ = fh.join();
    }

    // A3. permitopen="127.0.0.1:allowed_port": -D SOCKS5 allows allowed_port, blocks denied_port
    {
        let dport = free_tcp_port();
        let fstop = Arc::new(AtomicBool::new(false));
        let fs_c = fstop.clone();
        let t = target.clone();
        let k = kp_permit.clone();
        let sp = srv_id.public;
        let fh = thread::spawn(move || {
            let _ = run_socks5_proxy(
                SocketAddr::from(([127, 0, 0, 1], dport)),
                &t,
                &k,
                sp,
                &[],
                fs_c,
            );
        });
        wait_tcp_ready(dport, Duration::from_secs(5));
        let ok_res = socks5_exchange_ipv4(dport, allowed_port, b"socks-ok").unwrap();
        assert_eq!(ok_res, b"ALLOW:socks-ok");
        let deny_res = socks5_exchange_ipv4(dport, denied_port, b"socks-deny");
        assert!(
            deny_res.as_ref().map_or(true, Vec::is_empty),
            "SOCKS5 disallowed target must fail closed, got {deny_res:?}"
        );
        fstop.store(true, Ordering::Relaxed);
        let _ = fh.join();
    }

    // A4. permitopen="127.0.0.1:allowed_port": -R on disallowed port fails closed
    {
        let r_res = run_remote_port_forward(
            "127.0.0.1",
            rev_disallowed_port,
            "127.0.0.1",
            allowed_port,
            &target,
            &kp_permit,
            srv_id.public,
            Arc::new(AtomicBool::new(false)),
        );
        assert!(r_res.is_err(), "-R on disallowed permitopen port must fail closed");
    }

    // B. permitopen="*:*" allows denied_port too
    {
        let lport = free_tcp_port();
        let fstop = Arc::new(AtomicBool::new(false));
        let fs_c = fstop.clone();
        let t = target.clone();
        let k = kp_wild.clone();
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
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        s.write_all(b"wild-ok").unwrap();
        let _ = s.shutdown(std::net::Shutdown::Write);
        let mut got = Vec::new();
        s.read_to_end(&mut got).unwrap();
        assert_eq!(got, b"DENY:wild-ok");
        fstop.store(true, Ordering::Relaxed);
        let _ = fh.join();
    }

    // C. no-port-forwarding blocks -R fail-closed
    {
        let r_res = run_remote_port_forward(
            "127.0.0.1",
            free_tcp_port(),
            "127.0.0.1",
            allowed_port,
            &target,
            &kp_nofwd,
            srv_id.public,
            Arc::new(AtomicBool::new(false)),
        );
        assert!(r_res.is_err(), "no-port-forwarding must reject -R");
    }

    // D. no-pty blocks --raw PTY fail-closed (returns error or empty output with exit code 13)
    {
        let pty_res = run_raw_pty_scripted(&target, &kp_nopty, srv_id.public, &[], b"echo PWN\nexit\n");
        let denied = match pty_res {
            Err(_) => true,
            Ok((code, out)) => code == 13 && !String::from_utf8_lossy(&out).contains("PWN"),
        };
        assert!(denied, "no-pty must block raw PTY");
    }

    // E. no-bulk-cp blocks mote cp upload AND download fail-closed
    {
        let src_file = dir.join("cp_src.txt");
        let dst_file = dir.join("cp_dst.txt");
        let dl_file = dir.join("cp_dl.txt");
        fs::write(&src_file, b"secret-cp-payload").unwrap();
        let up_res = run_cp_upload(
            src_file.to_str().unwrap(),
            &target,
            dst_file.to_str().unwrap(),
            &kp_nocp,
            srv_id.public,
        );
        assert!(up_res.is_err(), "no-bulk-cp must reject cp upload");
        assert!(!dst_file.exists(), "no-bulk-cp must not create destination file");

        let dl_res = run_cp_download(
            &target,
            src_file.to_str().unwrap(),
            dl_file.to_str().unwrap(),
            &kp_nocp,
            srv_id.public,
        );
        assert!(dl_res.is_err(), "no-bulk-cp must reject cp download");
    }

    // F. command="echo restricted_ok": allowed prefix succeeds, disallowed & shell injection fail
    #[cfg(unix)]
    {
        let mut out_ok = Vec::new();
        let mut err_ok = Vec::new();
        let code = run_mote2_tcp_exec_client_streaming::<std::io::Empty, _, _>(
            &target,
            &kp_cmd,
            srv_id.public,
            "echo restricted_ok works",
            &[],
            None,
            &mut out_ok,
            &mut err_ok,
        )
        .expect("allowed command prefix must succeed");
        assert_eq!(code, 0);
        assert_eq!(String::from_utf8_lossy(&out_ok).trim(), "restricted_ok works");

        let mut out_bad = Vec::new();
        let mut err_bad = Vec::new();
        let bad = run_mote2_tcp_exec_client_streaming::<std::io::Empty, _, _>(
            &target,
            &kp_cmd,
            srv_id.public,
            "id",
            &[],
            None,
            &mut out_bad,
            &mut err_bad,
        );
        assert!(bad.is_err(), "disallowed command must fail closed");

        let mut out_inj = Vec::new();
        let mut err_inj = Vec::new();
        let inj = run_mote2_tcp_exec_client_streaming::<std::io::Empty, _, _>(
            &target,
            &kp_cmd,
            srv_id.public,
            "echo restricted_ok; id",
            &[],
            None,
            &mut out_inj,
            &mut err_inj,
        );
        assert!(inj.is_err(), "shell metacharacter injection must fail closed");
    }
    #[cfg(not(unix))]
    let _ = kp_cmd;

    // Wait briefly for daemon worker threads to flush audit entries, then stop cleanly.
    thread::sleep(Duration::from_millis(80));
    daemon_stop.store(true, Ordering::Relaxed);
    let _ = daemon_h.join();
    echo_stop.store(true, Ordering::Relaxed);
    let _ = echo1_h.join();
    let _ = echo2_h.join();

    // Verify signed tamper-evident audit.jsonl chain and presence of `policy_denied` events!
    let audit_txt = fs::read_to_string(&audit_path).expect("read audit.jsonl");
    let verified_count = verify_audit_jsonl(&audit_txt, &srv_id.public)
        .expect("audit.jsonl hash-chain & Ed25519 signatures must verify");
    assert!(verified_count >= 5, "expected >= 5 audit entries, got {verified_count}");
    assert!(
        audit_txt.contains("\"event\":\"policy_denied\""),
        "expected signed policy_denied audit entry, got:\n{audit_txt}"
    );
    assert!(
        audit_txt.contains(&format!("permitopen:127.0.0.1:{denied_port}")),
        "expected permitopen denial detail in audit.jsonl, got:\n{audit_txt}"
    );
    assert!(
        audit_txt.contains("\"detail\":\"no-bulk-cp\""),
        "expected no-bulk-cp denial in audit.jsonl, got:\n{audit_txt}"
    );
    assert!(
        audit_txt.contains("\"detail\":\"no-pty\""),
        "expected no-pty denial in audit.jsonl, got:\n{audit_txt}"
    );
    assert!(
        audit_txt.contains("\"detail\":\"no-port-forwarding\""),
        "expected no-port-forwarding denial in audit.jsonl, got:\n{audit_txt}"
    );
    let _ = fs::remove_dir_all(&dir);
}

// ============================================================================
// 3. Live E2E: `--authorized-keys-command` (Standard & `--privsep` `MAK1`)
// ============================================================================

#[cfg(unix)]
#[test]
fn live_authorized_keys_command_standard_and_privsep_mak1() {
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::process::CommandExt;
    use std::process::{Command, Stdio};

    let dir = unique_tmp_dir("auth_cmd");

    // 1. Direct validator fail-closed checks: relative path, symlink, non-executable, world-writable
    assert!(validate_authorized_keys_command(std::path::Path::new("relative/script.sh")).is_err());

    let non_exec = dir.join("non_exec.sh");
    fs::write(&non_exec, "#!/bin/sh\nexit 0\n").unwrap();
    fs::set_permissions(&non_exec, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(validate_authorized_keys_command(&non_exec).is_err());

    let world_w = dir.join("world_w.sh");
    fs::write(&world_w, "#!/bin/sh\nexit 0\n").unwrap();
    fs::set_permissions(&world_w, fs::Permissions::from_mode(0o777)).unwrap();
    assert!(validate_authorized_keys_command(&world_w).is_err());

    let valid_target = dir.join("valid_target.sh");
    fs::write(&valid_target, "#!/bin/sh\nexit 0\n").unwrap();
    fs::set_permissions(&valid_target, fs::Permissions::from_mode(0o755)).unwrap();
    assert!(validate_authorized_keys_command(&valid_target).is_ok());

    let sym = dir.join("sym_cmd.sh");
    std::os::unix::fs::symlink(&valid_target, &sym).unwrap();
    assert!(validate_authorized_keys_command(&sym).is_err());

    // 2. Live E2E in BOTH standard mode and `--privsep` (`MAK1` broker)
    let bin = env!("CARGO_BIN_EXE_mote");
    let srv_seed = [0x71; 32];
    let ok_seed = [0x72; 32];
    let bad_seed = [0x73; 32];
    let srv_id = IdentityKey::from_seed(srv_seed);
    let ok_id = IdentityKey::from_seed(ok_seed);

    let srv_key = dir.join("host.key");
    let ok_key = dir.join("ok.key");
    let bad_key = dir.join("bad.key");
    fs::write(&srv_key, hex_encode(&srv_seed)).unwrap();
    fs::write(&ok_key, hex_encode(&ok_seed)).unwrap();
    fs::write(&bad_key, hex_encode(&bad_seed)).unwrap();

    let ok_pub_hex = hex_encode(&ok_id.public);
    let ok_pub_line = format_openssh_ed25519_pub(&ok_id.public, "dynamic-ok");

    for use_privsep in [false, true] {
        let mode = if use_privsep { "privsep" } else { "standard" };
        let sub = dir.join(mode);
        fs::create_dir_all(&sub).unwrap();
        fs::set_permissions(&sub, fs::Permissions::from_mode(0o700)).unwrap();
        let count_file = sub.join("invocations.log");
        let fail_flag = sub.join("force_fail");
        let script = sub.join("auth_lookup.sh");

        let script_body = format!(
            "#!/bin/sh\n\
             echo \"$1|$MOTE_AUTH_FINGERPRINT\" >> \"{}\"\n\
             if [ -f \"{}\" ]; then exit 2; fi\n\
             if [ \"$1\" = \"{ok_pub_hex}\" ]; then\n\
               printf 'command=\"echo dyn_ok\" {ok_pub_line}\\n'\n\
             fi\n\
             exit 0\n",
            count_file.display(),
            fail_flag.display(),
        );
        fs::write(&script, script_body).unwrap();
        fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();

        let tcp_port = free_tcp_port();
        let mut cmd = Command::new(bin);
        cmd.args([
            "daemon",
            "--host-key",
            srv_key.to_str().unwrap(),
            "--authorized-keys-command",
            script.to_str().unwrap(),
            "--no-udp",
            "--listen-tcp",
            &format!("127.0.0.1:{tcp_port}"),
            "--drain-timeout",
            "1",
            "--shell",
            "/bin/sh",
        ]);
        if use_privsep {
            cmd.arg("--privsep");
        }
        cmd.stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .process_group(0);

        let mut daemon = cmd.spawn().expect("spawn daemon with --authorized-keys-command");
        wait_tcp_ready(tcp_port, Duration::from_secs(10));
        let target = format!("127.0.0.1:{tcp_port}");
        let srv_pub = srv_id.public;

        let exec_with = |key_p: &PathBuf, remote_cmd: &str| -> Result<(u8, String), String> {
            let mut out = Vec::new();
            let mut err = Vec::new();
            let code = run_mote2_tcp_exec_client_streaming::<std::io::Empty, _, _>(
                &target,
                key_p.to_str().unwrap(),
                srv_pub,
                remote_cmd,
                &[],
                None,
                &mut out,
                &mut err,
            )?;
            Ok((code, String::from_utf8_lossy(&out).into_owned()))
        };

        // Authorized key connects dynamically and honors command="echo dyn_ok"
        let (code1, out1) = exec_with(&ok_key, "echo dyn_ok first")
            .unwrap_or_else(|e| panic!("[{mode}] dynamic key connect 1 failed: {e}"));
        assert_eq!(code1, 0);
        assert_eq!(out1.trim(), "dyn_ok first");

        let log1 = fs::read_to_string(&count_file).unwrap();
        let lines1 = log1.lines().count();
        assert_eq!(lines1, 1, "[{mode}] expected 1 invocation, got {lines1}");
        assert!(
            log1.contains("|SHA256:"),
            "[{mode}] expected MOTE_AUTH_FINGERPRINT=SHA256:..., got {log1:?}"
        );

        // Policy from dynamic script enforced: disallowed command fails closed
        assert!(
            exec_with(&ok_key, "id").is_err(),
            "[{mode}] command= from dynamic script must restrict exec"
        );

        // Second connect within 30s TTL must hit cache (invocation count stays 1!)
        let (code2, out2) = exec_with(&ok_key, "echo dyn_ok cached").unwrap();
        assert_eq!(code2, 0);
        assert_eq!(out2.trim(), "dyn_ok cached");
        let lines2 = fs::read_to_string(&count_file).unwrap().lines().count();
        assert_eq!(lines2, 1, "[{mode}] expected 30s cache hit (still 1 invocation)");

        // Unknown key rejected fail-closed
        assert!(
            exec_with(&bad_key, "echo dyn_ok nope").is_err(),
            "[{mode}] unknown key must be rejected"
        );

        // SIGHUP flushes dynamic cache -> next connect re-runs script!
        unsafe {
            libc::kill(daemon.id() as libc::pid_t, libc::SIGHUP);
        }
        thread::sleep(Duration::from_millis(150));

        let before_hup_runs = fs::read_to_string(&count_file).unwrap().lines().count();
        let (code3, out3) = exec_with(&ok_key, "echo dyn_ok after_sighup")
            .unwrap_or_else(|e| panic!("[{mode}] connect after SIGHUP failed: {e}"));
        assert_eq!(code3, 0);
        assert_eq!(out3.trim(), "dyn_ok after_sighup");
        let after_hup_runs = fs::read_to_string(&count_file).unwrap().lines().count();
        assert!(
            after_hup_runs > before_hup_runs,
            "[{mode}] SIGHUP must flush cache and re-invoke command ({before_hup_runs} -> {after_hup_runs})"
        );

        // Non-zero exit fails closed after SIGHUP cache flush
        fs::write(&fail_flag, b"1").unwrap();
        unsafe {
            libc::kill(daemon.id() as libc::pid_t, libc::SIGHUP);
        }
        thread::sleep(Duration::from_millis(150));
        assert!(
            exec_with(&ok_key, "echo dyn_ok nonzero").is_err(),
            "[{mode}] non-zero exit from authorized-keys-command must fail closed"
        );
        let _ = fs::remove_file(&fail_flag);

        // World-writable script fails closed after SIGHUP cache flush
        fs::set_permissions(&script, fs::Permissions::from_mode(0o777)).unwrap();
        unsafe {
            libc::kill(daemon.id() as libc::pid_t, libc::SIGHUP);
        }
        thread::sleep(Duration::from_millis(150));
        assert!(
            exec_with(&ok_key, "echo dyn_ok worldw").is_err(),
            "[{mode}] world-writable authorized-keys-command must fail closed"
        );

        unsafe {
            libc::kill(-(daemon.id() as libc::pid_t), libc::SIGTERM);
        }
        let _ = daemon.wait();
    }

    let _ = fs::remove_dir_all(&dir);
}

// ============================================================================
// 4. Live E2E: Remote `V2_FRAME_EXEC_SIGNAL` (`SIGINT`/`SIGTERM`) Direct & `--privsep`
// ============================================================================

#[cfg(unix)]
#[test]
fn live_streaming_exec_remote_signal_direct_and_privsep_mps2() {
    use std::io::{BufRead, BufReader};
    use std::os::unix::process::CommandExt;
    use std::process::{Command, Stdio};

    let dir = unique_tmp_dir("exec_sig");
    let bin = env!("CARGO_BIN_EXE_mote");
    let srv_seed = [0x81; 32];
    let cli_seed = [0x82; 32];
    let srv_id = IdentityKey::from_seed(srv_seed);
    let cli_id = IdentityKey::from_seed(cli_seed);
    let srv_pub_hex = hex_encode(&srv_id.public);

    let srv_key = dir.join("host.key");
    let cli_key = dir.join("cli.key");
    let auth_file = dir.join("authorized_keys");
    fs::write(&srv_key, hex_encode(&srv_seed)).unwrap();
    fs::write(&cli_key, hex_encode(&cli_seed)).unwrap();
    fs::write(
        &auth_file,
        format!("{}\n", format_openssh_ed25519_pub(&cli_id.public, "sig")),
    )
    .unwrap();

    for use_privsep in [false, true] {
        let mode = if use_privsep { "privsep-mps2" } else { "direct" };
        let tcp_port = free_tcp_port();
        let mut dcmd = Command::new(bin);
        dcmd.args([
            "daemon",
            "--host-key",
            srv_key.to_str().unwrap(),
            "--auth",
            auth_file.to_str().unwrap(),
            "--no-udp",
            "--listen-tcp",
            &format!("127.0.0.1:{tcp_port}"),
            "--drain-timeout",
            "1",
            "--shell",
            "/bin/sh",
        ]);
        if use_privsep {
            dcmd.arg("--privsep");
        }
        dcmd.stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .process_group(0);
        let mut daemon = dcmd.spawn().expect("spawn daemon for signal test");
        wait_tcp_ready(tcp_port, Duration::from_secs(10));

        // Test both SIGTERM (exit 42) and SIGINT (exit 37)
        for (sig_num, trap_name, expected_msg, expected_code) in [
            (libc::SIGTERM, "TERM", "caught-sigterm", 42),
            (libc::SIGINT, "INT", "caught-sigint", 37),
        ] {
            let remote_script = format!(
                "trap 'echo {expected_msg}; exit {expected_code}' {trap_name}; echo READY; sleep 30 & wait $!"
            );
            let mut client = Command::new(bin)
                .args([
                    "--batch",
                    "-i",
                    cli_key.to_str().unwrap(),
                    "--server-pub",
                    &srv_pub_hex,
                    &format!("127.0.0.1:{tcp_port}"),
                    "--",
                    &remote_script,
                ])
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .expect("spawn mote exec client");

            let stdout = client.stdout.take().unwrap();
            let mut reader = BufReader::new(stdout);
            let mut ready_line = String::new();
            reader
                .read_line(&mut ready_line)
                .expect("read READY from remote script");
            assert_eq!(
                ready_line.trim(),
                "READY",
                "[{mode}/{trap_name}] unexpected initial line: {ready_line:?}"
            );

            // Send OS signal to the client; client translates it into encrypted V2_FRAME_EXEC_SIGNAL!
            unsafe {
                libc::kill(client.id() as libc::pid_t, sig_num);
            }

            let mut rest = String::new();
            reader.read_to_string(&mut rest).unwrap();
            let status = client.wait().expect("wait mote client");
            assert_eq!(
                status.code(),
                Some(expected_code),
                "[{mode}/{trap_name}] expected remote trap exit code {expected_code}, got {:?}, rest={rest:?}",
                status.code()
            );
            assert!(
                rest.contains(expected_msg),
                "[{mode}/{trap_name}] expected {expected_msg:?} in stdout, got {rest:?}"
            );
        }

        unsafe {
            libc::kill(-(daemon.id() as libc::pid_t), libc::SIGTERM);
        }
        let _ = daemon.wait();
    }

    let _ = fs::remove_dir_all(&dir);
}

// ============================================================================
// 5. Live E2E: Multi-Forward (`-L` + `-L` + `-R` + `-D`) in One Invocation
// ============================================================================

#[cfg(unix)]
#[test]
fn live_multi_forward_single_invocation_concurrent() {
    use std::os::unix::process::CommandExt;
    use std::process::{Command, Stdio};

    let dir = unique_tmp_dir("multi_fwd");
    let bin = env!("CARGO_BIN_EXE_mote");
    let srv_seed = [0x91; 32];
    let cli_seed = [0x92; 32];
    let srv_id = IdentityKey::from_seed(srv_seed);
    let cli_id = IdentityKey::from_seed(cli_seed);
    let srv_pub_hex = hex_encode(&srv_id.public);

    let srv_key = dir.join("host.key");
    let cli_key = dir.join("cli.key");
    let auth_file = dir.join("authorized_keys");
    fs::write(&srv_key, hex_encode(&srv_seed)).unwrap();
    fs::write(&cli_key, hex_encode(&cli_seed)).unwrap();
    fs::write(
        &auth_file,
        format!("{}\n", format_openssh_ed25519_pub(&cli_id.public, "mfwd")),
    )
    .unwrap();

    let echo_stop = Arc::new(AtomicBool::new(false));
    let (svc_a_port, h_a) = spawn_tagged_echo_server(b"SVC_A:", echo_stop.clone());
    let (svc_b_port, h_b) = spawn_tagged_echo_server(b"SVC_B:", echo_stop.clone());
    let (svc_r_port, h_r) = spawn_tagged_echo_server(b"SVC_R:", echo_stop.clone());

    let daemon_port = free_tcp_port();
    let mut daemon = Command::new(bin)
        .args([
            "daemon",
            "--host-key",
            srv_key.to_str().unwrap(),
            "--auth",
            auth_file.to_str().unwrap(),
            "--no-udp",
            "--listen-tcp",
            &format!("127.0.0.1:{daemon_port}"),
            "--drain-timeout",
            "1",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .process_group(0)
        .spawn()
        .expect("spawn daemon");
    wait_tcp_ready(daemon_port, Duration::from_secs(10));

    let l1_port = free_tcp_port();
    let l2_port = free_tcp_port();
    let r1_port = free_tcp_port();
    let d1_port = free_tcp_port();

    // Single invocation with -L + -L + -R + -D simultaneously!
    let mut mfwd = Command::new(bin)
        .args([
            "-N",
            "--batch",
            "-q",
            "-i",
            cli_key.to_str().unwrap(),
            "--server-pub",
            &srv_pub_hex,
            "-L",
            &format!("127.0.0.1:{l1_port}:127.0.0.1:{svc_a_port}"),
            "-L",
            &format!("127.0.0.1:{l2_port}:127.0.0.1:{svc_b_port}"),
            "-R",
            &format!("127.0.0.1:{r1_port}:127.0.0.1:{svc_r_port}"),
            "-D",
            &format!("127.0.0.1:{d1_port}"),
            &format!("127.0.0.1:{daemon_port}"),
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn multi-forward client");

    wait_tcp_ready(l1_port, Duration::from_secs(10));
    wait_tcp_ready(l2_port, Duration::from_secs(10));
    wait_tcp_ready(r1_port, Duration::from_secs(10));
    wait_tcp_ready(d1_port, Duration::from_secs(10));

    let tcp_roundtrip = |port: u16, msg: &'static [u8]| -> Vec<u8> {
        let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        s.write_all(msg).unwrap();
        let _ = s.shutdown(std::net::Shutdown::Write);
        let mut got = Vec::new();
        s.read_to_end(&mut got).unwrap();
        got
    };

    // Exercise all 4 tunnels concurrently!
    let t1 = thread::spawn(move || tcp_roundtrip(l1_port, b"one"));
    let t2 = thread::spawn(move || tcp_roundtrip(l2_port, b"two"));
    let t3 = thread::spawn(move || tcp_roundtrip(r1_port, b"three"));
    let t4 = thread::spawn(move || socks5_exchange_ipv4(d1_port, svc_a_port, b"four").unwrap());

    assert_eq!(t1.join().unwrap(), b"SVC_A:one");
    assert_eq!(t2.join().unwrap(), b"SVC_B:two");
    assert_eq!(t3.join().unwrap(), b"SVC_R:three");
    assert_eq!(t4.join().unwrap(), b"SVC_A:four");

    // SIGTERM exits multi-forward cleanly with status 0
    unsafe {
        libc::kill(mfwd.id() as libc::pid_t, libc::SIGTERM);
    }
    let st = mfwd.wait().expect("wait multi-forward");
    assert!(st.success(), "multi-forward must exit cleanly on SIGTERM, got {st:?}");

    // Invalid spec in multi-forward must fail closed immediately
    let bad = Command::new(bin)
        .args([
            "forward",
            "--batch",
            "-i",
            cli_key.to_str().unwrap(),
            "--server-pub",
            &srv_pub_hex,
            "-L",
            &format!("127.0.0.1:{}:127.0.0.1:{svc_a_port}", free_tcp_port()),
            "-L",
            "bad:spec:0",
            &format!("127.0.0.1:{daemon_port}"),
        ])
        .output()
        .unwrap();
    assert!(!bad.status.success(), "invalid multi-forward spec must fail closed");

    unsafe {
        libc::kill(-(daemon.id() as libc::pid_t), libc::SIGTERM);
    }
    let _ = daemon.wait();
    echo_stop.store(true, Ordering::Relaxed);
    let _ = h_a.join();
    let _ = h_b.join();
    let _ = h_r.join();
    let _ = fs::remove_dir_all(&dir);
}

// ============================================================================
// 6. Live E2E: Graceful Daemon Drain (`--drain-timeout`) on `SIGTERM`
// ============================================================================

#[cfg(unix)]
#[test]
fn live_graceful_daemon_drain_on_sigterm() {
    use std::io::{BufRead, BufReader};
    use std::os::unix::process::CommandExt;
    use std::process::{Command, Stdio};

    let dir = unique_tmp_dir("drain");
    let bin = env!("CARGO_BIN_EXE_mote");
    let srv_seed = [0xA1; 32];
    let cli_seed = [0xA2; 32];
    let srv_id = IdentityKey::from_seed(srv_seed);
    let cli_id = IdentityKey::from_seed(cli_seed);
    let srv_pub_hex = hex_encode(&srv_id.public);

    let srv_key = dir.join("host.key");
    let cli_key = dir.join("cli.key");
    let auth_file = dir.join("authorized_keys");
    fs::write(&srv_key, hex_encode(&srv_seed)).unwrap();
    fs::write(&cli_key, hex_encode(&cli_seed)).unwrap();
    fs::write(
        &auth_file,
        format!("{}\n", format_openssh_ed25519_pub(&cli_id.public, "drain")),
    )
    .unwrap();

    // Reject out-of-range --drain-timeout fail-closed
    let bad_drain = Command::new(bin)
        .args([
            "daemon",
            "--host-key",
            srv_key.to_str().unwrap(),
            "--auth",
            auth_file.to_str().unwrap(),
            "--drain-timeout",
            "301",
        ])
        .output()
        .unwrap();
    assert!(!bad_drain.status.success(), "--drain-timeout > 300 must fail closed");

    let tcp_port = free_tcp_port();
    let mut daemon = Command::new(bin)
        .args([
            "daemon",
            "--host-key",
            srv_key.to_str().unwrap(),
            "--auth",
            auth_file.to_str().unwrap(),
            "--no-udp",
            "--listen-tcp",
            &format!("127.0.0.1:{tcp_port}"),
            "--drain-timeout",
            "5",
            "--privsep",
            "--shell",
            "/bin/sh",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .process_group(0)
        .spawn()
        .expect("spawn privsep daemon for drain test");
    wait_tcp_ready(tcp_port, Duration::from_secs(10));

    // Launch an in-flight exec that takes ~400ms after signaling START
    let mut exec_cli = Command::new(bin)
        .args([
            "--batch",
            "-i",
            cli_key.to_str().unwrap(),
            "--server-pub",
            &srv_pub_hex,
            &format!("127.0.0.1:{tcp_port}"),
            "--",
            "echo DRAIN_START; sleep 0.4; echo DRAIN_DONE",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn in-flight exec");

    let stdout = exec_cli.stdout.take().unwrap();
    let mut reader = BufReader::new(stdout);
    let mut line1 = String::new();
    reader.read_line(&mut line1).unwrap();
    assert_eq!(line1.trim(), "DRAIN_START");

    // Send SIGTERM to the --privsep monitor PID while exec is in flight!
    let t_sig = Instant::now();
    unsafe {
        libc::kill(daemon.id() as libc::pid_t, libc::SIGTERM);
    }

    // Listener must stop accepting new connections quickly
    let stop_dl = Instant::now() + Duration::from_secs(2);
    let mut refused = false;
    while Instant::now() < stop_dl {
        if TcpStream::connect(("127.0.0.1", tcp_port)).is_err() {
            refused = true;
            break;
        }
        thread::sleep(Duration::from_millis(15));
    }
    assert!(refused, "daemon must stop accepting new connections on SIGTERM");

    // In-flight exec must still finish cleanly and deliver DRAIN_DONE!
    let mut rest = String::new();
    reader.read_to_string(&mut rest).unwrap();
    let cli_st = exec_cli.wait().unwrap();
    assert!(cli_st.success(), "in-flight exec must complete during drain");
    assert_eq!(rest.trim(), "DRAIN_DONE");

    // Daemon exits cleanly right after draining (well before the 5s timeout)
    let d_st = daemon.wait().expect("wait daemon graceful exit");
    assert!(d_st.success(), "daemon must exit 0 after graceful drain, got {d_st:?}");
    assert!(
        t_sig.elapsed() < Duration::from_secs(4),
        "daemon should exit immediately once drained, took {:?}",
        t_sig.elapsed()
    );
    let _ = fs::remove_dir_all(&dir);
}

// ============================================================================
// 7. Service Packaging Validation (macOS launchd plist XML + Windows PS1)
// ============================================================================

#[test]
fn validate_packaging_launchd_plist_and_windows_service_script() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let repo_root = manifest_dir.parent().expect("repo root");
    let plist_path = repo_root.join("packaging/launchd/dev.mote.moted.plist");
    let ps1_path = repo_root.join("packaging/windows/install-service.ps1");

    assert!(plist_path.is_file(), "missing {}", plist_path.display());
    assert!(ps1_path.is_file(), "missing {}", ps1_path.display());

    let plist_txt = fs::read_to_string(&plist_path).unwrap();
    assert!(plist_txt.contains("dev.mote.moted"));
    assert!(plist_txt.contains("--privsep"));
    assert!(plist_txt.contains("--audit-log"));
    assert!(plist_txt.contains("KeepAlive"));
    assert!(plist_txt.contains("SoftResourceLimits"));
    assert!(plist_txt.contains("HardResourceLimits"));

    // Validate strict XML + Apple plist parsing via Python 3 stdlib (plistlib + xml.etree.ElementTree)
    let py = std::process::Command::new("python3")
        .args([
            "-c",
            "import plistlib, sys, xml.etree.ElementTree as ET; \
             p = sys.argv[1]; \
             ET.parse(p); \
             data = plistlib.loads(open(p, 'rb').read()); \
             assert data['Label'] == 'dev.mote.moted'; \
             assert data['KeepAlive'] is True; \
             assert '--privsep' in data['ProgramArguments']; \
             assert '--audit-log' in data['ProgramArguments']; \
             assert data['SoftResourceLimits']['Core'] == 0; \
             assert data['HardResourceLimits']['Core'] == 0; \
             print('PLIST_OK')",
            plist_path.to_str().unwrap(),
        ])
        .output();
    if let Ok(out) = py {
        assert!(
            out.status.success(),
            "launchd plist XML/plistlib validation failed: stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr),
        );
        assert!(String::from_utf8_lossy(&out.stdout).contains("PLIST_OK"));
    }

    let ps1_txt = fs::read_to_string(&ps1_path).unwrap();
    for needle in [
        "--privsep",
        "--drain-timeout",
        "New-NetFirewallRule",
        "UDP",
        "TCP",
        "4242",
        "4443",
        "icacls.exe",
        "-Uninstall",
    ] {
        assert!(
            ps1_txt.contains(needle),
            "install-service.ps1 missing expected production element {needle:?}"
        );
    }
}
