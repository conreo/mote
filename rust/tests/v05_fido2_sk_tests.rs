#[cfg(unix)]
use std::fs;
#[cfg(unix)]
use std::net::{SocketAddr, TcpListener};
#[cfg(unix)]
use std::sync::{
    atomic::{AtomicBool, AtomicU16, AtomicU8, Ordering},
    Arc,
};
#[cfg(unix)]
use std::time::{Duration, Instant};

use mote::crypto::IdentityKey;
#[cfg(unix)]
use mote::daemon::{run_daemon_with_options, DaemonConfig, DaemonOptions};
use mote::mote2_crypto::{
    decode_and_verify_client_hello2, ClientHandshakeV2, Mote2CryptoError, MoteCert,
    CAP_ALL_INTERACTIVE, CAP_EXEC, CIPHER_SUITE_MLKEM768_X25519_SK_ED25519,
};
use mote::mote2_features::Mote2DaemonHub;
#[cfg(unix)]
use mote::mote2_runtime::run_mote2_tcp_exec_client_with_options;
use mote::openssh_compat::{
    base64_encode, build_sk_ed25519_signed_data, encode_openssh_sk_ed25519_blob,
    format_openssh_sk_ed25519_pub, parse_authorized_keys_all,
    parse_openssh_sk_ed25519_key_handle_pub, parse_openssh_sk_ed25519_pub,
    verify_sk_ed25519_signature, OpenSshError, SkAuthorizedKey, SkSignature, SK_ED25519_ALGO,
    SK_FLAG_USER_PRESENCE, SK_FLAG_USER_VERIFIED,
};
#[cfg(unix)]
use mote::v03_ops::{load_subject_pubkey, request_auth_reload};
#[cfg(unix)]
use zeroize::Zeroizing;

#[cfg(unix)]
static NEXT_PORT: AtomicU16 = AtomicU16::new(34200);

#[cfg(unix)]
fn free_tcp_addr() -> SocketAddr {
    for _ in 0..256 {
        let p = NEXT_PORT.fetch_add(1, Ordering::Relaxed);
        if let Ok(l) = TcpListener::bind(("127.0.0.1", p)) {
            return l.local_addr().unwrap();
        }
    }
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    l.local_addr().unwrap()
}

fn sign_sk_sim(key: &IdentityKey, app: &str, flags: u8, counter: u32, msg: &[u8]) -> SkSignature {
    let signed_data = build_sk_ed25519_signed_data(app, flags, counter, msg);
    SkSignature {
        signature: key.sign(&signed_data),
        flags,
        counter,
    }
}

fn push_ssh_str(out: &mut Vec<u8>, data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(data);
}

fn make_openssh_sk_key_handle_pem(pub_key: &[u8; 32], app: &str) -> String {
    let pub_blob = encode_openssh_sk_ed25519_blob(pub_key, app).unwrap();
    let mut outer = Vec::new();
    outer.extend_from_slice(b"openssh-key-v1\0");
    push_ssh_str(&mut outer, b"none");
    push_ssh_str(&mut outer, b"none");
    push_ssh_str(&mut outer, &[]);
    outer.extend_from_slice(&1u32.to_be_bytes());
    push_ssh_str(&mut outer, &pub_blob);
    // Simulated opaque FIDO2 key-handle private section (8-byte aligned dummy bytes).
    push_ssh_str(&mut outer, &[0u8; 32]);
    let b64 = base64_encode(&outer);
    format!(
        "-----BEGIN OPENSSH PRIVATE KEY-----\n{}\n-----END OPENSSH PRIVATE KEY-----\n",
        b64
    )
}

#[test]
fn fido2_sk_ed25519_format_parsing_options_and_protocol_u2f_signature() {
    let sk_id = IdentityKey::from_seed([0x51; 32]);
    let line_default =
        format_openssh_sk_ed25519_pub(&sk_id.public, "ssh:prod", "yubikey5@laptop").unwrap();
    assert!(line_default.starts_with(SK_ED25519_ALGO));

    let parsed = parse_openssh_sk_ed25519_pub(&line_default).unwrap();
    assert_eq!(parsed.pub_key, sk_id.public);
    assert_eq!(parsed.application, "ssh:prod");
    assert!(parsed.require_up);
    assert!(!parsed.require_uv);

    // Options: no-touch-required & verify-required
    let line_no_touch = format!("no-touch-required {line_default}");
    let p_nt = parse_openssh_sk_ed25519_pub(&line_no_touch).unwrap();
    assert!(!p_nt.require_up);
    assert!(!p_nt.require_uv);

    let line_verify = format!("restrict,verify-required {line_default}");
    let p_uv = parse_openssh_sk_ed25519_pub(&line_verify).unwrap();
    assert!(p_uv.require_up);
    assert!(p_uv.require_uv);

    // Unsupported option must fail closed
    assert_eq!(
        parse_openssh_sk_ed25519_pub(&format!("environment=\"FOO=bar\" {line_default}")),
        Err(OpenSshError::UnsupportedAuthorizedKeyOption)
    );

    // Mixed authorized_keys parsing keeps Ed25519 & SK keys strictly separated,
    // while rejecting legacy sk-ecdsa-* and ssh-rsa fail-closed.
    let ed_id = IdentityKey::from_seed([0x52; 32]);
    let ed_line = mote::openssh_compat::format_openssh_ed25519_pub(&ed_id.public, "soft");
    let mixed = format!("# header\n{ed_line}\n{line_verify}\n");
    let (eds, sks) = parse_authorized_keys_all(&mixed).unwrap();
    assert_eq!(eds, vec![ed_id.public]);
    assert_eq!(sks.len(), 1);
    assert_eq!(sks[0].pub_key, sk_id.public);
    assert!(sks[0].require_uv);

    assert_eq!(
        parse_authorized_keys_all("sk-ecdsa-sha2-nistp256@openssh.com AAAA test\n"),
        Err(OpenSshError::UnsupportedLegacyAlgorithm)
    );

    // Exact OpenSSH PROTOCOL.u2f 69-byte signature verification + UP/UV enforcement
    let msg = b"MOTE2-CH-test-transcript";
    let sig_up = sign_sk_sim(&sk_id, "ssh:prod", SK_FLAG_USER_PRESENCE, 42, msg);
    assert!(verify_sk_ed25519_signature(
        &sk_id.public,
        "ssh:prod",
        msg,
        &sig_up,
        true,
        false
    ));
    assert!(!verify_sk_ed25519_signature(
        &sk_id.public,
        "ssh:prod",
        msg,
        &sig_up,
        true,
        true
    ));
    assert!(!verify_sk_ed25519_signature(
        &sk_id.public,
        "ssh:other",
        msg,
        &sig_up,
        true,
        false
    ));

    let sig_no_up = sign_sk_sim(&sk_id, "ssh:prod", 0x00, 43, msg);
    assert!(!verify_sk_ed25519_signature(
        &sk_id.public,
        "ssh:prod",
        msg,
        &sig_no_up,
        true,
        false
    ));
    assert!(verify_sk_ed25519_signature(
        &sk_id.public,
        "ssh:prod",
        msg,
        &sig_no_up,
        false,
        false
    ));

    // OpenSSH id_ed25519_sk key-handle PEM public extraction
    let pem = make_openssh_sk_key_handle_pem(&sk_id.public, "ssh:prod");
    let extracted = parse_openssh_sk_ed25519_key_handle_pub(&pem).unwrap();
    assert_eq!(extracted.pub_key, sk_id.public);
    assert_eq!(extracted.application, "ssh:prod");
}

#[test]
fn fido2_sk_handshake_enforces_up_uv_app_cert_and_blocks_cross_suite_confusion() {
    let srv_id = IdentityKey::from_seed([0x61; 32]);
    let sk_id = IdentityKey::from_seed([0x62; 32]);
    let ca_id = IdentityKey::from_seed([0x63; 32]);

    let make_sk_ch = |nonce_byte: u8, app: &str, flags: u8, cert: &[u8]| -> Vec<u8> {
        let (mut hs, sign_in) = ClientHandshakeV2::prepare_external_sk(
            sk_id.public,
            srv_id.public,
            [0x11; 32],
            [0x22; 32],
            [0x33; 32],
            [nonce_byte; 16],
            [0u8; 16],
            CAP_ALL_INTERACTIVE,
            "work",
            cert,
        )
        .unwrap();
        let sig = sign_sk_sim(&sk_id, app, flags, 7, &sign_in);
        let _ = hs.attach_external_sk_sig(app, &sig).unwrap();
        hs.ch_bytes
    };

    // 1. Default policy: requires UP=0x01 and exact application "ssh:prod"
    let mut hub = Mote2DaemonHub::new(
        IdentityKey::from_seed([0x61; 32]),
        [0x77; 32],
        false,
        Vec::new(),
        vec![ca_id.public],
    );
    hub.authorized_sk_clients.push(SkAuthorizedKey {
        pub_key: sk_id.public,
        application: "ssh:prod".into(),
        require_up: true,
        require_uv: false,
    });

    // Missing UP -> rejected
    let ch_no_up = make_sk_ch(1, "ssh:prod", 0x00, &[]);
    let decoded = decode_and_verify_client_hello2(&ch_no_up).unwrap();
    assert_eq!(decoded.cipher_suite, CIPHER_SUITE_MLKEM768_X25519_SK_ED25519);
    assert_eq!(
        hub.on_client_hello2(&ch_no_up, 1, 1, [0x41; 32], [0x42; 32], [0x43; 16], 100, 1000)
            .unwrap_err(),
        Mote2CryptoError::UnauthorizedPeer
    );

    // Wrong application -> rejected
    let ch_bad_app = make_sk_ch(2, "ssh:staging", SK_FLAG_USER_PRESENCE, &[]);
    assert_eq!(
        hub.on_client_hello2(&ch_bad_app, 2, 1, [0x41; 32], [0x42; 32], [0x43; 16], 100, 1000)
            .unwrap_err(),
        Mote2CryptoError::UnauthorizedPeer
    );

    // Cross-suite downgrade attack: software suite=2 using the EXACT SAME 32-byte pubkey -> REJECTED!
    let (soft_hs, _) = ClientHandshakeV2::start(
        &sk_id,
        srv_id.public,
        [0x11; 32],
        [0x22; 32],
        [0x33; 32],
        [3; 16],
        [0u8; 16],
        CAP_ALL_INTERACTIVE,
        "work",
        &[],
    )
    .unwrap();
    assert_eq!(
        hub.on_client_hello2(
            &soft_hs.ch_bytes,
            3,
            1,
            [0x41; 32],
            [0x42; 32],
            [0x43; 16],
            100,
            1000
        )
        .unwrap_err(),
        Mote2CryptoError::UnauthorizedPeer
    );

    // Valid UP + matching app -> accepted and completes full PQ handshake!
    let ch_ok = make_sk_ch(4, "ssh:prod", SK_FLAG_USER_PRESENCE, &[]);
    let sh_frags = hub
        .on_client_hello2(&ch_ok, 4, 1, [0x41; 32], [0x42; 32], [0x43; 16], 100, 1000)
        .unwrap();
    assert!(!sh_frags.is_empty());

    // 2. verify-required policy: UP-only rejected, UP|UV accepted
    hub.authorized_sk_clients[0].require_uv = true;
    let ch_up_only = make_sk_ch(5, "ssh:prod", SK_FLAG_USER_PRESENCE, &[]);
    assert_eq!(
        hub.on_client_hello2(&ch_up_only, 5, 1, [0x41; 32], [0x42; 32], [0x43; 16], 100, 1000)
            .unwrap_err(),
        Mote2CryptoError::UnauthorizedPeer
    );
    let ch_up_uv = make_sk_ch(
        6,
        "ssh:prod",
        SK_FLAG_USER_PRESENCE | SK_FLAG_USER_VERIFIED,
        &[],
    );
    assert!(hub
        .on_client_hello2(&ch_up_uv, 6, 1, [0x41; 32], [0x42; 32], [0x43; 16], 100, 1000)
        .is_ok());

    // 3. Reverse cross-suite confusion: hardware suite=3 against plain authorized_clients -> REJECTED!
    let mut soft_only_hub = Mote2DaemonHub::new(
        IdentityKey::from_seed([0x61; 32]),
        [0x77; 32],
        false,
        vec![sk_id.public],
        Vec::new(),
    );
    let ch_sk = make_sk_ch(7, "ssh:prod", SK_FLAG_USER_PRESENCE, &[]);
    assert_eq!(
        soft_only_hub
            .on_client_hello2(&ch_sk, 7, 1, [0x41; 32], [0x42; 32], [0x43; 16], 100, 1000)
            .unwrap_err(),
        Mote2CryptoError::UnauthorizedPeer
    );

    // 4. Hardware-backed MoteCert enforces UP flag fail-closed
    let cert = MoteCert::issue(&ca_id, sk_id.public, 99, 500, 2000, CAP_EXEC, "echo")
        .unwrap()
        .encode()
        .unwrap();
    let ch_cert_no_up = make_sk_ch(8, "ssh:", 0x00, &cert);
    assert_eq!(
        hub.on_client_hello2(
            &ch_cert_no_up,
            8,
            1,
            [0x41; 32],
            [0x42; 32],
            [0x43; 16],
            100,
            1000
        )
        .unwrap_err(),
        Mote2CryptoError::UnauthorizedPeer
    );
    let ch_cert_up = make_sk_ch(9, "ssh:", SK_FLAG_USER_PRESENCE, &cert);
    assert!(hub
        .on_client_hello2(&ch_cert_up, 9, 1, [0x41; 32], [0x42; 32], [0x43; 16], 100, 1000)
        .is_ok());
}

#[cfg(unix)]
#[test]
fn live_fido2_sk_ed25519_ssh_agent_key_handle_and_sighup_policy_e2e() {
    use std::io::{Read, Write};
    use std::os::unix::net::UnixListener;

    let tmp = std::path::PathBuf::from(format!("/tmp/m5_{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).unwrap();

    let srv_seed = [0x81; 32];
    let srv_pub = IdentityKey::from_seed(srv_seed).public;
    let sk_seed = [0x82; 32];
    let sk_id = IdentityKey::from_seed(sk_seed);
    let sk_app = "ssh:yubi-e2e";

    // Write authorized_keys with ONLY this FIDO2 hardware key, plus an id_ed25519_sk key-handle PEM
    // and a .pub file to test load_subject_pubkey too.
    let sk_pub_line = format_openssh_sk_ed25519_pub(&sk_id.public, sk_app, "yubi5").unwrap();
    let auth_path = tmp.join("authorized_keys");
    fs::write(&auth_path, format!("{sk_pub_line}\n")).unwrap();
    let pub_path = tmp.join("id_ed25519_sk.pub");
    fs::write(&pub_path, format!("{sk_pub_line}\n")).unwrap();
    assert_eq!(
        load_subject_pubkey(pub_path.to_str().unwrap()).unwrap(),
        sk_id.public
    );
    let handle_path = tmp.join("id_ed25519_sk");
    fs::write(
        &handle_path,
        make_openssh_sk_key_handle_pem(&sk_id.public, sk_app),
    )
    .unwrap();

    // Start a real Unix-socket RFC 9987 mock ssh-agent serving this sk-ssh-ed25519@openssh.com key
    let sock_path = tmp.join("agent.sock");
    let listener = UnixListener::bind(&sock_path).unwrap();
    listener.set_nonblocking(true).unwrap();
    let agent_stop = Arc::new(AtomicBool::new(false));
    let agent_flags = Arc::new(AtomicU8::new(SK_FLAG_USER_PRESENCE));
    let agent_stop_c = agent_stop.clone();
    let agent_flags_c = agent_flags.clone();
    let agent_handle = std::thread::spawn(move || {
        let key = IdentityKey::from_seed(sk_seed);
        let key_blob = encode_openssh_sk_ed25519_blob(&key.public, sk_app).unwrap();
        let mut counter: u32 = 100;
        while !agent_stop_c.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut s, _)) => {
                    let _ = s.set_nonblocking(false);
                    let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
                    let mut hdr = [0u8; 4];
                    if s.read_exact(&mut hdr).is_err() {
                        continue;
                    }
                    let rlen = u32::from_be_bytes(hdr) as usize;
                    let mut req = vec![0u8; rlen];
                    if s.read_exact(&mut req).is_err() || req.is_empty() {
                        continue;
                    }
                    let mut resp = Vec::new();
                    match req[0] {
                        11 => {
                            // SSH_AGENT_IDENTITIES_ANSWER
                            resp.push(12);
                            resp.extend_from_slice(&1u32.to_be_bytes());
                            push_ssh_str(&mut resp, &key_blob);
                            push_ssh_str(&mut resp, b"yubikey5");
                        }
                        13 => {
                            // SSH_AGENTC_SIGN_REQUEST -> SSH_AGENT_SIGN_RESPONSE
                            let mut p = 1usize;
                            let klen = u32::from_be_bytes(req[p..p + 4].try_into().unwrap()) as usize;
                            p += 4;
                            let req_blob = &req[p..p + klen];
                            p += klen;
                            let dlen = u32::from_be_bytes(req[p..p + 4].try_into().unwrap()) as usize;
                            p += 4;
                            let data = &req[p..p + dlen];
                            if req_blob == key_blob.as_slice() {
                                counter += 1;
                                let fl = agent_flags_c.load(Ordering::Relaxed);
                                let sk_sig = sign_sk_sim(&key, sk_app, fl, counter, data);
                                let mut sig_blob = Vec::new();
                                push_ssh_str(&mut sig_blob, SK_ED25519_ALGO.as_bytes());
                                push_ssh_str(&mut sig_blob, &sk_sig.signature);
                                sig_blob.push(sk_sig.flags);
                                sig_blob.extend_from_slice(&sk_sig.counter.to_be_bytes());
                                resp.push(14);
                                push_ssh_str(&mut resp, &sig_blob);
                            } else {
                                resp.push(5); // SSH_AGENT_FAILURE
                            }
                        }
                        _ => resp.push(5),
                    }
                    let mut wire = Vec::with_capacity(4 + resp.len());
                    wire.extend_from_slice(&(resp.len() as u32).to_be_bytes());
                    wire.extend_from_slice(&resp);
                    let _ = s.write_all(&wire);
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });

    // Start live Mote daemon authorized with this FIDO2 hardware key
    let tcp_addr = free_tcp_addr();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_c = stop.clone();
    let auth_path_c = auth_path.clone();
    let (_, init_sk) = parse_authorized_keys_all(&format!("{sk_pub_line}\n")).unwrap();
    let daemon_h = std::thread::spawn(move || {
        let _ = run_daemon_with_options(
            DaemonConfig {
                udp_bind: None,
                tcp_bind: Some(tcp_addr),
                server_id_seed: Zeroizing::new(srv_seed),
                authorized_clients: Vec::new(),
                trusted_cas: Vec::new(),
                shell: "/bin/sh".into(),
                stop: stop_c,
            },
            DaemonOptions {
                authorized_sk_clients: init_sk,
                auth_path: Some(auth_path_c),
                ..DaemonOptions::default()
            },
        );
    });

    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        if std::net::TcpStream::connect(tcp_addr).is_ok() {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }

    let prev_sock = std::env::var("SSH_AUTH_SOCK").ok();
    std::env::set_var("SSH_AUTH_SOCK", sock_path.to_str().unwrap());

    let target = tcp_addr.to_string();
    // 1. Connect via `-i agent` with UP=0x01 -> succeeds
    let rc_agent =
        run_mote2_tcp_exec_client_with_options(&target, "agent", srv_pub, "exit 19", &[], &[])
            .unwrap();
    assert_eq!(rc_agent, 19);

    // 2. Connect via `-i id_ed25519_sk` key-handle file -> auto-delegates to ssh-agent & succeeds
    let rc_handle = run_mote2_tcp_exec_client_with_options(
        &target,
        handle_path.to_str().unwrap(),
        srv_pub,
        "exit 23",
        &[],
        &[],
    )
    .unwrap();
    assert_eq!(rc_handle, 23);

    // 3. Flip mock agent to UP=0x00 (no physical touch) -> daemon rejects fail-closed!
    agent_flags.store(0x00, Ordering::Relaxed);
    let err_no_touch =
        run_mote2_tcp_exec_client_with_options(&target, "agent", srv_pub, "exit 0", &[], &[]);
    assert!(err_no_touch.is_err(), "missing UP flag must fail closed");

    // 4. Hot-reload authorized_keys to require `verify-required` (UV=0x04)
    fs::write(&auth_path, format!("verify-required {sk_pub_line}\n")).unwrap();
    request_auth_reload();
    std::thread::sleep(Duration::from_millis(100));

    // UP-only (0x01) now fails under verify-required
    agent_flags.store(SK_FLAG_USER_PRESENCE, Ordering::Relaxed);
    assert!(
        run_mote2_tcp_exec_client_with_options(&target, "agent", srv_pub, "exit 0", &[], &[])
            .is_err()
    );

    // UP|UV (0x05) succeeds under verify-required!
    agent_flags.store(SK_FLAG_USER_PRESENCE | SK_FLAG_USER_VERIFIED, Ordering::Relaxed);
    let rc_uv =
        run_mote2_tcp_exec_client_with_options(&target, "agent", srv_pub, "exit 37", &[], &[])
            .unwrap();
    assert_eq!(rc_uv, 37);

    if let Some(p) = prev_sock {
        std::env::set_var("SSH_AUTH_SOCK", p);
    } else {
        std::env::remove_var("SSH_AUTH_SOCK");
    }
    stop.store(true, Ordering::Relaxed);
    agent_stop.store(true, Ordering::Relaxed);
    let _ = daemon_h.join();
    let _ = agent_handle.join();
    let _ = fs::remove_dir_all(&tmp);
}
