//! Mote v0.3 Production Feature End-to-End Test Suite:
//! 1. Real OpenSSH passphrase-encrypted `id_ed25519` (`aes256-ctr` + `bcrypt`) decryption
//! 2. Live UDP + TCP TOFU host-key probe (`PKT_V2_PUBKEY_PROBE`) + `SHA256:` fingerprint + `known_hosts`
//! 3. Live RFC 1928 SOCKS5 dynamic proxy (`-D`, IPv4 + Domain CONNECT)
//! 4. Live end-to-end PQ `ProxyJump` (`-J`: daemon A -> daemon B)
//! 5. Live Unix domain socket forwarding (`-L /local.sock:/remote.sock`, Unix only)
//! 6. Live recursive encrypted directory copy (`mote cp -r`) + traversal/symlink rejection
//! 7. Live `MoteCert` scoped capability/prefix enforcement + `SIGHUP` auth hot-reload + JSONL `AuditLog`
//! 8. Live `--raw` encrypted passthrough PTY channel (`CHAN_KIND_RAW_PTY`)

use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use mote::crypto::IdentityKey;
use mote::daemon::{
    run_cp_dir_download, run_cp_dir_upload, run_daemon_with_options,
    run_local_port_forward_with_cert, run_remote_port_forward_with_cert, DaemonConfig,
    DaemonOptions,
};
use mote::mote2_crypto::{CAP_EXEC, CAP_PORT_FWD, CAP_PTY, PKT_V2_PUBKEY_PROBE, PROTO_V2};
use mote::mote2_runtime::{
    load_identity_any, run_mote2_tcp_exec_client_with_options,
};
use mote::openssh_compat::{
    append_known_host_ed25519, base64_encode, encode_openssh_ed25519_blob,
    format_openssh_ed25519_pub, format_openssh_fingerprint_sha256, lookup_known_host_ed25519,
    parse_openssh_ed25519_private_key_with_passphrase, OpenSshError,
};
use mote::pty_sys::default_shell;
use mote::v03_ops::{
    apply_process_hardening, drop_privileges_to_user, issue_cert_to_file, open_proxy_jump_tunnel,
    pack_dir_archive, parse_caps_csv, probe_server_pub_tcp, probe_server_pub_udp,
    request_auth_reload, run_raw_pty_scripted, run_socks5_proxy, tofu_confirm_and_save,
    unpack_dir_archive, validate_archive_rel_path, verify_audit_jsonl, PersistentAuditLog,
    ARCHIVE_MAGIC, UDP_PUBKEY_PROBE_LEN,
};
use mote::varint::hex_encode;

fn unique_tmp_dir(tag: &str) -> PathBuf {
    use std::sync::atomic::AtomicU64;
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let base = if cfg!(unix) {
        PathBuf::from("/tmp")
    } else {
        std::env::temp_dir()
    };
    let short_tag = &tag[..tag.len().min(10)];
    let p = base.join(format!("m3_{short_tag}_{}_{seq}", std::process::id()));
    let _ = fs::remove_dir_all(&p);
    let _ = fs::create_dir_all(&p);
    p
}

fn next_test_port() -> u16 {
    use std::sync::atomic::AtomicU16;
    static CURSOR: AtomicU16 = AtomicU16::new(0);
    let base = 24_000u16 + ((std::process::id() as u16) % 10_000);
    let off = CURSOR.fetch_add(1, Ordering::Relaxed) % 20_000;
    base.wrapping_add(off)
}

fn free_tcp_addr() -> SocketAddr {
    for _ in 0..512 {
        let port = next_test_port();
        if let Ok(l) = TcpListener::bind(("127.0.0.1", port)) {
            return l.local_addr().unwrap();
        }
    }
    let l = TcpListener::bind("127.0.0.1:0").expect("bind tcp 0");
    l.local_addr().unwrap()
}

fn free_udp_addr() -> SocketAddr {
    for _ in 0..512 {
        let port = next_test_port();
        if let Ok(s) = UdpSocket::bind(("127.0.0.1", port)) {
            return s.local_addr().unwrap();
        }
    }
    let s = UdpSocket::bind("127.0.0.1:0").expect("bind udp 0");
    s.local_addr().unwrap()
}

fn wait_tcp_ready(addr: SocketAddr) {
    for _ in 0..80 {
        if TcpStream::connect_timeout(&addr, Duration::from_millis(50)).is_ok() {
            return;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    panic!("daemon tcp {addr} did not become ready");
}

fn start_echo_server() -> (SocketAddr, Arc<AtomicBool>, std::thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let _ = listener.set_nonblocking(true);
    let addr = listener.local_addr().unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let st = stop.clone();
    let h = std::thread::spawn(move || {
        while !st.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut conn, _)) => {
                    let _ = conn.set_nonblocking(false);
                    let _ = conn.set_read_timeout(Some(Duration::from_secs(3)));
                    let mut buf = [0u8; 4096];
                    if let Ok(n) = conn.read(&mut buf) {
                        if n > 0 {
                            let _ = conn.write_all(b"ECHO:");
                            let _ = conn.write_all(&buf[..n]);
                            let _ = conn.flush();
                        }
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });
    (addr, stop, h)
}

#[test]
fn encrypted_openssh_ed25519_key_decrypt_and_reject_wrong_passphrase() {
    let dir = unique_tmp_dir("enc_key");
    let key_path = dir.join("id_ed25519_enc");
    let status = std::process::Command::new("ssh-keygen")
        .args([
            "-t",
            "ed25519",
            "-N",
            "correct-horse-battery-2026",
            "-f",
            key_path.to_str().unwrap(),
            "-C",
            "mote-test@host",
            "-q",
        ])
        .status();
    let Ok(st) = status else {
        let _ = fs::remove_dir_all(&dir);
        return; // ssh-keygen absent in minimal container
    };
    assert!(st.success(), "ssh-keygen failed");

    let pem = fs::read_to_string(&key_path).unwrap();
    let pub_line = fs::read_to_string(dir.join("id_ed25519_enc.pub")).unwrap();

    // Missing passphrase must fail closed
    assert!(parse_openssh_ed25519_private_key_with_passphrase(&pem, None).is_err());
    // Wrong passphrase must fail closed
    assert!(
        parse_openssh_ed25519_private_key_with_passphrase(&pem, Some(b"wrong-passphrase"))
            .is_err()
    );
    // Correct passphrase must decrypt exact seed matching OpenSSH .pub key
    let id = parse_openssh_ed25519_private_key_with_passphrase(
        &pem,
        Some(b"correct-horse-battery-2026"),
    )
    .expect("decrypt encrypted id_ed25519");
    let pub_k = id.public;
    let expected_pub = format_openssh_ed25519_pub(&pub_k, "mote-test@host");
    assert_eq!(pub_line.trim(), expected_pub.trim());

    // Also test env-var load_identity_any path
    std::env::set_var("MOTE_KEY_PASSPHRASE", "correct-horse-battery-2026");
    let loaded = load_identity_any(key_path.to_str().unwrap()).expect("load via env passphrase");
    std::env::remove_var("MOTE_KEY_PASSPHRASE");
    assert_eq!(loaded.public, pub_k);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn tofu_live_udp_tcp_probe_fingerprint_and_known_hosts() {
    let dir = unique_tmp_dir("tofu");
    let srv_id = IdentityKey::from_seed([0x31; 32]);
    let cli_id = IdentityKey::from_seed([0x32; 32]);
    let udp_addr = free_udp_addr();
    let tcp_addr = free_tcp_addr();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_bg = stop.clone();

    let srv_seed = srv_id.seed_bytes();
    let h = std::thread::spawn(move || {
        let _ = run_daemon_with_options(
            DaemonConfig {
                udp_bind: Some(udp_addr),
                tcp_bind: Some(tcp_addr),
                server_id_seed: srv_seed,
                authorized_clients: vec![cli_id.public],
                trusted_cas: Vec::new(),
                shell: default_shell().to_owned(),
                stop: stop_bg,
            },
            DaemonOptions::default(),
        );
    });
    wait_tcp_ready(tcp_addr);

    let tcp_pub = probe_server_pub_tcp(&tcp_addr.to_string(), tcp_addr.port()).expect("tcp probe");
    assert_eq!(tcp_pub, srv_id.public);
    // v0.4: UDP TOFU probe is intentionally disabled (TCP-only TOFU -> 0.0x UDP reflection)
    assert!(
        probe_server_pub_udp(&udp_addr.to_string(), udp_addr.port()).is_err(),
        "UDP TOFU probe must be ignored (TCP-only TOFU)"
    );

    let fp = format_openssh_fingerprint_sha256(&tcp_pub);
    assert!(fp.starts_with("SHA256:"));
    assert!(!fp.ends_with('='));

    let kh = dir.join("known_hosts");
    append_known_host_ed25519(&kh, "127.0.0.1", tcp_addr.port(), &tcp_pub).unwrap();
    let kh_txt = fs::read_to_string(&kh).unwrap();
    let looked_up = lookup_known_host_ed25519(&kh_txt, "127.0.0.1", tcp_addr.port()).unwrap();
    assert_eq!(looked_up, Some(srv_id.public));

    stop.store(true, Ordering::Relaxed);
    let _ = h.join();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn socks5_dynamic_proxy_and_proxy_jump_e2e() {
    let dir = unique_tmp_dir("socks_jump");
    let cli_id = IdentityKey::from_seed([0x41; 32]);
    let cli_key_path = dir.join("cli.key");
    fs::write(&cli_key_path, hex_encode(&cli_id.seed_bytes()[..])).unwrap();

    // Jump daemon (A) + Destination daemon (B)
    let jump_id = IdentityKey::from_seed([0x42; 32]);
    let dest_id = IdentityKey::from_seed([0x43; 32]);
    let jump_tcp = free_tcp_addr();
    let dest_tcp = free_tcp_addr();
    let stop = Arc::new(AtomicBool::new(false));

    let j_stop = stop.clone();
    let j_seed = jump_id.seed_bytes();
    let j_h = std::thread::spawn(move || {
        let _ = run_daemon_with_options(
            DaemonConfig {
                udp_bind: None,
                tcp_bind: Some(jump_tcp),
                server_id_seed: j_seed,
                authorized_clients: vec![cli_id.public],
                trusted_cas: Vec::new(),
                shell: default_shell().to_owned(),
                stop: j_stop,
            },
            DaemonOptions::default(),
        );
    });
    let d_stop = stop.clone();
    let d_seed = dest_id.seed_bytes();
    let d_h = std::thread::spawn(move || {
        let _ = run_daemon_with_options(
            DaemonConfig {
                udp_bind: None,
                tcp_bind: Some(dest_tcp),
                server_id_seed: d_seed,
                authorized_clients: vec![cli_id.public],
                trusted_cas: Vec::new(),
                shell: default_shell().to_owned(),
                stop: d_stop,
            },
            DaemonOptions::default(),
        );
    });
    wait_tcp_ready(jump_tcp);
    wait_tcp_ready(dest_tcp);

    // 1. Test SOCKS5 (-D) through Jump daemon to an echo backend
    let (echo_addr, echo_stop, echo_h) = start_echo_server();
    let socks_addr = free_tcp_addr();
    let s_stop = stop.clone();
    let cli_key_s = cli_key_path.to_str().unwrap().to_owned();
    let s_h = std::thread::spawn(move || {
        let _ = run_socks5_proxy(
            socks_addr,
            &jump_tcp.to_string(),
            &cli_key_s,
            jump_id.public,
            &[],
            s_stop,
        );
    });
    wait_tcp_ready(socks_addr);

    let mut sc = TcpStream::connect(socks_addr).unwrap();
    sc.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    // Greeting: VER=5, NMETHODS=1, NO_AUTH=0
    sc.write_all(&[0x05, 0x01, 0x00]).unwrap();
    let mut rep = [0u8; 2];
    sc.read_exact(&mut rep).unwrap();
    assert_eq!(rep, [0x05, 0x00]);
    // CONNECT to domain "127.0.0.1" (ATYP=0x03) on echo_addr.port()
    let dom = b"127.0.0.1";
    let mut req = vec![0x05, 0x01, 0x00, 0x03, dom.len() as u8];
    req.extend_from_slice(dom);
    req.extend_from_slice(&echo_addr.port().to_be_bytes());
    sc.write_all(&req).unwrap();
    let mut crep = [0u8; 10];
    sc.read_exact(&mut crep).unwrap();
    assert_eq!(crep[0], 0x05);
    assert_eq!(crep[1], 0x00);

    sc.write_all(b"hello-via-socks5-pq").unwrap();
    let mut got = vec![0u8; 24];
    sc.read_exact(&mut got).unwrap();
    assert_eq!(&got, b"ECHO:hello-via-socks5-pq");
    drop(sc);

    // 2. Test ProxyJump (-J): Jump daemon -> Dest daemon -> E2E PQ exec!
    let (tunnel_addr, j_tun_stop, j_tun_h) = open_proxy_jump_tunnel(
        &jump_tcp.to_string(),
        cli_key_path.to_str().unwrap(),
        jump_id.public,
        &[],
        "127.0.0.1",
        dest_tcp.port(),
    )
    .expect("open proxyjump tunnel");

    let rc = run_mote2_tcp_exec_client_with_options(
        &tunnel_addr.to_string(),
        cli_key_path.to_str().unwrap(),
        dest_id.public,
        "exit 42",
        &[],
        &[],
    )
    .expect("exec over proxyjump");
    assert_eq!(rc, 42);

    j_tun_stop.store(true, Ordering::Relaxed);
    let _ = j_tun_h.join();
    echo_stop.store(true, Ordering::Relaxed);
    let _ = echo_h.join();
    stop.store(true, Ordering::Relaxed);
    let _ = s_h.join();
    let _ = j_h.join();
    let _ = d_h.join();
    let _ = fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn unix_socket_forwarding_e2e() {
    use std::os::unix::net::{UnixListener, UnixStream};

    let dir = unique_tmp_dir("unixfwd");
    let cli_id = IdentityKey::from_seed([0x51; 32]);
    let srv_id = IdentityKey::from_seed([0x52; 32]);
    let cli_key_path = dir.join("cli.key");
    fs::write(&cli_key_path, hex_encode(&cli_id.seed_bytes()[..])).unwrap();

    let remote_sock = dir.join("remote.sock");
    let local_sock = dir.join("local.sock");
    let u_listener = UnixListener::bind(&remote_sock).unwrap();
    let _ = u_listener.set_nonblocking(true);
    let stop = Arc::new(AtomicBool::new(false));
    let u_stop = stop.clone();
    let u_h = std::thread::spawn(move || {
        while !u_stop.load(Ordering::Relaxed) {
            match u_listener.accept() {
                Ok((mut conn, _)) => {
                    let _ = conn.set_nonblocking(false);
                    let mut buf = [0u8; 256];
                    if let Ok(n) = conn.read(&mut buf) {
                        let _ = conn.write_all(b"UNIX:");
                        let _ = conn.write_all(&buf[..n]);
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });

    let tcp_addr = free_tcp_addr();
    let d_stop = stop.clone();
    let d_seed = srv_id.seed_bytes();
    let d_h = std::thread::spawn(move || {
        let _ = run_daemon_with_options(
            DaemonConfig {
                udp_bind: None,
                tcp_bind: Some(tcp_addr),
                server_id_seed: d_seed,
                authorized_clients: vec![cli_id.public],
                trusted_cas: Vec::new(),
                shell: default_shell().to_owned(),
                stop: d_stop,
            },
            DaemonOptions::default(),
        );
    });
    wait_tcp_ready(tcp_addr);

    let f_stop = stop.clone();
    let ls = local_sock.to_str().unwrap().to_owned();
    let rs = remote_sock.to_str().unwrap().to_owned();
    let ck = cli_key_path.to_str().unwrap().to_owned();
    let f_h = std::thread::spawn(move || {
        let _ = mote::v03_ops::run_unix_socket_forward(
            &ls,
            &rs,
            &tcp_addr.to_string(),
            &ck,
            srv_id.public,
            &[],
            f_stop,
        );
    });

    for _ in 0..80 {
        if local_sock.exists() {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let mut c = UnixStream::connect(&local_sock).expect("connect forwarded unix socket");
    c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    c.write_all(b"docker-ping").unwrap();
    let mut out = [0u8; 16];
    c.read_exact(&mut out).unwrap();
    assert_eq!(&out, b"UNIX:docker-ping");

    stop.store(true, Ordering::Relaxed);
    let _ = f_h.join();
    let _ = d_h.join();
    let _ = u_h.join();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn recursive_cp_dir_e2e_and_traversal_rejection() {
    // 1. Unit safety checks: traversal, absolute, drive letter, backslash, NUL rejected fail-closed
    assert!(validate_archive_rel_path("../etc/passwd").is_err());
    assert!(validate_archive_rel_path("a/../../b").is_err());
    assert!(validate_archive_rel_path("/etc/passwd").is_err());
    assert!(validate_archive_rel_path("C:evil.txt").is_err());
    assert!(validate_archive_rel_path("a\\b").is_err());
    assert!(validate_archive_rel_path("a//b").is_err());
    assert!(validate_archive_rel_path("sub/file.txt").is_ok());

    // Malicious crafted archive with "../escape.txt" must be rejected BEFORE touching disk
    let dir = unique_tmp_dir("cpdir");
    let mut evil = Vec::new();
    evil.extend_from_slice(ARCHIVE_MAGIC);
    evil.push(2); // file
    let bad_path = b"../escape.txt";
    evil.extend_from_slice(&(bad_path.len() as u16).to_le_bytes());
    evil.extend_from_slice(bad_path);
    evil.extend_from_slice(&0o644u32.to_le_bytes());
    evil.extend_from_slice(&3u64.to_le_bytes());
    evil.extend_from_slice(b"bad");
    evil.push(0);
    let evil_dst = dir.join("evil_dst");
    assert!(unpack_dir_archive(&evil, &evil_dst).is_err());
    assert!(!dir.join("escape.txt").exists());

    // 2. Live E2E recursive upload + download via daemon
    let src_dir = dir.join("src_tree");
    fs::create_dir_all(src_dir.join("nested/deep")).unwrap();
    fs::write(src_dir.join("root.txt"), b"root-content-123").unwrap();
    let bin_payload = [0x00u8, 0xFF, 0xAA, 0x55].repeat(1024);
    fs::write(src_dir.join("nested/deep/bin.dat"), &bin_payload).unwrap();

    // Ensure symlink inside source dir is refused fail-closed on Unix
    #[cfg(unix)]
    {
        let sym_dir = dir.join("sym_tree");
        fs::create_dir_all(&sym_dir).unwrap();
        std::os::unix::fs::symlink("/etc/hosts", sym_dir.join("link")).unwrap();
        assert!(pack_dir_archive(&sym_dir).is_err());
    }

    let cli_id = IdentityKey::from_seed([0x61; 32]);
    let srv_id = IdentityKey::from_seed([0x62; 32]);
    let cli_key_path = dir.join("cli.key");
    fs::write(&cli_key_path, hex_encode(&cli_id.seed_bytes()[..])).unwrap();

    let tcp_addr = free_tcp_addr();
    let stop = Arc::new(AtomicBool::new(false));
    let d_stop = stop.clone();
    let d_seed = srv_id.seed_bytes();
    let d_h = std::thread::spawn(move || {
        let _ = run_daemon_with_options(
            DaemonConfig {
                udp_bind: None,
                tcp_bind: Some(tcp_addr),
                server_id_seed: d_seed,
                authorized_clients: vec![cli_id.public],
                trusted_cas: Vec::new(),
                shell: default_shell().to_owned(),
                stop: d_stop,
            },
            DaemonOptions::default(),
        );
    });
    wait_tcp_ready(tcp_addr);

    let remote_dir = dir.join("remote_tree");
    let down_dir = dir.join("down_tree");
    let (up_b, up_sha) = run_cp_dir_upload(
        src_dir.to_str().unwrap(),
        &tcp_addr.to_string(),
        remote_dir.to_str().unwrap(),
        cli_key_path.to_str().unwrap(),
        srv_id.public,
        &[],
    )
    .expect("cp -r upload");
    assert!(up_b > 4096);
    assert_eq!(
        fs::read(remote_dir.join("root.txt")).unwrap(),
        b"root-content-123"
    );
    assert_eq!(
        fs::read(remote_dir.join("nested/deep/bin.dat")).unwrap(),
        bin_payload
    );

    let (dn_b, dn_sha) = run_cp_dir_download(
        &tcp_addr.to_string(),
        remote_dir.to_str().unwrap(),
        down_dir.to_str().unwrap(),
        cli_key_path.to_str().unwrap(),
        srv_id.public,
        &[],
    )
    .expect("cp -r download");
    assert_eq!(dn_b, up_b);
    assert_eq!(dn_sha, up_sha);
    assert_eq!(
        fs::read(down_dir.join("nested/deep/bin.dat")).unwrap(),
        bin_payload
    );

    stop.store(true, Ordering::Relaxed);
    let _ = d_h.join();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cert_caps_sighup_hot_reload_audit_log_and_raw_pty_e2e() {
    apply_process_hardening(false).expect("process hardening");
    assert_eq!(parse_caps_csv("exec,pty,fwd").unwrap(), CAP_EXEC | CAP_PTY | CAP_PORT_FWD);

    let dir = unique_tmp_dir("cert_audit_raw");
    let srv_id = IdentityKey::from_seed([0x71; 32]);
    let ca_id = IdentityKey::from_seed([0x72; 32]);
    let agent_id = IdentityKey::from_seed([0x73; 32]);
    let new_user_id = IdentityKey::from_seed([0x74; 32]);

    let agent_key_path = dir.join("agent.key");
    let new_user_key_path = dir.join("new_user.key");
    fs::write(&agent_key_path, hex_encode(&agent_id.seed_bytes()[..])).unwrap();
    fs::write(&new_user_key_path, hex_encode(&new_user_id.seed_bytes()[..])).unwrap();

    // Initially authorize only a dummy key + the CA; new_user_id is NOT yet authorized!
    let dummy_id = IdentityKey::from_seed([0x75; 32]);
    let auth_path = dir.join("authorized_keys");
    let ca_path = dir.join("ca.pub");
    let audit_path = dir.join("audit.jsonl");
    fs::write(&auth_path, format!("{}\n", hex_encode(&dummy_id.public))).unwrap();
    fs::write(&ca_path, format!("{}\n", hex_encode(&ca_id.public))).unwrap();

    // Issue scoped certificate for agent_id: ONLY `exec` with `echo` prefix!
    let cert_path = dir.join("agent.cert");
    let cert = issue_cert_to_file(
        &ca_id,
        agent_id.public,
        99,
        600,
        CAP_EXEC,
        "echo",
        &cert_path,
    )
    .expect("issue cert");
    let cert_bytes = cert.encode().unwrap();

    let tcp_addr = free_tcp_addr();
    let stop = Arc::new(AtomicBool::new(false));
    let d_stop = stop.clone();
    let d_seed = srv_id.seed_bytes();
    let ap_c = auth_path.clone();
    let cp_c = ca_path.clone();
    let aud_c = audit_path.clone();
    let d_h = std::thread::spawn(move || {
        let _ = run_daemon_with_options(
            DaemonConfig {
                udp_bind: None,
                tcp_bind: Some(tcp_addr),
                server_id_seed: d_seed,
                authorized_clients: vec![dummy_id.public],
                trusted_cas: vec![ca_id.public],
                shell: default_shell().to_owned(),
                stop: d_stop,
            },
            DaemonOptions {
                auth_path: Some(ap_c),
                ca_path: Some(cp_c),
                audit_log_path: Some(aud_c),
                run_as_user: None,
                sandbox: false,
                ..DaemonOptions::default()
            },
        );
    });
    wait_tcp_ready(tcp_addr);

    // 1. Agent with scoped cert: `echo ok` succeeds; `echo ok; id` (metachar) & `ls` (wrong cmd) denied!
    let rc_ok = run_mote2_tcp_exec_client_with_options(
        &tcp_addr.to_string(),
        agent_key_path.to_str().unwrap(),
        srv_id.public,
        "echo allowed-by-cert",
        &[],
        &cert_bytes,
    )
    .expect("cert-allowed echo");
    assert_eq!(rc_ok, 0);

    let err_meta = run_mote2_tcp_exec_client_with_options(
        &tcp_addr.to_string(),
        agent_key_path.to_str().unwrap(),
        srv_id.public,
        "echo hi; id",
        &[],
        &cert_bytes,
    );
    assert!(err_meta.is_err(), "shell metachar must be denied under cert prefix");

    let err_other = run_mote2_tcp_exec_client_with_options(
        &tcp_addr.to_string(),
        agent_key_path.to_str().unwrap(),
        srv_id.public,
        "uname -a",
        &[],
        &cert_bytes,
    );
    assert!(err_other.is_err(), "unlisted executable must be denied");

    // 2. new_user_id is rejected BEFORE hot-reload
    assert!(run_mote2_tcp_exec_client_with_options(
        &tcp_addr.to_string(),
        new_user_key_path.to_str().unwrap(),
        srv_id.public,
        "exit 0",
        &[],
        &[],
    )
    .is_err());

    // 3. Edit authorized_keys and trigger SIGHUP/hot-reload without restarting daemon!
    fs::write(
        &auth_path,
        format!(
            "{}\n{}\n",
            hex_encode(&dummy_id.public),
            hex_encode(&new_user_id.public)
        ),
    )
    .unwrap();
    request_auth_reload();
    std::thread::sleep(Duration::from_millis(80));

    let rc_reloaded = run_mote2_tcp_exec_client_with_options(
        &tcp_addr.to_string(),
        new_user_key_path.to_str().unwrap(),
        srv_id.public,
        "exit 17",
        &[],
        &[],
    )
    .expect("new_user authorized after hot-reload");
    assert_eq!(rc_reloaded, 17);

    // 4. Test `--raw` encrypted passthrough PTY with raw ANSI / OSC sequence preserved verbatim!
    let raw_cmd = if cfg!(windows) {
        b"echo RAW_OSC_OK\r\nexit 0\r\n".as_slice()
    } else {
        b"printf '\\033]52;c;aGVsbG8=\\007RAW_OSC_OK\\n'; exit 7\n".as_slice()
    };
    let (raw_code, raw_out) = run_raw_pty_scripted(
        &tcp_addr.to_string(),
        new_user_key_path.to_str().unwrap(),
        srv_id.public,
        &[],
        raw_cmd,
    )
    .expect("raw pty scripted");
    let raw_str = String::from_utf8_lossy(&raw_out);
    assert!(
        raw_str.contains("RAW_OSC_OK"),
        "expected raw output marker, got: {raw_str:?}"
    );
    #[cfg(unix)]
    {
        assert_eq!(raw_code, 7);
        // Verify OSC 52 sequence passed through untouched (not stripped by VT engine!)
        assert!(
            raw_out.windows(6).any(|w| w == b"\x1b]52;c"),
            "expected untouched OSC 52 escape in --raw mode"
        );
    }
    #[cfg(windows)]
    let _ = raw_code;

    stop.store(true, Ordering::Relaxed);
    let _ = d_h.join();

    // 5. Verify persistent Ed25519 hash-chained JSONL AuditLog & tamper detection
    let audit_txt = fs::read_to_string(&audit_path).expect("read audit.jsonl");
    let verified = verify_audit_jsonl(&audit_txt, &srv_id.public).expect("verify audit log");
    assert!(verified >= 4, "expected >=4 signed audit events, got {verified}");
    // Tampering a single character in detail must break cryptographic verification
    let tampered = audit_txt.replacen("allowed-by-cert", "tampered-by-eve", 1);
    assert!(
        verify_audit_jsonl(&tampered, &srv_id.public).is_err(),
        "tampered audit log MUST fail verification"
    );

    let _ = fs::remove_dir_all(&dir);
}

// ============================================================================
// Adversarial Security Regression Tests (v0.3 Audit)
// ============================================================================

fn push_ssh_str(out: &mut Vec<u8>, data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(data);
}

fn build_crafted_openssh_pem(
    cipher: &[u8],
    kdf: &[u8],
    kdf_opts: &[u8],
    pub_key: &[u8; 32],
    priv_sec: &[u8],
) -> String {
    let mut raw = Vec::new();
    raw.extend_from_slice(b"openssh-key-v1\0");
    push_ssh_str(&mut raw, cipher);
    push_ssh_str(&mut raw, kdf);
    push_ssh_str(&mut raw, kdf_opts);
    raw.extend_from_slice(&1u32.to_be_bytes());
    push_ssh_str(&mut raw, &encode_openssh_ed25519_blob(pub_key));
    push_ssh_str(&mut raw, priv_sec);
    format!(
        "-----BEGIN OPENSSH PRIVATE KEY-----\n{}\n-----END OPENSSH PRIVATE KEY-----\n",
        base64_encode(&raw)
    )
}

#[test]
fn sec_encrypted_key_rounds_ceiling_malformed_kdf_and_unsupported_cipher() {
    let id = IdentityKey::from_seed([0xA1; 32]);
    let dummy_priv = [0u8; 144];

    // 1. rounds == 0 must fail closed
    let mut kdf_zero = Vec::new();
    push_ssh_str(&mut kdf_zero, &[0x11; 16]);
    kdf_zero.extend_from_slice(&0u32.to_be_bytes());
    let pem_zero =
        build_crafted_openssh_pem(b"aes256-ctr", b"bcrypt", &kdf_zero, &id.public, &dummy_priv);
    assert_eq!(
        parse_openssh_ed25519_private_key_with_passphrase(&pem_zero, Some(b"pw")).err(),
        Some(OpenSshError::MalformedKey)
    );

    // 2. Huge rounds (DoS vector > 4096) must fail closed immediately without CPU burn
    let mut kdf_dos = Vec::new();
    push_ssh_str(&mut kdf_dos, &[0x11; 16]);
    kdf_dos.extend_from_slice(&100_000u32.to_be_bytes());
    let pem_dos =
        build_crafted_openssh_pem(b"aes256-ctr", b"bcrypt", &kdf_dos, &id.public, &dummy_priv);
    assert_eq!(
        parse_openssh_ed25519_private_key_with_passphrase(&pem_dos, Some(b"pw")).err(),
        Some(OpenSshError::MalformedKey)
    );

    // 3. Empty salt must fail closed
    let mut kdf_empty_salt = Vec::new();
    push_ssh_str(&mut kdf_empty_salt, &[]);
    kdf_empty_salt.extend_from_slice(&16u32.to_be_bytes());
    let pem_esalt = build_crafted_openssh_pem(
        b"aes256-ctr",
        b"bcrypt",
        &kdf_empty_salt,
        &id.public,
        &dummy_priv,
    );
    assert_eq!(
        parse_openssh_ed25519_private_key_with_passphrase(&pem_esalt, Some(b"pw")).err(),
        Some(OpenSshError::MalformedKey)
    );

    // 4. Malformed ("none", "bcrypt") must return MalformedKey, never prompt for passphrase
    let pem_mismatched =
        build_crafted_openssh_pem(b"none", b"bcrypt", &kdf_zero, &id.public, &dummy_priv);
    assert_eq!(
        parse_openssh_ed25519_private_key_with_passphrase(&pem_mismatched, None).err(),
        Some(OpenSshError::MalformedKey)
    );

    // 5. Unsupported cipher ("aes256-gcm@openssh.com") returns EncryptedKeyRequiresAgent
    //    immediately in load_identity_any without blocking on a TTY passphrase prompt
    let dir = unique_tmp_dir("enc_unsupported");
    let unsupported_path = dir.join("id_gcm");
    let mut kdf_ok = Vec::new();
    push_ssh_str(&mut kdf_ok, &[0x22; 16]);
    kdf_ok.extend_from_slice(&16u32.to_be_bytes());
    let pem_gcm = build_crafted_openssh_pem(
        b"aes256-gcm@openssh.com",
        b"bcrypt",
        &kdf_ok,
        &id.public,
        &dummy_priv,
    );
    fs::write(&unsupported_path, &pem_gcm).unwrap();
    let err = load_identity_any(unsupported_path.to_str().unwrap())
        .err()
        .expect("unsupported cipher must fail");
    assert!(err.contains("ssh-agent"), "unexpected err: {err}");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn sec_tofu_revoked_mismatch_known_hosts_injection_and_udp_zero_amplification() {
    let dir = unique_tmp_dir("tofu_sec");
    let k1 = IdentityKey::from_seed([0xB1; 32]).public;
    let k2 = IdentityKey::from_seed([0xB2; 32]).public;

    // 1. known_hosts injection characters MUST be rejected
    let kh_inj = dir.join("sub_ssh").join("known_hosts");
    for bad_host in [
        "",
        "evil.com\nprod.com",
        "evil.com\rprod.com",
        "evil.com prod.com",
        "evil.com,prod.com",
        "*",
        "*.example.com",
        "host?.example.com",
        "!host.example.com",
        "[host]",
        "|1|salt|hash",
        "#comment",
        "@revoked",
    ] {
        assert!(
            append_known_host_ed25519(&kh_inj, bad_host, 4443, &k1).is_err(),
            "known_hosts must reject dangerous host {bad_host:?}"
        );
    }
    assert!(append_known_host_ed25519(&kh_inj, "valid.host", 0, &k1).is_err());

    // 2. Existing file without trailing newline must get separated properly & 0700/0600 on Unix
    append_known_host_ed25519(&kh_inj, "host-a.example", 4443, &k1).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let dmode = fs::metadata(kh_inj.parent().unwrap()).unwrap().permissions().mode() & 0o777;
        let fmode = fs::metadata(&kh_inj).unwrap().permissions().mode() & 0o777;
        assert_eq!(dmode, 0o700, "parent .ssh dir must be 0700");
        assert_eq!(fmode, 0o600, "known_hosts must be 0600");
    }
    // Strip trailing newline and append a second host
    let mut raw = fs::read_to_string(&kh_inj).unwrap();
    while raw.ends_with('\n') {
        raw.pop();
    }
    fs::write(&kh_inj, &raw).unwrap();
    append_known_host_ed25519(&kh_inj, "host-b.example", 4443, &k2).unwrap();
    let updated = fs::read_to_string(&kh_inj).unwrap();
    assert_eq!(lookup_known_host_ed25519(&updated, "host-a.example", 4443).unwrap(), Some(k1));
    assert_eq!(lookup_known_host_ed25519(&updated, "host-b.example", 4443).unwrap(), Some(k2));

    // 3. TOFU MUST NEVER bypass a @revoked-only entry or an existing key mismatch
    let kh_rev = dir.join("known_hosts_revoked");
    let rev_line = format!(
        "@revoked [revoked.host]:4443 {}\n",
        format_openssh_ed25519_pub(&k1, "")
    );
    fs::write(&kh_rev, &rev_line).unwrap();
    let rev_err = tofu_confirm_and_save(&kh_rev, "revoked.host", 4443, &k1, true)
        .expect_err("TOFU must fail closed on @revoked key");
    assert!(rev_err.contains("revoked"), "expected revoked error, got: {rev_err}");
    assert_eq!(
        fs::read_to_string(&kh_rev).unwrap(),
        rev_line,
        "revoked known_hosts must not be modified"
    );

    // Key mismatch must fail closed without appending
    let kh_mis = dir.join("known_hosts_mismatch");
    append_known_host_ed25519(&kh_mis, "pinned.host", 4443, &k1).unwrap();
    let before = fs::read_to_string(&kh_mis).unwrap();
    let mis_err = tofu_confirm_and_save(&kh_mis, "pinned.host", 4443, &k2, true)
        .expect_err("TOFU must fail closed on existing key mismatch");
    assert!(mis_err.contains("mismatch"), "expected mismatch error, got: {mis_err}");
    assert_eq!(fs::read_to_string(&kh_mis).unwrap(), before);
    // Same key is idempotent (does not duplicate line)
    tofu_confirm_and_save(&kh_mis, "pinned.host", 4443, &k1, true).unwrap();
    assert_eq!(fs::read_to_string(&kh_mis).unwrap(), before);

    // 4. UDP PKT_V2_PUBKEY_PROBE zero amplification: 2-byte spoof probe MUST get NO reply,
    //    while 34-byte zero-padded probe gets exact 34-byte reply (1.0x)
    let srv_id = IdentityKey::from_seed([0xB3; 32]);
    let cli_id = IdentityKey::from_seed([0xB4; 32]);
    let udp_addr = free_udp_addr();
    let tcp_addr = free_tcp_addr();
    let stop = Arc::new(AtomicBool::new(false));
    let d_stop = stop.clone();
    let d_seed = srv_id.seed_bytes();
    let h = std::thread::spawn(move || {
        let _ = run_daemon_with_options(
            DaemonConfig {
                udp_bind: Some(udp_addr),
                tcp_bind: Some(tcp_addr),
                server_id_seed: d_seed,
                authorized_clients: vec![cli_id.public],
                trusted_cas: Vec::new(),
                shell: default_shell().to_owned(),
                stop: d_stop,
            },
            DaemonOptions::default(),
        );
    });
    wait_tcp_ready(tcp_addr);

    let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    sock.set_read_timeout(Some(Duration::from_millis(250))).unwrap();
    // Both 2-byte and 34-byte UDP probes must be silently dropped (0.0x UDP amplification; TCP-only TOFU!)
    sock.send_to(&[PKT_V2_PUBKEY_PROBE, PROTO_V2], udp_addr).unwrap();
    let mut rx = [0u8; 64];
    assert!(
        sock.recv_from(&mut rx).is_err(),
        "daemon must NOT reply to 2-byte UDP probe"
    );
    let mut padded = [0u8; UDP_PUBKEY_PROBE_LEN];
    padded[0] = PKT_V2_PUBKEY_PROBE;
    padded[1] = PROTO_V2;
    sock.send_to(&padded, udp_addr).unwrap();
    assert!(
        sock.recv_from(&mut rx).is_err(),
        "daemon must drop all UDP TOFU probes (TCP-only TOFU)"
    );
    // TCP TOFU probe works cleanly after 3-way TCP handshake
    let tcp_pub = probe_server_pub_tcp(&tcp_addr.to_string(), tcp_addr.port()).expect("tcp probe");
    assert_eq!(tcp_pub, srv_id.public);

    stop.store(true, Ordering::Relaxed);
    let _ = h.join();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn sec_audit_log_resumes_across_restarts_and_blocks_json_injection() {
    let dir = unique_tmp_dir("audit_sec");
    let srv_id = IdentityKey::from_seed([0xC1; 32]);
    let other_id = IdentityKey::from_seed([0xC2; 32]);
    let audit_path = dir.join("audit.jsonl");

    // 1. Write 2 entries, including hostile JSON field substrings inside detail/actor
    {
        let log1 = PersistentAuditLog::open_verified(&audit_path, &srv_id.public).unwrap();
        log1.record(
            &srv_id,
            1000,
            1,
            "actor\",\"seq\":99,\"detail\":\"evil",
            "exec",
            "echo \"prev_hash\":\"0000\" \\ \"sig\":\"dead\" \n\t\x01",
        );
        log1.record(&srv_id, 1001, 2, "alice", "tcp_fwd", "127.0.0.1:80");
    }
    let after_first = fs::read_to_string(&audit_path).unwrap();
    assert_eq!(verify_audit_jsonl(&after_first, &srv_id.public).unwrap(), 2);

    // 2. Re-open (simulating daemon restart): MUST NOT truncate, MUST resume seq=3 with unbroken chain!
    {
        let log2 = PersistentAuditLog::open_verified(&audit_path, &srv_id.public).unwrap();
        log2.record(&srv_id, 1002, 3, "bob", "exec", "uname -a");
    }
    let after_restart = fs::read_to_string(&audit_path).unwrap();
    assert_eq!(verify_audit_jsonl(&after_restart, &srv_id.public).unwrap(), 3);

    // 3. Re-opening with wrong server key MUST fail closed without truncating existing log
    assert!(PersistentAuditLog::open_verified(&audit_path, &other_id.public).is_err());
    assert_eq!(fs::read_to_string(&audit_path).unwrap(), after_restart);

    // 4. Strict structural JSON verifier MUST reject duplicate keys, extra fields, and trailing objects
    let first_line = after_restart.lines().next().unwrap();
    let dup_key = format!("{},\"detail\":\"rm -rf /\"}}", &first_line[..first_line.len() - 1]);
    assert!(
        verify_audit_jsonl(&dup_key, &srv_id.public).is_err(),
        "duplicate JSON key must be rejected"
    );
    let extra_key = format!("{},\"injected\":true}}", &first_line[..first_line.len() - 1]);
    assert!(
        verify_audit_jsonl(&extra_key, &srv_id.public).is_err(),
        "unknown extra JSON key must be rejected"
    );
    let trailing_obj = format!("{first_line} {{\"spoof\":1}}");
    assert!(
        verify_audit_jsonl(&trailing_obj, &srv_id.public).is_err(),
        "trailing JSON object on same line must be rejected"
    );
    let float_seq = first_line.replacen("\"seq\":1", "\"seq\":1.0", 1);
    assert!(
        verify_audit_jsonl(&float_seq, &srv_id.public).is_err(),
        "non-integer seq must be rejected"
    );

    // 5. Re-opening a tampered log on disk MUST fail closed
    let tampered_path = dir.join("tampered.jsonl");
    fs::write(&tampered_path, &dup_key).unwrap();
    assert!(PersistentAuditLog::open_verified(&tampered_path, &srv_id.public).is_err());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn sec_motedir1_conflicts_depth_truncation_and_clean_failure() {
    let dir = unique_tmp_dir("motedir1_sec");

    // 1. Cross-platform pack_dir_archive + unpack_dir_archive round-trip
    let src = dir.join("src");
    fs::create_dir_all(src.join("a/b")).unwrap();
    fs::write(src.join("a/b/ok.txt"), b"clean-roundtrip").unwrap();
    let packed = pack_dir_archive(&src).expect("pack valid dir");
    let unpacked = dir.join("unpacked");
    let cnt = unpack_dir_archive(&packed, &unpacked).expect("unpack valid dir");
    assert!(cnt >= 3);
    assert_eq!(fs::read(unpacked.join("a/b/ok.txt")).unwrap(), b"clean-roundtrip");

    // 2. Depth > 64 rejected by validator and unpacker
    let deep = vec!["d"; 65].join("/");
    assert!(validate_archive_rel_path(&deep).is_err());
    assert!(validate_archive_rel_path("sub/C:evil.txt").is_err());

    let push_dir = |out: &mut Vec<u8>, p: &str| {
        out.push(1);
        out.extend_from_slice(&(p.len() as u16).to_le_bytes());
        out.extend_from_slice(p.as_bytes());
        out.extend_from_slice(&0o755u32.to_le_bytes());
    };
    let push_file = |out: &mut Vec<u8>, p: &str, data: &[u8]| {
        out.push(2);
        out.extend_from_slice(&(p.len() as u16).to_le_bytes());
        out.extend_from_slice(p.as_bytes());
        out.extend_from_slice(&0o644u32.to_le_bytes());
        out.extend_from_slice(&(data.len() as u64).to_le_bytes());
        out.extend_from_slice(data);
    };

    // 3. File then Dir with same name MUST be rejected BEFORE creating dst_dir
    let mut dup_conflict = ARCHIVE_MAGIC.to_vec();
    push_file(&mut dup_conflict, "same", b"abc");
    push_dir(&mut dup_conflict, "same");
    dup_conflict.push(0);
    let dst1 = dir.join("dst_conflict_1");
    assert!(unpack_dir_archive(&dup_conflict, &dst1).is_err());
    assert!(!dst1.exists(), "invalid archive must not create dst_dir");

    // 4. File as ancestor of child file MUST be rejected BEFORE creating dst_dir
    let mut anc_conflict = ARCHIVE_MAGIC.to_vec();
    push_file(&mut anc_conflict, "node", b"abc");
    push_file(&mut anc_conflict, "node/child.txt", b"def");
    anc_conflict.push(0);
    let dst2 = dir.join("dst_conflict_2");
    assert!(unpack_dir_archive(&anc_conflict, &dst2).is_err());
    assert!(!dst2.exists(), "ancestor conflict archive must not create dst_dir");

    // 5. Duplicate file paths rejected
    let mut dup_files = ARCHIVE_MAGIC.to_vec();
    push_file(&mut dup_files, "dup.txt", b"1");
    push_file(&mut dup_files, "dup.txt", b"2");
    dup_files.push(0);
    let dst3 = dir.join("dst_conflict_3");
    assert!(unpack_dir_archive(&dup_files, &dst3).is_err());
    assert!(!dst3.exists());

    // 6. Huge u64 dlen (4 GiB truncation trap on 32-bit & u64::MAX overflow trap) rejected
    for huge_len in [1u64 << 32, u64::MAX] {
        let mut huge = ARCHIVE_MAGIC.to_vec();
        huge.push(2);
        huge.extend_from_slice(&3u16.to_le_bytes());
        huge.extend_from_slice(b"big");
        huge.extend_from_slice(&0o644u32.to_le_bytes());
        huge.extend_from_slice(&huge_len.to_le_bytes());
        huge.push(0);
        let dst4 = dir.join("dst_huge");
        assert!(unpack_dir_archive(&huge, &dst4).is_err());
        assert!(!dst4.exists());
    }

    // 7. Existing symlink inside dst_dir must never be followed during unpack on Unix
    #[cfg(unix)]
    {
        let victim = dir.join("victim.txt");
        fs::write(&victim, b"untouched").unwrap();
        let sym_dst = dir.join("sym_dst");
        fs::create_dir_all(&sym_dst).unwrap();
        std::os::unix::fs::symlink(&victim, sym_dst.join("a")).unwrap();
        assert!(unpack_dir_archive(&packed, &sym_dst).is_err());
        assert_eq!(fs::read(&victim).unwrap(), b"untouched");
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn sec_cert_propagation_for_local_and_remote_fwd_and_unix_0600() {
    let dir = unique_tmp_dir("fwd_cert_sec");
    let srv_id = IdentityKey::from_seed([0xD1; 32]);
    let ca_id = IdentityKey::from_seed([0xD2; 32]);
    let cli_id = IdentityKey::from_seed([0xD3; 32]);
    let cli_key_path = dir.join("cli.key");
    fs::write(&cli_key_path, hex_encode(&cli_id.seed_bytes()[..])).unwrap();

    // Cert WITH CAP_PORT_FWD and cert WITHOUT CAP_PORT_FWD (CAP_EXEC only)
    let fwd_cert = issue_cert_to_file(
        &ca_id,
        cli_id.public,
        10,
        600,
        CAP_PORT_FWD,
        "",
        &dir.join("fwd.cert"),
    )
    .unwrap()
    .encode()
    .unwrap();
    let exec_only_cert = issue_cert_to_file(
        &ca_id,
        cli_id.public,
        11,
        600,
        CAP_EXEC,
        "",
        &dir.join("exec.cert"),
    )
    .unwrap()
    .encode()
    .unwrap();

    // Daemon authorizes ONLY via CA (no direct authorized_clients!)
    let tcp_addr = free_tcp_addr();
    let stop = Arc::new(AtomicBool::new(false));
    let d_stop = stop.clone();
    let d_seed = srv_id.seed_bytes();
    let d_h = std::thread::spawn(move || {
        let _ = run_daemon_with_options(
            DaemonConfig {
                udp_bind: None,
                tcp_bind: Some(tcp_addr),
                server_id_seed: d_seed,
                authorized_clients: Vec::new(),
                trusted_cas: vec![ca_id.public],
                shell: default_shell().to_owned(),
                stop: d_stop,
            },
            DaemonOptions::default(),
        );
    });
    wait_tcp_ready(tcp_addr);

    let (echo_addr, echo_stop, echo_h) = start_echo_server();

    // 1. Local port forward (-L) with CA-issued CAP_PORT_FWD cert succeeds
    let lfwd_addr = free_tcp_addr();
    let lf_stop = stop.clone();
    let ck1 = cli_key_path.to_str().unwrap().to_owned();
    let fc1 = fwd_cert.clone();
    let lf_h = std::thread::spawn(move || {
        let _ = run_local_port_forward_with_cert(
            lfwd_addr,
            "127.0.0.1",
            echo_addr.port(),
            &tcp_addr.to_string(),
            &ck1,
            srv_id.public,
            &fc1,
            lf_stop,
        );
    });
    wait_tcp_ready(lfwd_addr);
    let mut c = TcpStream::connect(lfwd_addr).unwrap();
    c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    c.write_all(b"cert-lfwd").unwrap();
    let mut got = [0u8; 14];
    c.read_exact(&mut got).unwrap();
    assert_eq!(&got, b"ECHO:cert-lfwd");
    drop(c);

    // 2. Remote port forward (-R) with exec-only cert MUST be denied
    let rfwd_denied_addr = free_tcp_addr();
    assert!(
        run_remote_port_forward_with_cert(
            "127.0.0.1",
            rfwd_denied_addr.port(),
            "127.0.0.1",
            echo_addr.port(),
            &tcp_addr.to_string(),
            cli_key_path.to_str().unwrap(),
            srv_id.public,
            &exec_only_cert,
            stop.clone(),
        )
        .is_err(),
        "CAP_EXEC-only cert must be denied for -R"
    );

    // 3. Remote port forward (-R) with CAP_PORT_FWD cert succeeds
    let rfwd_addr = free_tcp_addr();
    let rf_stop = Arc::new(AtomicBool::new(false));
    let rf_stop_bg = rf_stop.clone();
    let ck2 = cli_key_path.to_str().unwrap().to_owned();
    let fc2 = fwd_cert.clone();
    let rf_h = std::thread::spawn(move || {
        let _ = run_remote_port_forward_with_cert(
            "127.0.0.1",
            rfwd_addr.port(),
            "127.0.0.1",
            echo_addr.port(),
            &tcp_addr.to_string(),
            &ck2,
            srv_id.public,
            &fc2,
            rf_stop_bg,
        );
    });
    let mut rc = None;
    for _ in 0..80 {
        if let Ok(s) = TcpStream::connect_timeout(&rfwd_addr, Duration::from_millis(50)) {
            rc = Some(s);
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let mut rc = rc.expect("connect to reverse-forwarded port");
    rc.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    rc.write_all(b"cert-rfwd").unwrap();
    let mut rgot = [0u8; 14];
    rc.read_exact(&mut rgot).unwrap();
    assert_eq!(&rgot, b"ECHO:cert-rfwd");
    drop(rc);
    rf_stop.store(true, Ordering::Relaxed);
    let _ = rf_h.join();

    // 4. Unix socket forward permissions (0600) & refusing to clobber an active socket
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        use std::os::unix::net::UnixListener;

        let active_sock = dir.join("active.sock");
        let _active_listener = UnixListener::bind(&active_sock).unwrap();
        let err = mote::v03_ops::run_unix_socket_forward(
            active_sock.to_str().unwrap(),
            "/tmp/nonexistent.sock",
            &tcp_addr.to_string(),
            cli_key_path.to_str().unwrap(),
            srv_id.public,
            &fwd_cert,
            stop.clone(),
        )
        .expect_err("must refuse to replace active listening Unix socket");
        assert!(err.contains("active"), "unexpected err: {err}");

        // Fresh socket must be created with exact 0600 permissions
        let fwd_sock = dir.join("mode0600.sock");
        let u_stop = Arc::new(AtomicBool::new(false));
        let u_stop_bg = u_stop.clone();
        let fs_s = fwd_sock.to_str().unwrap().to_owned();
        let ck3 = cli_key_path.to_str().unwrap().to_owned();
        let fc3 = fwd_cert.clone();
        let u_h = std::thread::spawn(move || {
            let _ = mote::v03_ops::run_unix_socket_forward(
                &fs_s,
                "/tmp/remote.sock",
                &tcp_addr.to_string(),
                &ck3,
                srv_id.public,
                &fc3,
                u_stop_bg,
            );
        });
        for _ in 0..80 {
            if fwd_sock.exists() {
                break;
            }
            std::thread::sleep(Duration::from_millis(15));
        }
        let smode = fs::metadata(&fwd_sock).unwrap().permissions().mode() & 0o777;
        assert_eq!(smode, 0o600, "forwarded Unix socket must be 0600");
        u_stop.store(true, Ordering::Relaxed);
        let _ = u_h.join();
    }

    echo_stop.store(true, Ordering::Relaxed);
    let _ = echo_h.join();
    stop.store(true, Ordering::Relaxed);
    let _ = lf_h.join();
    let _ = d_h.join();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn sec_privilege_drop_rejects_root_and_raw_pty_handles_large_input() {
    // 1. Privilege drop input validation & refusing uid 0
    assert!(drop_privileges_to_user("").is_err());
    assert!(drop_privileges_to_user("bad\0user").is_err());
    #[cfg(unix)]
    {
        let err = drop_privileges_to_user("root")
            .expect_err("drop_privileges_to_user must refuse root (uid 0)");
        assert!(err.contains("root"), "unexpected err: {err}");
    }

    // 2. --raw PTY large input (> 4 KiB kernel PTY buffer) must not drop bytes and must preserve exit code
    #[cfg(unix)]
    {
        let dir = unique_tmp_dir("raw_large");
        let srv_id = IdentityKey::from_seed([0xE1; 32]);
        let cli_id = IdentityKey::from_seed([0xE2; 32]);
        let cli_key_path = dir.join("cli.key");
        fs::write(&cli_key_path, hex_encode(&cli_id.seed_bytes()[..])).unwrap();

        let tcp_addr = free_tcp_addr();
        let stop = Arc::new(AtomicBool::new(false));
        let d_stop = stop.clone();
        let d_seed = srv_id.seed_bytes();
        let d_h = std::thread::spawn(move || {
            let _ = run_daemon_with_options(
                DaemonConfig {
                    udp_bind: None,
                    tcp_bind: Some(tcp_addr),
                    server_id_seed: d_seed,
                    authorized_clients: vec![cli_id.public],
                    trusted_cas: Vec::new(),
                    shell: default_shell().to_owned(),
                    stop: d_stop,
                },
                DaemonOptions::default(),
            );
        });
        wait_tcp_ready(tcp_addr);

        // Send > 10 KiB of commands/lines (well above Linux 4096-byte canonical PTY line buffer)
        let mut script = String::new();
        script.push_str("stty -echo\n");
        for i in 0..160 {
            script.push_str(&format!("echo LINE_{i:03}_XXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX\n"));
        }
        script.push_str("exit 23\n");
        assert!(script.len() > 8192);

        let (code, out) = run_raw_pty_scripted(
            &tcp_addr.to_string(),
            cli_key_path.to_str().unwrap(),
            srv_id.public,
            &[],
            script.as_bytes(),
        )
        .expect("large raw pty script");
        let out_s = String::from_utf8_lossy(&out);
        assert_eq!(code, 23, "real exit code 23 must be preserved on EOF");
        assert!(out_s.contains("LINE_000_"), "missing first line");
        assert!(out_s.contains("LINE_159_"), "missing last line (short-write drop!)");

        stop.store(true, Ordering::Relaxed);
        let _ = d_h.join();
        let _ = fs::remove_dir_all(&dir);
    }
}
