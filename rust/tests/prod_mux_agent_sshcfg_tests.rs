//! Track 3 E4 Behavioral Tests:
//! 1. Connection Multiplexing (`ControlMaster` / `ControlPersist` / `-M` / `-S` / `-O check|exit`):
//!    - Live daemon + `-M -S <sock>` + `-O check` + 5 rapid `exec` commands (<20ms reuse, exact
//!      stdout/stderr/stdin/exit codes, zero repeat PQ handshakes) + `TCP_FWD` over mux + `-O exit`
//!      cleanup.
//!    - `ControlMaster=auto` + `ControlPersist=5` detached background master auto-spawn + reuse +
//!      `SIGHUP` active revocation killing the multiplexed session + verified `audit.jsonl`.
//!    - Fail-closed socket permission/symlink/world-writable rejection + `ControlPath` tokens.
//! 2. Constrained SSH Agent Forwarding (`-A` / `--forward-agent` / `CHAN_KIND_AGENT_FWD`):
//!    - Strict allowlist filter unit matrix + live mock local Unix `ssh-agent` + live daemon +
//!      real `mote -A` E2E proving `REQUEST_IDENTITIES (11)` and `SIGN_REQUEST (13)` succeed
//!      with verified Ed25519 signature while `ADD_IDENTITY (17)`, `REMOVE_IDENTITY (18)`,
//!      `REMOVE_ALL (19)`, `LOCK (22)`, `EXTENSION (27)` are blocked fail-closed (`SSH_AGENT_FAILURE`)
//!      and NEVER reach the local mock agent, plus RAII cleanup of remote `agent.sock` & `0700` dir.
//!    - Read-only CA cert (`CAP_READ_ONLY`) denied `CHAN_KIND_AGENT_FWD`.
//!    - `-A` through a live `ControlMaster`.
//! 3. Expanded `~/.ssh/config` Parity:
//!    - `Include` with relative/tilde `*` globbing, nested files, bounded depth (<=8), and cycle
//!      protection.
//!    - Negated multi-pattern `Host *.prod.internal !bastion.prod.internal` + first-match-wins
//!      for all scalar directives + repeatable `LocalForward`/`RemoteForward`/`DynamicForward`.
//!    - Live CLI resolution from `~/.ssh/config`, explicit CLI overrides, and fail-closed
//!      `StrictHostKeyChecking no`.

use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::{
    atomic::{AtomicBool, AtomicU64, Ordering},
    Arc,
};
use std::thread;
use std::time::{Duration, Instant};

use mote::agent_fwd::{
    filter_agent_frame, AgentFilterDecision, AgentFilterState, AgentStreamDecoder,
    MAX_AGENT_MSG_LEN, SSH2_AGENTC_ADD_IDENTITY, SSH2_AGENTC_ADD_ID_CONSTRAINED,
    SSH2_AGENTC_REMOVE_ALL_IDENTITIES, SSH2_AGENTC_REMOVE_IDENTITY,
    SSH2_AGENTC_REQUEST_IDENTITIES, SSH2_AGENTC_SIGN_REQUEST, SSH_AGENTC_ADD_SMARTCARD_KEY,
    SSH_AGENTC_EXTENSION, SSH_AGENTC_LOCK, SSH_AGENTC_UNLOCK,
};
use mote::crypto::IdentityKey;
use mote::mote2_features::{
    decode_mote2_frame, encode_mote2_frame, Mote2Frame, CHAN_KIND_AGENT_FWD, CHAN_KIND_MUX_PING,
};
use mote::mux::{
    expand_control_path, parse_control_master, parse_control_persist, ControlMasterMode,
    ControlPersist,
};
use mote::openssh_compat::{
    encode_openssh_ed25519_blob, format_openssh_ed25519_pub, lookup_ssh_config, resolve_ssh_config,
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
    let d = base.join(format!("mt3_{tag}_{}_{n}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).expect("create tmp dir");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&d, fs::Permissions::from_mode(0o700));
    }
    d
}

fn free_tcp_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .expect("bind ephemeral tcp")
        .local_addr()
        .unwrap()
        .port()
}

fn wait_tcp_ready(port: u16) {
    let dl = Instant::now() + Duration::from_secs(8);
    while Instant::now() < dl {
        if TcpStream::connect(("127.0.0.1", port)).is_ok() {
            return;
        }
        thread::sleep(Duration::from_millis(20));
    }
    panic!("daemon tcp port {port} did not become ready");
}

struct ChildGuard(Option<Child>);

impl ChildGuard {
    fn new(c: Child) -> Self {
        Self(Some(c))
    }

    #[cfg(unix)]
    fn id(&self) -> u32 {
        self.0.as_ref().expect("child present").id()
    }

    #[cfg(unix)]
    fn try_wait(&mut self) -> std::io::Result<Option<std::process::ExitStatus>> {
        self.0.as_mut().expect("child present").try_wait()
    }

    fn kill_and_wait(&mut self) {
        if let Some(mut c) = self.0.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        self.kill_and_wait();
    }
}

fn push_ssh_str(out: &mut Vec<u8>, data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(data);
}

fn build_sign_request_body(pub_key: &[u8; 32], challenge: &[u8], flags: u32) -> Vec<u8> {
    let key_blob = encode_openssh_ed25519_blob(pub_key);
    let mut body = Vec::new();
    body.push(SSH2_AGENTC_SIGN_REQUEST);
    push_ssh_str(&mut body, &key_blob);
    push_ssh_str(&mut body, challenge);
    body.extend_from_slice(&flags.to_be_bytes());
    body
}

#[cfg(unix)]
fn spawn_echo_server() -> (u16, Arc<AtomicBool>, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind echo server");
    let port = listener.local_addr().unwrap().port();
    let _ = listener.set_nonblocking(true);
    let stop = Arc::new(AtomicBool::new(false));
    let st = stop.clone();
    let h = thread::spawn(move || {
        while !st.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut conn, _)) => {
                    let st2 = st.clone();
                    thread::spawn(move || {
                        let _ = conn.set_read_timeout(Some(Duration::from_millis(100)));
                        let mut buf = [0u8; 4096];
                        while !st2.load(Ordering::Relaxed) {
                            match conn.read(&mut buf) {
                                Ok(0) => break,
                                Ok(n) => {
                                    if conn.write_all(&buf[..n]).is_err() {
                                        break;
                                    }
                                    let _ = conn.flush();
                                }
                                Err(e)
                                    if matches!(
                                        e.kind(),
                                        std::io::ErrorKind::WouldBlock
                                            | std::io::ErrorKind::TimedOut
                                            | std::io::ErrorKind::Interrupted
                                    ) => {}
                                Err(_) => break,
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
    (port, stop, h)
}

// ============================================================================
// 1. Unit Proofs: Frame Codec, ControlPath/Persist Parsers & Agent Filter Matrix
// ============================================================================

#[test]
fn mux_parsers_and_agent_allowlist_filter_matrix() {
    // Frame codec round-trip for reserved kinds 7 and 8
    for f in [
        Mote2Frame::ChanOpen {
            chan_id: 7,
            kind: CHAN_KIND_AGENT_FWD,
            target_host: "req:1".into(),
            target_port: 0,
        },
        Mote2Frame::ChanOpen {
            chan_id: 0,
            kind: CHAN_KIND_MUX_PING,
            target_host: "mux".into(),
            target_port: 1,
        },
    ] {
        let mut buf = Vec::new();
        encode_mote2_frame(&f, &mut buf);
        assert_eq!(decode_mote2_frame(&buf).expect("decode"), f);
    }

    // ControlMaster / ControlPersist / ControlPath token expansion
    assert_eq!(parse_control_master("auto").unwrap(), ControlMasterMode::Auto);
    assert_eq!(parse_control_master("YES").unwrap(), ControlMasterMode::Yes);
    assert_eq!(parse_control_master("no").unwrap(), ControlMasterMode::No);
    assert_eq!(
        parse_control_master("autoask").unwrap(),
        ControlMasterMode::AutoAsk
    );
    assert!(parse_control_master("bogus").is_err());

    assert_eq!(parse_control_persist("yes").unwrap(), ControlPersist::Yes);
    assert_eq!(parse_control_persist("no").unwrap(), ControlPersist::No);
    assert_eq!(parse_control_persist("0").unwrap(), ControlPersist::No);
    assert_eq!(
        parse_control_persist("60").unwrap(),
        ControlPersist::Seconds(60)
    );
    assert_eq!(
        parse_control_persist("60s").unwrap(),
        ControlPersist::Seconds(60)
    );
    assert_eq!(
        parse_control_persist("5m").unwrap(),
        ControlPersist::Seconds(300)
    );
    assert_eq!(
        parse_control_persist("1m30s").unwrap(),
        ControlPersist::Seconds(90)
    );
    assert!(parse_control_persist("5x").is_err());

    assert_eq!(
        expand_control_path("none", "alice", "10.0.0.1", 4443, "prod").unwrap(),
        None
    );
    assert_eq!(
        expand_control_path("NONE", "alice", "10.0.0.1", 4443, "prod").unwrap(),
        None
    );
    assert_eq!(
        expand_control_path("/tmp/cm-%r@%h:%p-%n-%%.sock", "alice", "10.0.0.1", 4443, "prod")
            .unwrap()
            .as_deref(),
        Some("/tmp/cm-alice@10.0.0.1:4443-prod-%.sock")
    );
    assert!(expand_control_path("/tmp/bad-%z.sock", "alice", "h", 4443, "a").is_err());

    // Strict fail-closed SSH agent protocol filter matrix
    let id = IdentityKey::from_seed([0x33; 32]);
    assert_eq!(
        filter_agent_frame(&[SSH2_AGENTC_REQUEST_IDENTITIES]),
        AgentFilterDecision::AllowListIdentities
    );
    // Trailing garbage on REQUEST_IDENTITIES must be denied
    assert!(matches!(
        filter_agent_frame(&[SSH2_AGENTC_REQUEST_IDENTITIES, 0x00]),
        AgentFilterDecision::Deny { .. }
    ));

    let sign_req = build_sign_request_body(&id.public, b"hello-challenge", 0);
    assert_eq!(
        filter_agent_frame(&sign_req),
        AgentFilterDecision::AllowSign { flags: 0 }
    );
    // Truncated / trailing SIGN_REQUEST denied
    assert!(matches!(
        filter_agent_frame(&sign_req[..sign_req.len() - 1]),
        AgentFilterDecision::Deny { .. }
    ));
    let mut sign_trailing = sign_req.clone();
    sign_trailing.push(0x99);
    assert!(matches!(
        filter_agent_frame(&sign_trailing),
        AgentFilterDecision::Deny { .. }
    ));

    // Sign budget enforcement
    let mut budgeted = AgentFilterState::new(Some(1));
    assert_eq!(
        budgeted.check_request(&sign_req),
        AgentFilterDecision::AllowSign { flags: 0 }
    );
    assert!(matches!(
        budgeted.check_request(&sign_req),
        AgentFilterDecision::Deny {
            opcode: SSH2_AGENTC_SIGN_REQUEST,
            ..
        }
    ));

    // Every dangerous/mutating/unknown opcode MUST be blocked
    for &bad_op in &[
        SSH2_AGENTC_ADD_IDENTITY,
        SSH2_AGENTC_REMOVE_IDENTITY,
        SSH2_AGENTC_REMOVE_ALL_IDENTITIES,
        SSH_AGENTC_ADD_SMARTCARD_KEY,
        SSH_AGENTC_LOCK,
        SSH_AGENTC_UNLOCK,
        SSH2_AGENTC_ADD_ID_CONSTRAINED,
        SSH_AGENTC_EXTENSION,
        1u8,
        7u8,
        99u8,
        255u8,
    ] {
        assert!(
            matches!(
                filter_agent_frame(&[bad_op, 0, 0, 0, 0]),
                AgentFilterDecision::Deny { opcode, .. } if opcode == bad_op
            ),
            "opcode {bad_op} MUST be blocked"
        );
    }

    // Stream decoder rejects 0-length and >256 KiB frames fail-closed
    let mut dec = AgentStreamDecoder::new();
    assert!(dec.push_and_drain(&0u32.to_be_bytes()).is_err());
    assert!(dec
        .push_and_drain(&((MAX_AGENT_MSG_LEN as u32) + 1).to_be_bytes())
        .is_err());
}

// ============================================================================
// 2. Deliverable 1 E2E: ControlMaster, ControlPersist, Rapid Exec, TCP Fwd & SIGHUP
// ============================================================================

#[cfg(unix)]
#[test]
fn control_master_mux_check_rapid_exec_persist_fwd_and_sighup_revocation_e2e() {
    use std::os::unix::fs::{symlink, PermissionsExt};
    use std::os::unix::net::UnixListener;

    let bin = env!("CARGO_BIN_EXE_mote");
    let dir = unique_tmp_dir("mux");

    let srv_seed = [0x61; 32];
    let cli_a_seed = [0x62; 32];
    let cli_b_seed = [0x63; 32];
    let srv_pub = IdentityKey::from_seed(srv_seed).public;
    let cli_a_pub = IdentityKey::from_seed(cli_a_seed).public;
    let cli_b_pub = IdentityKey::from_seed(cli_b_seed).public;
    let srv_pub_hex = hex_encode(&srv_pub);

    let host_key = dir.join("host.key");
    let cli_a_key = dir.join("cli_a.key");
    let cli_b_key = dir.join("cli_b.key");
    let auth_path = dir.join("authorized_keys");
    let audit_path = dir.join("audit.jsonl");

    fs::write(&host_key, hex_encode(&srv_seed)).unwrap();
    fs::write(&cli_a_key, hex_encode(&cli_a_seed)).unwrap();
    fs::write(&cli_b_key, hex_encode(&cli_b_seed)).unwrap();
    fs::write(
        &auth_path,
        format!(
            "{}\n{}\n",
            format_openssh_ed25519_pub(&cli_a_pub, "client_a"),
            format_openssh_ed25519_pub(&cli_b_pub, "client_b"),
        ),
    )
    .unwrap();

    let tcp_port = free_tcp_port();
    let target = format!("127.0.0.1:{tcp_port}");
    let daemon = ChildGuard::new(
        Command::new(bin)
            .args([
                "daemon",
                "--host-key",
                host_key.to_str().unwrap(),
                "--auth",
                auth_path.to_str().unwrap(),
                "--no-udp",
                "--listen-tcp",
                &target,
                "--audit-log",
                audit_path.to_str().unwrap(),
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn daemon"),
    );
    wait_tcp_ready(tcp_port);

    // --- 2a. Explicit `-M -S <sock>` master + `-O check` + 5 rapid execs + TCP_FWD + `-O exit` ---
    let cm_dir = dir.join("cm");
    let ctrl_sock = cm_dir.join("m.sock");
    let ctrl_sock_str = ctrl_sock.to_str().unwrap();

    let mut master = ChildGuard::new(
        Command::new(bin)
            .args([
                "-M",
                "-S",
                ctrl_sock_str,
                "--server-pub",
                &srv_pub_hex,
                "-i",
                cli_a_key.to_str().unwrap(),
                &target,
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn -M master"),
    );

    // Wait for master control socket readiness
    let dl = Instant::now() + Duration::from_secs(5);
    while Instant::now() < dl {
        if mote::mux::mux_check(ctrl_sock_str).is_ok() {
            break;
        }
        thread::sleep(Duration::from_millis(15));
    }

    // Verify 0700 parent dir & 0600 socket permissions
    let cm_dir_mode = fs::symlink_metadata(&cm_dir).unwrap().permissions().mode() & 0o777;
    assert_eq!(cm_dir_mode, 0o700, "ControlPath parent dir must be mode 0700");
    let sock_mode = fs::symlink_metadata(&ctrl_sock).unwrap().permissions().mode() & 0o777;
    assert_eq!(sock_mode, 0o600, "ControlPath socket must be mode 0600");

    // Verify `-O check` succeeds via CLI
    let chk = Command::new(bin)
        .args(["-O", "check", "-S", ctrl_sock_str, &target])
        .output()
        .expect("mote -O check");
    assert!(
        chk.status.success(),
        "-O check must succeed: {}",
        String::from_utf8_lossy(&chk.stderr)
    );
    let chk_out = String::from_utf8_lossy(&chk.stdout);
    assert!(
        chk_out.contains("Master running (pid="),
        "unexpected -O check output: {chk_out}"
    );

    // 5 rapid programmatic `mux_exec_streaming` calls verifying exact stdout/stderr/exit code AND <20ms reuse!
    // Warm up once, then measure 5 rapid calls.
    let mut warm_out = Vec::new();
    let mut warm_err = Vec::new();
    let wrc = mote::mux::mux_exec_streaming::<std::io::Empty, _, _>(
        ctrl_sock_str,
        "echo WARM",
        None,
        None,
        None,
        &mut warm_out,
        &mut warm_err,
    )
    .expect("warm mux exec");
    assert_eq!(wrc, 0);
    assert_eq!(String::from_utf8_lossy(&warm_out).trim(), "WARM");

    let mut rapid_times_ms = Vec::new();
    for idx in 1..=5u32 {
        let mut out_b = Vec::new();
        let mut err_b = Vec::new();
        let t0 = Instant::now();
        let cmd = format!("printf 'OUT_{idx}'; printf 'ERR_{idx}' >&2; exit {idx}");
        let rc = mote::mux::mux_exec_streaming::<std::io::Empty, _, _>(
            ctrl_sock_str,
            &cmd,
            None,
            None,
            None,
            &mut out_b,
            &mut err_b,
        )
        .expect("rapid mux exec");
        let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
        rapid_times_ms.push(elapsed_ms);
        assert_eq!(rc, idx as u8);
        assert_eq!(String::from_utf8_lossy(&out_b), format!("OUT_{idx}"));
        assert_eq!(String::from_utf8_lossy(&err_b), format!("ERR_{idx}"));
    }
    let avg_ms = rapid_times_ms.iter().sum::<f64>() / rapid_times_ms.len() as f64;
    assert!(
        avg_ms < 20.0,
        "expected sub-20ms per-command mux reuse, got avg={avg_ms:.2}ms ({rapid_times_ms:?})"
    );

    // Also run 5 rapid CLI `mote -S <sock>` commands (with stdin piping + zero extra flags!)
    for idx in 1..=5u32 {
        let mut child = Command::new(bin)
            .args(["-S", ctrl_sock_str, &target, "--", "cat; exit 0"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn mux cli exec");
        child
            .stdin
            .take()
            .unwrap()
            .write_all(format!("CLI_MUX_{idx}\n").as_bytes())
            .unwrap();
        let out = child.wait_with_output().unwrap();
        assert!(
            out.status.success(),
            "CLI mux exec {idx} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(String::from_utf8_lossy(&out.stdout), format!("CLI_MUX_{idx}\n"));
    }

    // Verify interleaved / concurrent exec over the SAME ControlMaster (fast overtakes slow!)
    let slow_sock = ctrl_sock_str.to_owned();
    let slow_done = Arc::new(AtomicBool::new(false));
    let slow_done_c = slow_done.clone();
    let slow_h = thread::spawn(move || {
        let mut out_b = Vec::new();
        let mut err_b = Vec::new();
        let rc = mote::mux::mux_exec_streaming::<std::io::Empty, _, _>(
            &slow_sock,
            "sleep 0.25 && echo SLOW_DONE",
            None,
            None,
            None,
            &mut out_b,
            &mut err_b,
        )
        .expect("slow mux exec");
        slow_done_c.store(true, Ordering::Release);
        (rc, String::from_utf8_lossy(&out_b).trim().to_owned())
    });
    thread::sleep(Duration::from_millis(30));
    let mut fast_out = Vec::new();
    let mut fast_err = Vec::new();
    let fast_rc = mote::mux::mux_exec_streaming::<std::io::Empty, _, _>(
        ctrl_sock_str,
        "echo FAST_OVERTAKE",
        None,
        None,
        None,
        &mut fast_out,
        &mut fast_err,
    )
    .expect("fast concurrent mux exec");
    assert_eq!(fast_rc, 0);
    assert_eq!(String::from_utf8_lossy(&fast_out).trim(), "FAST_OVERTAKE");
    assert!(
        !slow_done.load(Ordering::Acquire),
        "fast exec must complete concurrently without waiting on slow exec"
    );
    let (slow_rc, slow_out) = slow_h.join().unwrap();
    assert_eq!(slow_rc, 0);
    assert_eq!(slow_out, "SLOW_DONE");

    // Verify `TCP_FWD` over the live ControlMaster
    let (echo_port, echo_stop, echo_h) = spawn_echo_server();
    let fwd_port = free_tcp_port();
    let fwd_stop = Arc::new(AtomicBool::new(false));
    let fwd_stop_c = fwd_stop.clone();
    let fwd_sock_c = ctrl_sock_str.to_owned();
    let fwd_h = thread::spawn(move || {
        let _ = mote::mux::mux_run_local_port_forward(
            &fwd_sock_c,
            std::net::SocketAddr::from(([127, 0, 0, 1], fwd_port)),
            "127.0.0.1",
            echo_port,
            fwd_stop_c,
        );
    });
    wait_tcp_ready(fwd_port);
    {
        let mut c = TcpStream::connect(("127.0.0.1", fwd_port)).expect("connect mux fwd");
        c.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        c.write_all(b"MUX_TCP_FWD_PAYLOAD_12345").unwrap();
        let mut got = [0u8; 25];
        c.read_exact(&mut got).expect("read echoed payload");
        assert_eq!(&got, b"MUX_TCP_FWD_PAYLOAD_12345");
    }
    fwd_stop.store(true, Ordering::Relaxed);
    let _ = fwd_h.join();
    echo_stop.store(true, Ordering::Relaxed);
    let _ = echo_h.join();

    // Verify `-O exit` terminates the master cleanly and removes the socket!
    let ex_out = Command::new(bin)
        .args(["-O", "exit", "-S", ctrl_sock_str, &target])
        .output()
        .expect("mote -O exit");
    assert!(
        ex_out.status.success(),
        "-O exit failed: {}",
        String::from_utf8_lossy(&ex_out.stderr)
    );
    let wait_dl = Instant::now() + Duration::from_secs(3);
    while Instant::now() < wait_dl {
        if master.try_wait().unwrap().is_some() {
            break;
        }
        thread::sleep(Duration::from_millis(15));
    }
    assert!(
        master.try_wait().unwrap().is_some(),
        "ControlMaster must exit after -O exit"
    );
    assert!(
        !ctrl_sock.exists(),
        "ControlMaster must unlink its socket on clean -O exit"
    );
    let chk_after = Command::new(bin)
        .args(["-O", "check", "-S", ctrl_sock_str, &target])
        .output()
        .expect("mote -O check after exit");
    assert!(
        !chk_after.status.success(),
        "-O check must fail after -O exit"
    );

    // --- 2b. Fail-closed socket security checks (symlink, world-writable dir, 0666 socket) ---
    let symlink_sock = dir.join("sym.sock");
    symlink(&ctrl_sock, &symlink_sock).unwrap();
    assert!(
        mote::mux::validate_control_socket_path(symlink_sock.to_str().unwrap()).is_err(),
        "symlinked ControlPath socket must fail closed"
    );
    let ww_dir = dir.join("ww");
    fs::create_dir_all(&ww_dir).unwrap();
    fs::set_permissions(&ww_dir, fs::Permissions::from_mode(0o777)).unwrap();
    let ww_sock = ww_dir.join("bad.sock");
    let _ww_l = UnixListener::bind(&ww_sock).unwrap();
    fs::set_permissions(&ww_sock, fs::Permissions::from_mode(0o600)).unwrap();
    assert!(
        mote::mux::validate_control_socket_path(ww_sock.to_str().unwrap()).is_err(),
        "world-writable ControlPath directory must fail closed"
    );
    let loose_dir = dir.join("loose");
    fs::create_dir_all(&loose_dir).unwrap();
    fs::set_permissions(&loose_dir, fs::Permissions::from_mode(0o700)).unwrap();
    let loose_sock = loose_dir.join("loose.sock");
    let _loose_l = UnixListener::bind(&loose_sock).unwrap();
    fs::set_permissions(&loose_sock, fs::Permissions::from_mode(0o666)).unwrap();
    assert!(
        mote::mux::validate_control_socket_path(loose_sock.to_str().unwrap()).is_err(),
        "0666 ControlPath socket must fail closed"
    );

    // --- 2b2. ControlPersist=1 automatic idle expiry + socket cleanup ---
    let idle_sock = dir.join("idle_cm").join("i.sock");
    let idle_sock_str = idle_sock.to_str().unwrap();
    let idle_out = Command::new(bin)
        .args([
            "-S",
            idle_sock_str,
            "-o",
            "ControlMaster=auto",
            "-o",
            "ControlPersist=1",
            "--server-pub",
            &srv_pub_hex,
            "-i",
            cli_a_key.to_str().unwrap(),
            &target,
            "--",
            "echo IDLE_PERSIST_OK",
        ])
        .output()
        .expect("ControlPersist=1 exec");
    assert!(idle_out.status.success());
    assert_eq!(String::from_utf8_lossy(&idle_out.stdout).trim(), "IDLE_PERSIST_OK");
    assert!(mote::mux::mux_check(idle_sock_str).is_ok());
    let idle_dl = Instant::now() + Duration::from_secs(4);
    while Instant::now() < idle_dl && (idle_sock.exists() || mote::mux::mux_check(idle_sock_str).is_ok()) {
        thread::sleep(Duration::from_millis(50));
    }
    assert!(
        !idle_sock.exists(),
        "ControlPersist=1 master must expire and unlink socket when idle"
    );

    // --- 2c. `ControlMaster=auto` + `ControlPersist=5` + live `SIGHUP` revocation! ---
    let auto_sock = dir.join("auto_cm").join("p.sock");
    let auto_sock_str = auto_sock.to_str().unwrap();

    let a1 = Command::new(bin)
        .args([
            "-S",
            auto_sock_str,
            "-o",
            "ControlMaster=auto",
            "-o",
            "ControlPersist=5",
            "--server-pub",
            &srv_pub_hex,
            "-i",
            cli_a_key.to_str().unwrap(),
            &target,
            "--",
            "echo AUTO_PERSIST_1",
        ])
        .output()
        .expect("auto persist 1");
    assert!(
        a1.status.success(),
        "ControlMaster=auto first exec failed: {}",
        String::from_utf8_lossy(&a1.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&a1.stdout).trim(), "AUTO_PERSIST_1");
    assert!(
        mote::mux::mux_check(auto_sock_str).is_ok(),
        "background ControlPersist master must stay alive after first exec"
    );

    // Second command reuses persisted background master seamlessly
    let a2 = Command::new(bin)
        .args(["-S", auto_sock_str, &target, "--", "echo AUTO_PERSIST_2"])
        .output()
        .expect("auto persist 2");
    assert!(a2.status.success());
    assert_eq!(String::from_utf8_lossy(&a2.stdout).trim(), "AUTO_PERSIST_2");

    // Revoke Client A via SIGHUP on the daemon (leaving only Client B authorized)!
    fs::write(
        &auth_path,
        format!("{}\n", format_openssh_ed25519_pub(&cli_b_pub, "client_b")),
    )
    .unwrap();
    let rc = unsafe { libc::kill(daemon.id() as libc::pid_t, libc::SIGHUP) };
    assert_eq!(rc, 0, "kill(SIGHUP) to daemon must succeed");

    // The multiplexed session for Client A MUST terminate and remove its control socket promptly!
    let rev_dl = Instant::now() + Duration::from_secs(3);
    while Instant::now() < rev_dl {
        if mote::mux::mux_check(auto_sock_str).is_err() && !auto_sock.exists() {
            break;
        }
        thread::sleep(Duration::from_millis(25));
    }
    assert!(
        mote::mux::mux_check(auto_sock_str).is_err(),
        "SIGHUP revocation must kill Client A's multiplexed ControlMaster"
    );
    assert!(
        !auto_sock.exists(),
        "revoked ControlMaster must clean up its socket"
    );

    // Client B still works normally (with ControlPath=none disabling mux)
    let b_ok = Command::new(bin)
        .args([
            "-o",
            "ControlPath=none",
            "--server-pub",
            &srv_pub_hex,
            "-i",
            cli_b_key.to_str().unwrap(),
            &target,
            "--",
            "echo CLIENT_B_SURVIVED",
        ])
        .output()
        .expect("client B after SIGHUP");
    assert!(b_ok.status.success());
    assert_eq!(
        String::from_utf8_lossy(&b_ok.stdout).trim(),
        "CLIENT_B_SURVIVED"
    );

    drop(daemon);
    let audit_txt = fs::read_to_string(&audit_path).expect("read audit.jsonl");
    let verified = mote::v03_ops::verify_audit_jsonl(&audit_txt, &srv_pub)
        .expect("audit.jsonl hash-chain & Ed25519 signatures must verify");
    assert!(verified >= 3);
    assert!(
        audit_txt.contains("\"event\":\"session_revoked\""),
        "audit log must record session_revoked for revoked mux session: {audit_txt}"
    );
    let _ = fs::remove_dir_all(&dir);
}

// ============================================================================
// 3. Deliverable 2 E2E: Constrained `-A` SSH Agent Forwarding + Mock Local Agent
// ============================================================================

#[cfg(unix)]
#[test]
fn constrained_agent_forwarding_allowlist_and_cleanup_e2e() {
    use std::os::unix::net::UnixListener;
    use std::sync::Mutex;

    let bin = env!("CARGO_BIN_EXE_mote");
    let dir = unique_tmp_dir("agfwd");

    let srv_seed = [0x71; 32];
    let cli_seed = [0x72; 32];
    let ca_seed = [0x73; 32];
    let agent_key_seed = [0x74; 32];
    let srv_pub = IdentityKey::from_seed(srv_seed).public;
    let cli_pub = IdentityKey::from_seed(cli_seed).public;
    let ca_id = IdentityKey::from_seed(ca_seed);
    let agent_id = IdentityKey::from_seed(agent_key_seed);
    let srv_pub_hex = hex_encode(&srv_pub);

    let host_key = dir.join("host.key");
    let cli_key = dir.join("cli.key");
    let auth_path = dir.join("authorized_keys");
    let ca_pub_path = dir.join("ca.pub");
    fs::write(&host_key, hex_encode(&srv_seed)).unwrap();
    fs::write(&cli_key, hex_encode(&cli_seed)).unwrap();
    fs::write(&auth_path, format!("{}\n", format_openssh_ed25519_pub(&cli_pub, "cli"))).unwrap();
    fs::write(
        &ca_pub_path,
        format!("{}\n", format_openssh_ed25519_pub(&ca_id.public, "ca")),
    )
    .unwrap();

    // Spin up a real mock local OpenSSH ssh-agent socket recording EVERY opcode it ever receives!
    let mock_agent_sock = dir.join("mock_agent.sock");
    let agent_listener = UnixListener::bind(&mock_agent_sock).expect("bind mock local ssh-agent");
    agent_listener.set_nonblocking(true).unwrap();
    let agent_stop = Arc::new(AtomicBool::new(false));
    let seen_opcodes: Arc<Mutex<Vec<u8>>> = Arc::new(Mutex::new(Vec::new()));
    let ag_stop_c = agent_stop.clone();
    let seen_c = seen_opcodes.clone();
    let ag_key_pub = agent_id.public;
    let ag_thread = thread::spawn(move || {
        let signer = IdentityKey::from_seed(agent_key_seed);
        while !ag_stop_c.load(Ordering::Relaxed) {
            match agent_listener.accept() {
                Ok((mut conn, _)) => {
                    let _ = conn.set_nonblocking(false);
                    let _ = conn.set_read_timeout(Some(Duration::from_secs(3)));
                    let mut len_b = [0u8; 4];
                    if conn.read_exact(&mut len_b).is_err() {
                        continue;
                    }
                    let mlen = u32::from_be_bytes(len_b) as usize;
                    let mut body = vec![0u8; mlen];
                    if conn.read_exact(&mut body).is_err() || body.is_empty() {
                        continue;
                    }
                    let op = body[0];
                    seen_c.lock().unwrap().push(op);

                    let resp_body: Vec<u8> = match op {
                        SSH2_AGENTC_REQUEST_IDENTITIES => {
                            let blob = encode_openssh_ed25519_blob(&ag_key_pub);
                            let mut r = Vec::new();
                            r.push(12u8); // SSH2_AGENT_IDENTITIES_ANSWER
                            r.extend_from_slice(&1u32.to_be_bytes());
                            push_ssh_str(&mut r, &blob);
                            push_ssh_str(&mut r, b"mock-ed25519");
                            r
                        }
                        SSH2_AGENTC_SIGN_REQUEST => {
                            // Parse [13][key_blob][data][flags]
                            let mut pos = 1usize;
                            let klen =
                                u32::from_be_bytes(body[pos..pos + 4].try_into().unwrap()) as usize;
                            pos += 4 + klen;
                            let dlen =
                                u32::from_be_bytes(body[pos..pos + 4].try_into().unwrap()) as usize;
                            pos += 4;
                            let data = &body[pos..pos + dlen];
                            let sig = signer.sign(data);
                            let mut sig_blob = Vec::new();
                            push_ssh_str(&mut sig_blob, b"ssh-ed25519");
                            push_ssh_str(&mut sig_blob, &sig);
                            let mut r = Vec::new();
                            r.push(14u8); // SSH2_AGENT_SIGN_RESPONSE
                            push_ssh_str(&mut r, &sig_blob);
                            r
                        }
                        _ => vec![5u8],
                    };
                    let mut wire = Vec::with_capacity(4 + resp_body.len());
                    wire.extend_from_slice(&(resp_body.len() as u32).to_be_bytes());
                    wire.extend_from_slice(&resp_body);
                    let _ = conn.write_all(&wire);
                    let _ = conn.flush();
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });

    // Start live daemon
    let tcp_port = free_tcp_port();
    let target = format!("127.0.0.1:{tcp_port}");
    let daemon = ChildGuard::new(
        Command::new(bin)
            .args([
                "daemon",
                "--host-key",
                host_key.to_str().unwrap(),
                "--auth",
                auth_path.to_str().unwrap(),
                "--trusted-ca",
                ca_pub_path.to_str().unwrap(),
                "--no-udp",
                "--listen-tcp",
                &target,
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn daemon"),
    );
    wait_tcp_ready(tcp_port);

    // Remote Python probe script that tests allowed (11, 13) AND blocked (17, 18, 19, 22, 27) ops
    let expected_pub_hex = hex_encode(&ag_key_pub);
    let probe_script = dir.join("agent_probe.py");
    fs::write(
        &probe_script,
        r#"import os, socket, stat, struct, sys

sock_path = os.environ.get("SSH_AUTH_SOCK", "")
assert sock_path and sock_path.endswith("agent.sock"), f"bad SSH_AUTH_SOCK={sock_path!r}"
st_sock = os.lstat(sock_path)
assert stat.S_IMODE(st_sock.st_mode) == 0o600, f"sock mode={oct(st_sock.st_mode)}"
parent = os.path.dirname(sock_path)
st_dir = os.lstat(parent)
assert stat.S_IMODE(st_dir.st_mode) == 0o700, f"dir mode={oct(st_dir.st_mode)}"

def ssh_str(b: bytes) -> bytes:
    return struct.pack(">I", len(b)) + b

def roundtrip(body: bytes) -> bytes:
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(5.0)
    s.connect(sock_path)
    s.sendall(struct.pack(">I", len(body)) + body)
    hdr = b""
    while len(hdr) < 4:
        chunk = s.recv(4 - len(hdr))
        assert chunk, "EOF waiting for len"
        hdr += chunk
    rlen = struct.unpack(">I", hdr)[0]
    resp = b""
    while len(resp) < rlen:
        chunk = s.recv(rlen - len(resp))
        assert chunk, "EOF waiting for body"
        resp += chunk
    s.close()
    return resp

# 1. REQUEST_IDENTITIES (11) MUST succeed
r11 = roundtrip(bytes([11]))
assert r11[0] == 12, f"expected IDENTITIES_ANSWER(12), got {r11[0]}"
nkeys = struct.unpack(">I", r11[1:5])[0]
assert nkeys == 1, f"expected 1 key, got {nkeys}"
klen = struct.unpack(">I", r11[5:9])[0]
key_blob = r11[9:9+klen]
pub_bytes = key_blob[-32:]

# 2. SIGN_REQUEST (13) MUST succeed
challenge = b"mote-agent-fwd-challenge-2026"
r13 = roundtrip(bytes([13]) + ssh_str(key_blob) + ssh_str(challenge) + struct.pack(">I", 0))
assert r13[0] == 14, f"expected SIGN_RESPONSE(14), got {r13[0]}"
sblen = struct.unpack(">I", r13[1:5])[0]
sig_blob = r13[5:5+sblen]
sig_bytes = sig_blob[-64:]

# 3. Mutating / dangerous opcodes MUST fail-closed with SSH_AGENT_FAILURE (5)
for bad_op in (17, 18, 19, 22, 27):
    rb = roundtrip(bytes([bad_op]) + b"\x00\x00\x00\x00")
    assert rb == bytes([5]), f"opcode {bad_op} was NOT blocked with SSH_AGENT_FAILURE: got {rb!r}"

print(f"SOCK={sock_path}")
print(f"PUB={pub_bytes.hex()}")
print(f"SIG={sig_bytes.hex()}")
"#,
    )
    .unwrap();

    let cmd_str = format!("python3 {}", probe_script.display());
    let out = Command::new(bin)
        .args([
            "-A",
            "--server-pub",
            &srv_pub_hex,
            "-i",
            cli_key.to_str().unwrap(),
            &target,
            "--",
            &cmd_str,
        ])
        .env("SSH_AUTH_SOCK", &mock_agent_sock)
        .output()
        .expect("run mote -A");
    assert!(
        out.status.success(),
        "mote -A failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout_s = String::from_utf8_lossy(&out.stdout);
    let mut remote_sock_path = String::new();
    let mut got_pub = String::new();
    let mut got_sig = String::new();
    for line in stdout_s.lines() {
        if let Some(v) = line.strip_prefix("SOCK=") {
            remote_sock_path = v.to_owned();
        } else if let Some(v) = line.strip_prefix("PUB=") {
            got_pub = v.to_owned();
        } else if let Some(v) = line.strip_prefix("SIG=") {
            got_sig = v.to_owned();
        }
    }
    assert_eq!(got_pub, expected_pub_hex, "forwarded pubkey mismatch");
    assert_eq!(got_sig.len(), 128, "expected 64-byte hex Ed25519 signature");
    let mut sig64 = [0u8; 64];
    let sig_lo = mote::varint::hex_decode_32(&got_sig[..64]).unwrap();
    let sig_hi = mote::varint::hex_decode_32(&got_sig[64..]).unwrap();
    sig64[..32].copy_from_slice(&sig_lo);
    sig64[32..].copy_from_slice(&sig_hi);
    let vk = ed25519_dalek::VerifyingKey::from_bytes(&ag_key_pub).expect("valid ed25519 pubkey");
    let ed_sig = ed25519_dalek::Signature::from_bytes(&sig64);
    assert!(
        vk.verify_strict(b"mote-agent-fwd-challenge-2026", &ed_sig).is_ok(),
        "forwarded Ed25519 signature MUST verify cryptographically!"
    );

    // Crucial security proof: mock local ssh-agent ONLY ever saw [11, 13]; ZERO mutating opcodes!
    {
        let ops = seen_opcodes.lock().unwrap().clone();
        assert_eq!(
            ops,
            vec![SSH2_AGENTC_REQUEST_IDENTITIES, SSH2_AGENTC_SIGN_REQUEST],
            "blocked opcodes must NEVER reach local SSH_AUTH_SOCK! saw: {ops:?}"
        );
    }

    // Crucial RAII cleanup proof: remote agent.sock AND its 0700 parent dir must be deleted!
    let r_sock = PathBuf::from(&remote_sock_path);
    let r_dir = r_sock.parent().unwrap().to_path_buf();
    let clean_dl = Instant::now() + Duration::from_secs(2);
    while Instant::now() < clean_dl && (r_sock.exists() || r_dir.exists()) {
        thread::sleep(Duration::from_millis(20));
    }
    assert!(!r_sock.exists(), "remote agent.sock must be cleaned up on exit");
    assert!(
        !r_dir.exists(),
        "remote 0700 agent temp dir must be cleaned up on exit"
    );

    // Also verify read-only CA cert (`CAP_READ_ONLY`) is DENIED `CHAN_KIND_AGENT_FWD`!
    let ro_cert = mote::mote2_crypto::MoteCert::issue(
        &ca_id,
        cli_pub,
        99,
        0,
        u64::MAX / 2,
        mote::mote2_crypto::CAP_READ_ONLY,
        "",
    )
    .unwrap()
    .encode()
    .unwrap();
    let ro_stop = Arc::new(AtomicBool::new(false));
    let ro_res = mote::agent_fwd::run_agent_forward_channel(
        &target,
        cli_key.to_str().unwrap(),
        srv_pub,
        &ro_cert,
        mock_agent_sock.to_str().unwrap(),
        None,
        ro_stop,
    );
    assert!(
        ro_res.is_err(),
        "read-only cert MUST be denied CHAN_KIND_AGENT_FWD"
    );

    // Also verify `-A` works seamlessly over a live ControlMaster (`-S <sock>`)!
    seen_opcodes.lock().unwrap().clear();
    let mux_sock = dir.join("ag_mux").join("c.sock");
    let mux_sock_str = mux_sock.to_str().unwrap();
    let mux_out = Command::new(bin)
        .args([
            "-A",
            "-S",
            mux_sock_str,
            "-o",
            "ControlMaster=auto",
            "-o",
            "ControlPersist=10",
            "--server-pub",
            &srv_pub_hex,
            "-i",
            cli_key.to_str().unwrap(),
            &target,
            "--",
            &cmd_str,
        ])
        .env("SSH_AUTH_SOCK", &mock_agent_sock)
        .output()
        .expect("run mote -A over ControlMaster");
    assert!(
        mux_out.status.success(),
        "mote -A over ControlMaster failed: {}",
        String::from_utf8_lossy(&mux_out.stderr)
    );
    assert_eq!(
        *seen_opcodes.lock().unwrap(),
        vec![SSH2_AGENTC_REQUEST_IDENTITIES, SSH2_AGENTC_SIGN_REQUEST]
    );
    let _ = mote::mux::mux_exit(mux_sock_str);

    // Verify `--agent-max-signs 1` allows the 1st sign and blocks a 2nd sign without touching local agent!
    seen_opcodes.lock().unwrap().clear();
    let budget_script = dir.join("budget_probe.py");
    fs::write(
        &budget_script,
        r#"import os, socket, struct
sock_path = os.environ["SSH_AUTH_SOCK"]
def ssh_str(b: bytes) -> bytes:
    return struct.pack(">I", len(b)) + b
def rt(body: bytes) -> bytes:
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(5.0)
    s.connect(sock_path)
    s.sendall(struct.pack(">I", len(body)) + body)
    hdr = s.recv(4)
    rlen = struct.unpack(">I", hdr)[0]
    resp = b""
    while len(resp) < rlen:
        resp += s.recv(rlen - len(resp))
    s.close()
    return resp
r11 = rt(bytes([11]))
klen = struct.unpack(">I", r11[5:9])[0]
kb = r11[9:9+klen]
req = bytes([13]) + ssh_str(kb) + ssh_str(b"msg") + struct.pack(">I", 0)
r1 = rt(req)
assert r1[0] == 14, f"1st sign should succeed, got {r1[0]}"
r2 = rt(req)
assert r2 == bytes([5]), f"2nd sign should be blocked by --agent-max-signs 1, got {r2!r}"
print("BUDGET_OK")
"#,
    )
    .unwrap();
    let bcmd = format!("python3 {}", budget_script.display());
    let bout = Command::new(bin)
        .args([
            "-A",
            "--agent-max-signs",
            "1",
            "--server-pub",
            &srv_pub_hex,
            "-i",
            cli_key.to_str().unwrap(),
            &target,
            "--",
            &bcmd,
        ])
        .env("SSH_AUTH_SOCK", &mock_agent_sock)
        .output()
        .expect("run mote -A --agent-max-signs 1");
    assert!(
        bout.status.success(),
        "--agent-max-signs 1 failed: {}",
        String::from_utf8_lossy(&bout.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&bout.stdout).trim(), "BUDGET_OK");
    assert_eq!(
        *seen_opcodes.lock().unwrap(),
        vec![SSH2_AGENTC_REQUEST_IDENTITIES, SSH2_AGENTC_SIGN_REQUEST]
    );

    // Also verify `-A` works cleanly against a `--privsep` isolated daemon!
    drop(daemon);
    seen_opcodes.lock().unwrap().clear();
    let priv_port = free_tcp_port();
    let priv_target = format!("127.0.0.1:{priv_port}");
    let priv_daemon = ChildGuard::new(
        Command::new(bin)
            .args([
                "daemon",
                "--host-key",
                host_key.to_str().unwrap(),
                "--auth",
                auth_path.to_str().unwrap(),
                "--no-udp",
                "--listen-tcp",
                &priv_target,
                "--privsep",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn --privsep daemon"),
    );
    wait_tcp_ready(priv_port);
    let pout = Command::new(bin)
        .args([
            "-A",
            "--server-pub",
            &srv_pub_hex,
            "-i",
            cli_key.to_str().unwrap(),
            &priv_target,
            "--",
            &cmd_str,
        ])
        .env("SSH_AUTH_SOCK", &mock_agent_sock)
        .output()
        .expect("run mote -A against --privsep daemon");
    assert!(
        pout.status.success(),
        "mote -A against --privsep failed: {}",
        String::from_utf8_lossy(&pout.stderr)
    );
    assert_eq!(
        *seen_opcodes.lock().unwrap(),
        vec![SSH2_AGENTC_REQUEST_IDENTITIES, SSH2_AGENTC_SIGN_REQUEST]
    );

    agent_stop.store(true, Ordering::Relaxed);
    let _ = ag_thread.join();
    drop(priv_daemon);
    let _ = fs::remove_dir_all(&dir);
}

// ============================================================================
// 4. Deliverable 3: Expanded `~/.ssh/config` Parity (Include, Negation, Directives, CLI)
// ============================================================================

#[test]
fn expanded_ssh_config_include_negation_directives_and_cli_override_e2e() {
    let dir = unique_tmp_dir("sshcfg");
    let ssh_dir = dir.join(".ssh");
    let conf_d = ssh_dir.join("conf.d");
    let nested_d = conf_d.join("nested");
    fs::create_dir_all(&nested_d).unwrap();

    // 1. Cycle protection + depth > 8 bound + globbing + negated Host + first-match-wins
    let cyc_a = conf_d.join("00_cycle_a.conf");
    let cyc_b = conf_d.join("00_cycle_b.conf");
    fs::write(&cyc_a, "Include conf.d/00_cycle_b.conf\n").unwrap();
    fs::write(&cyc_b, "Include conf.d/00_cycle_a.conf\n").unwrap();

    // Nested depth chain d0 -> d1 -> ... -> d10 (depth > 8 must stop cleanly)
    for d in 0..=10usize {
        let p = nested_d.join(format!("d{d}.conf"));
        let body = if d < 10 {
            format!("Include conf.d/nested/d{}.conf\n", d + 1)
        } else {
            "Host depth-probe\n  User too-deep\n".to_owned()
        };
        fs::write(&p, body).unwrap();
    }

    // 10_prod.conf: negated Host + new directives
    fs::write(
        conf_d.join("10_prod.conf"),
        "\
Host *.prod.internal !bastion.prod.internal
  HostName 10.20.30.40
  User deploy
  Port 4444
  IdentityFile ~/.ssh/prod_ed25519
  ForwardAgent yes
  ControlMaster auto
  ControlPath ~/.mote/cm-%r@%h:%p
  ControlPersist 5m
  ConnectTimeout 12
  BatchMode yes
  StrictHostKeyChecking accept-new
  LocalForward 8080 127.0.0.1:80
  LocalForward 127.0.0.1:9090 10.0.0.5:443
  RemoteForward 18080 127.0.0.1:3000
  DynamicForward 127.0.0.1:1080
",
    )
    .unwrap();

    // 20_fallback.conf: later Host * must NOT overwrite earlier first-match-wins scalars
    fs::write(
        conf_d.join("20_fallback.conf"),
        "\
Host *
  User fallback_user
  Port 4555
  ForwardAgent no
  ControlMaster no
  ControlPath none
  ControlPersist no
  ConnectTimeout 99
  BatchMode no
  StrictHostKeyChecking yes
  LocalForward 7070 127.0.0.1:70
",
    )
    .unwrap();

    let root_cfg = ssh_dir.join("config");
    fs::write(
        &root_cfg,
        "\
Include conf.d/*.conf
Include conf.d/nested/d0.conf

Host bastion.prod.internal
  HostName 198.51.100.1
  User secops
  StrictHostKeyChecking no
",
    )
    .unwrap();

    // Match `app.prod.internal` -> hits 10_prod.conf first, first-match-wins on all scalars,
    // repeatable forwards accumulated from both 10_prod.conf and 20_fallback.conf!
    let app = lookup_ssh_config(&root_cfg, "app.prod.internal");
    assert_eq!(app.hostname, "10.20.30.40");
    assert_eq!(app.user, "deploy");
    assert_eq!(app.port, 4444);
    assert_eq!(app.identity_file, "~/.ssh/prod_ed25519");
    assert_eq!(app.forward_agent, Some(true));
    assert_eq!(app.control_master.as_deref(), Some("auto"));
    assert_eq!(app.control_path.as_deref(), Some("~/.mote/cm-%r@%h:%p"));
    assert_eq!(app.control_persist.as_deref(), Some("5m"));
    assert_eq!(app.connect_timeout, Some(12));
    assert_eq!(app.batch_mode, Some(true));
    assert_eq!(app.strict_host_key_checking.as_deref(), Some("accept-new"));
    assert_eq!(
        app.local_forwards,
        vec![
            "8080:127.0.0.1:80".to_owned(),
            "127.0.0.1:9090:10.0.0.5:443".to_owned(),
            "7070:127.0.0.1:70".to_owned(),
        ]
    );
    assert_eq!(app.remote_forwards, vec!["18080:127.0.0.1:3000".to_owned()]);
    assert_eq!(app.dynamic_forwards, vec!["127.0.0.1:1080".to_owned()]);

    // Negated `bastion.prod.internal` skips 10_prod.conf!
    let bastion = lookup_ssh_config(&root_cfg, "bastion.prod.internal");
    assert_eq!(bastion.hostname, "198.51.100.1");
    assert_eq!(bastion.user, "fallback_user"); // matched Host * in 20_fallback.conf before bottom Host block
    assert_eq!(bastion.forward_agent, Some(false));
    assert_eq!(bastion.control_master.as_deref(), Some("no"));
    assert_eq!(bastion.control_path.as_deref(), Some("none"));

    // Depth > 8 stopped before d10.conf
    let deep = lookup_ssh_config(&root_cfg, "depth-probe");
    assert_ne!(deep.user, "too-deep", "Include depth > 8 must stop cleanly");

    // In-memory `resolve_ssh_config` still parses all new directives cleanly
    let mem = resolve_ssh_config(
        "Host web\n ForwardAgent yes\n ControlMaster auto\n ControlPath /tmp/%h.sock\n ControlPersist 30s\n ConnectTimeout 7\n BatchMode yes\n StrictHostKeyChecking no\n LocalForward 1234 127.0.0.1:5678\n RemoteForward 2345 127.0.0.1:6789\n DynamicForward 1081\n",
        "web",
    );
    assert_eq!(mem.forward_agent, Some(true));
    assert_eq!(mem.control_master.as_deref(), Some("auto"));
    assert_eq!(mem.control_path.as_deref(), Some("/tmp/%h.sock"));
    assert_eq!(mem.control_persist.as_deref(), Some("30s"));
    assert_eq!(mem.connect_timeout, Some(7));
    assert_eq!(mem.batch_mode, Some(true));
    assert_eq!(mem.strict_host_key_checking.as_deref(), Some("no"));
    assert_eq!(mem.local_forwards, vec!["1234:127.0.0.1:5678".to_owned()]);
    assert_eq!(mem.remote_forwards, vec!["2345:127.0.0.1:6789".to_owned()]);
    assert_eq!(mem.dynamic_forwards, vec!["1081".to_owned()]);

    // 2. Live CLI E2E wiring with ~/.ssh/config + Include + CLI overrides + fail-closed StrictHostKeyChecking=no
    let bin = env!("CARGO_BIN_EXE_mote");
    let srv_seed = [0x81; 32];
    let cli_seed = [0x82; 32];
    let srv_pub = IdentityKey::from_seed(srv_seed).public;
    let cli_pub = IdentityKey::from_seed(cli_seed).public;
    let srv_pub_hex = hex_encode(&srv_pub);

    let host_key = dir.join("host.key");
    let cli_key = dir.join("cli.key");
    let auth_path = dir.join("authorized_keys");
    let kh_path = ssh_dir.join("known_hosts");
    fs::write(&host_key, hex_encode(&srv_seed)).unwrap();
    fs::write(&cli_key, hex_encode(&cli_seed)).unwrap();
    fs::write(&auth_path, format!("{}\n", format_openssh_ed25519_pub(&cli_pub, "cli"))).unwrap();

    let tcp_port = free_tcp_port();
    let target = format!("127.0.0.1:{tcp_port}");
    fs::write(
        &kh_path,
        format!(
            "[127.0.0.1]:{tcp_port} {}\n",
            format_openssh_ed25519_pub(&srv_pub, "")
        ),
    )
    .unwrap();

    let daemon = ChildGuard::new(
        Command::new(bin)
            .args([
                "daemon",
                "--host-key",
                host_key.to_str().unwrap(),
                "--auth",
                auth_path.to_str().unwrap(),
                "--no-udp",
                "--listen-tcp",
                &target,
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn daemon"),
    );
    wait_tcp_ready(tcp_port);

    // Replace ~/.ssh/config for live CLI test with relative Include + tilde `~/` Include
    let live_inc = conf_d.join("live.conf");
    let tilde_inc = ssh_dir.join("tilde_inc.conf");
    fs::write(
        &live_inc,
        format!(
            "\
Host live-box
  HostName 127.0.0.1
  Port {tcp_port}
  IdentityFile {}
  BatchMode yes
  ConnectTimeout 10
  ControlPath none

Host insecure-box
  HostName 127.0.0.1
  Port {tcp_port}
  IdentityFile {}
  StrictHostKeyChecking no
",
            cli_key.display(),
            cli_key.display(),
        ),
    )
    .unwrap();
    fs::write(
        &tilde_inc,
        format!(
            "\
Host live-mux
  HostName 127.0.0.1
  User ops
  Port {tcp_port}
  IdentityFile {}
  ControlMaster auto
  ControlPath ~/.ssh/cm-%r@%h-%p-%n.sock
  ControlPersist 10
",
            cli_key.display(),
        ),
    )
    .unwrap();
    fs::write(
        &root_cfg,
        "Include conf.d/live.conf\nInclude ~/.ssh/tilde_inc.conf\n",
    )
    .unwrap();

    // `mote live-box -- echo CONFIG_E2E_OK` resolves everything from included `~/.ssh/config`!
    let ok_out = Command::new(bin)
        .args(["live-box", "--", "echo CONFIG_E2E_OK"])
        .env("HOME", &dir)
        .env_remove("MOTE_KNOWN_HOSTS")
        .env_remove("MOTE_GRANT")
        .output()
        .expect("mote live-box");
    assert!(
        ok_out.status.success(),
        "mote live-box via included ssh config failed: {}",
        String::from_utf8_lossy(&ok_out.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&ok_out.stdout).trim(), "CONFIG_E2E_OK");

    // `mote live-mux` resolves `Include ~/.ssh/tilde_inc.conf` + ControlPath token expansion + `-O check`/`-O exit`!
    #[cfg(unix)]
    {
        let m1 = Command::new(bin)
            .args(["live-mux", "--", "echo TILDE_MUX_OK"])
            .env("HOME", &dir)
            .env_remove("MOTE_KNOWN_HOSTS")
            .env_remove("MOTE_GRANT")
            .output()
            .expect("mote live-mux");
        assert!(
            m1.status.success(),
            "mote live-mux via ~/ Include failed: {}",
            String::from_utf8_lossy(&m1.stderr)
        );
        assert_eq!(String::from_utf8_lossy(&m1.stdout).trim(), "TILDE_MUX_OK");

        let expected_sock = ssh_dir.join(format!("cm-ops@127.0.0.1-{tcp_port}-live-mux.sock"));
        assert!(
            expected_sock.exists(),
            "expected token-expanded ControlPath socket at {}",
            expected_sock.display()
        );

        let chk = Command::new(bin)
            .args(["-O", "check", "live-mux"])
            .env("HOME", &dir)
            .output()
            .expect("mote -O check live-mux");
        assert!(chk.status.success());

        let ex = Command::new(bin)
            .args(["-O", "exit", "live-mux"])
            .env("HOME", &dir)
            .output()
            .expect("mote -O exit live-mux");
        assert!(ex.status.success());
        assert!(!expected_sock.exists());
    }

    // `StrictHostKeyChecking no` in `~/.ssh/config` MUST STILL FAIL CLOSED!
    let bad_out = Command::new(bin)
        .args(["insecure-box", "--", "echo SHOULD_FAIL"])
        .env("HOME", &dir)
        .env_remove("MOTE_KNOWN_HOSTS")
        .env_remove("MOTE_GRANT")
        .output()
        .expect("mote insecure-box");
    assert!(
        !bad_out.status.success(),
        "StrictHostKeyChecking no in ~/.ssh/config MUST fail closed"
    );
    assert!(
        String::from_utf8_lossy(&bad_out.stderr).contains("StrictHostKeyChecking=no is not supported"),
        "unexpected stderr: {}",
        String::from_utf8_lossy(&bad_out.stderr)
    );

    // Explicit CLI `-o StrictHostKeyChecking=yes` overrides ~/.ssh/config and succeeds!
    let override_out = Command::new(bin)
        .args([
            "-o",
            "StrictHostKeyChecking=yes",
            "--server-pub",
            &srv_pub_hex,
            "insecure-box",
            "--",
            "echo CLI_OVERRIDE_OK",
        ])
        .env("HOME", &dir)
        .env_remove("MOTE_KNOWN_HOSTS")
        .env_remove("MOTE_GRANT")
        .output()
        .expect("mote CLI override");
    assert!(
        override_out.status.success(),
        "explicit CLI flag must override ~/.ssh/config: {}",
        String::from_utf8_lossy(&override_out.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&override_out.stdout).trim(),
        "CLI_OVERRIDE_OK"
    );

    // Verify `mote --help` documents all new Track 3 flags and options
    let help_out = Command::new(bin)
        .arg("--help")
        .env("NO_COLOR", "1")
        .output()
        .expect("mote --help");
    assert!(help_out.status.success());
    let help_txt = String::from_utf8_lossy(&help_out.stdout);
    for needle in [
        "-A, --forward-agent",
        "-M",
        "-S <path|none>",
        "-O check|exit",
        "ForwardAgent",
        "ControlMaster",
        "ControlPath",
        "ControlPersist",
    ] {
        assert!(
            help_txt.contains(needle),
            "mote --help missing Track 3 documentation for '{needle}'"
        );
    }

    drop(daemon);
    let _ = fs::remove_dir_all(&dir);
}

// ============================================================================
// 5. Daemon Multiplexed TCP Session Direct Wire Proof (`CHAN_KIND_BULK_CP` + `ExecReq` + `PING`)
// ============================================================================

#[test]
fn daemon_mux_session_bulk_cp_upload_download_and_exec_single_handshake_e2e() {
    use mote::daemon::{CP_MODE_DOWNLOAD, CP_MODE_UPLOAD};
    use mote::dict::DictCodec;
    use mote::mote2_crypto::{
        ClientHandshakeV2, HandshakeReassembler, SealV2Flags, CAP_ALL_INTERACTIVE,
        HS2_MSG_SERVER_HELLO, PKT_V2_HANDSHAKE_FRAG,
    };
    use mote::mote2_features::{
        encode_tcp_frame, TcpFrameBuffer, CHAN_KIND_BULK_CP, STREAM_STDIN, STREAM_STDOUT,
    };
    use sha2::{Digest, Sha256};

    let bin = env!("CARGO_BIN_EXE_mote");
    let dir = unique_tmp_dir("muxcp");
    let srv_seed = [0x91; 32];
    let cli_seed = [0x92; 32];
    let srv_pub = IdentityKey::from_seed(srv_seed).public;
    let cli_id = IdentityKey::from_seed(cli_seed);

    let host_key = dir.join("host.key");
    let auth_path = dir.join("authorized_keys");
    fs::write(&host_key, hex_encode(&srv_seed)).unwrap();
    fs::write(
        &auth_path,
        format!("{}\n", format_openssh_ed25519_pub(&cli_id.public, "cli")),
    )
    .unwrap();

    let tcp_port = free_tcp_port();
    let target = format!("127.0.0.1:{tcp_port}");
    let daemon = ChildGuard::new(
        Command::new(bin)
            .args([
                "daemon",
                "--host-key",
                host_key.to_str().unwrap(),
                "--auth",
                auth_path.to_str().unwrap(),
                "--no-udp",
                "--listen-tcp",
                &target,
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn daemon"),
    );
    wait_tcp_ready(tcp_port);

    // Perform ONE single PQ ML-KEM-768 + X25519 handshake to the daemon.
    let mut conn = TcpStream::connect(&target).expect("connect daemon tcp");
    conn.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    conn.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
    let (hs, ch_frags) = ClientHandshakeV2::start(
        &cli_id,
        srv_pub,
        [0x11; 32],
        [0x22; 32],
        [0x33; 32],
        [0x44; 16],
        [0u8; 16],
        CAP_ALL_INTERACTIVE,
        "mux-cp",
        &[],
    )
    .unwrap();
    for f in &ch_frags {
        conn.write_all(&encode_tcp_frame(f).unwrap()).unwrap();
    }
    let mut tb = TcpFrameBuffer::new();
    let mut reasm = HandshakeReassembler::new();
    let mut rx = [0u8; 4096];
    let sh_bytes = loop {
        let n = conn.read(&mut rx).unwrap();
        assert!(n > 0);
        let mut found = None;
        for p in tb.push_and_drain(&rx[..n]).unwrap() {
            assert_eq!(p[0], PKT_V2_HANDSHAKE_FRAG);
            if let Some((mtype, hsid, body)) = reasm.push(1, &p, 1000).unwrap() {
                if mtype == HS2_MSG_SERVER_HELLO && hsid == hs.hs_id {
                    found = Some(body);
                    break;
                }
            }
        }
        if let Some(b) = found {
            break b;
        }
    };
    let (mut keys, _, cc_frags) = hs.finish(&sh_bytes, 2000).unwrap();
    for cf in &cc_frags {
        conn.write_all(&encode_tcp_frame(cf).unwrap()).unwrap();
    }

    let mut codec = DictCodec::new();
    let mut pending: std::collections::VecDeque<Vec<u8>> = std::collections::VecDeque::new();
    let send_frame = |conn: &mut TcpStream, keys: &mut mote::mote2_crypto::SessionKeysV2, f: &Mote2Frame| {
        let mut raw = Vec::new();
        encode_mote2_frame(f, &mut raw);
        let mut pkt = Vec::new();
        keys.seal_tcp_packet_policy_into(
            SealV2Flags {
                is_server: false,
                compressed: false,
            },
            &raw,
            3000,
            &mut pkt,
        )
        .unwrap();
        conn.write_all(&encode_tcp_frame(&pkt).unwrap()).unwrap();
    };
    let mut recv_frame = |conn: &mut TcpStream, keys: &mut mote::mote2_crypto::SessionKeysV2| -> Mote2Frame {
        loop {
            if let Some(p) = pending.pop_front() {
                let mut open = Vec::new();
                let (_, _, is_comp) = keys.open_tcp_packet_into(false, &p, 4000, &mut open).unwrap();
                let plain = if is_comp {
                    let mut dec = Vec::new();
                    codec.decompress_zstd_into(&open, &mut dec).unwrap();
                    dec
                } else {
                    open
                };
                return decode_mote2_frame(&plain).unwrap();
            }
            let n = conn.read(&mut rx).unwrap();
            assert!(n > 0, "unexpected EOF on mux session");
            for p in tb.push_and_drain(&rx[..n]).unwrap() {
                pending.push_back(p);
            }
        }
    };

    // 1. Enter daemon mux mode
    send_frame(
        &mut conn,
        &mut keys,
        &Mote2Frame::ChanOpen {
            chan_id: 0,
            kind: CHAN_KIND_MUX_PING,
            target_host: "mux".into(),
            target_port: 1,
        },
    );
    assert_eq!(
        recv_frame(&mut conn, &mut keys),
        Mote2Frame::ChanData {
            chan_id: 0,
            offset: 0,
            eof: true,
            data: b"MUX1".to_vec(),
        }
    );

    // 2. Upload a 32 KiB file over `CHAN_KIND_BULK_CP` inside the mux session
    let payload: Vec<u8> = (0..32_768usize).map(|i| (i.wrapping_mul(31) & 0xFF) as u8).collect();
    let expected_sha: [u8; 32] = Sha256::digest(&payload).into();
    let remote_file = dir.join("mux_uploaded.bin");
    send_frame(
        &mut conn,
        &mut keys,
        &Mote2Frame::ChanOpen {
            chan_id: 10,
            kind: CHAN_KIND_BULK_CP,
            target_host: remote_file.to_str().unwrap().to_owned(),
            target_port: CP_MODE_UPLOAD,
        },
    );
    let mut off = 0usize;
    while off < payload.len() {
        let take = (payload.len() - off).min(12_000);
        send_frame(
            &mut conn,
            &mut keys,
            &Mote2Frame::ChanData {
                chan_id: 10,
                offset: off as u64,
                eof: false,
                data: payload[off..off + take].to_vec(),
            },
        );
        off += take;
    }
    send_frame(
        &mut conn,
        &mut keys,
        &Mote2Frame::ChanData {
            chan_id: 10,
            offset: payload.len() as u64,
            eof: true,
            data: Vec::new(),
        },
    );
    assert_eq!(
        recv_frame(&mut conn, &mut keys),
        Mote2Frame::ChanData {
            chan_id: 10,
            offset: payload.len() as u64,
            eof: true,
            data: expected_sha.to_vec(),
        }
    );
    assert_eq!(fs::read(&remote_file).unwrap(), payload);

    // 3. Download the same file back over `CHAN_KIND_BULK_CP` on the SAME PQ session
    send_frame(
        &mut conn,
        &mut keys,
        &Mote2Frame::ChanOpen {
            chan_id: 11,
            kind: CHAN_KIND_BULK_CP,
            target_host: remote_file.to_str().unwrap().to_owned(),
            target_port: CP_MODE_DOWNLOAD,
        },
    );
    let mut dl = Vec::new();
    let dl_sha = loop {
        match recv_frame(&mut conn, &mut keys) {
            Mote2Frame::ChanData {
                chan_id: 11,
                eof: false,
                data,
                ..
            } => dl.extend_from_slice(&data),
            Mote2Frame::ChanData {
                chan_id: 11,
                eof: true,
                data,
                ..
            } => break data,
            other => panic!("unexpected bulk cp download frame: {other:?}"),
        }
    };
    assert_eq!(dl, payload);
    assert_eq!(dl_sha, expected_sha.to_vec());

    // 4. Keepalive ping + ExecReq on the SAME PQ session (zero repeat handshakes!)
    send_frame(
        &mut conn,
        &mut keys,
        &Mote2Frame::ChanOpen {
            chan_id: 12,
            kind: CHAN_KIND_MUX_PING,
            target_host: "ping".into(),
            target_port: 0,
        },
    );
    assert_eq!(
        recv_frame(&mut conn, &mut keys),
        Mote2Frame::ChanData {
            chan_id: 12,
            offset: 0,
            eof: true,
            data: b"MUX1".to_vec(),
        }
    );

    send_frame(
        &mut conn,
        &mut keys,
        &Mote2Frame::ExecReq {
            req_id: 55,
            command: "echo SINGLE_PQ_MUX_DONE".into(),
        },
    );
    send_frame(
        &mut conn,
        &mut keys,
        &Mote2Frame::ExecData {
            req_id: 55,
            stream: STREAM_STDIN,
            eof: true,
            data: Vec::new(),
        },
    );
    let mut out = Vec::new();
    let exit_code = loop {
        match recv_frame(&mut conn, &mut keys) {
            Mote2Frame::ExecData {
                req_id: 55,
                stream: STREAM_STDOUT,
                data,
                ..
            } => out.extend_from_slice(&data),
            Mote2Frame::ExecData { req_id: 55, .. } => {}
            Mote2Frame::ExecExit {
                req_id: 55,
                exit_code,
            } => break exit_code,
            other => panic!("unexpected mux exec frame: {other:?}"),
        }
    };
    assert_eq!(exit_code, 0);
    assert_eq!(String::from_utf8_lossy(&out).trim(), "SINGLE_PQ_MUX_DONE");

    send_frame(&mut conn, &mut keys, &Mote2Frame::ChanClose { chan_id: 0, code: 0 });
    drop(conn);
    drop(daemon);
    let _ = fs::remove_dir_all(&dir);
}
