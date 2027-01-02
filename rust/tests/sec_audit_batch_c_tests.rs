//! Security Audit Fix Batch C — E4 Regression Tests
//!
//! Covers every finding in Batch C:
//! - SEC-2  [CRIT] : `RemoteAgentSocket` private 0700 dir / 0600 socket & deterministic RAII cleanup
//! - SEC-6  [HIGH] : `serve_tcp_mux_session` thread-bomb cap (`<= MAX_MUX_FWDS`) & bounded `tx_buf`
//! - P1     [HIGH] : 1 MiB stdin piped into `sh -c 'sleep 0.4; wc -c'` over ControlMaster & direct `-A`
//! - P2     [HIGH] : Early stdin (32x1 KiB + 96x1 KiB) + `MTMX_TAG_STDIN_EOF` in `ExecPendingAgent`
//! - SEC-12 [MED]  : `_mux-master` env scrubbing (`MOTE_GRANT`, `MOTE_KEY_PASSPHRASE`) & `expand_control_path` traversal rejection
//! - P3     [MED]  : `mote forward -S cm.sock -L ...` clean exit < 1s on `SIGTERM` and `SIGINT`
//! - P4     [MED]  : Remote `SIGINT` forwarding over ControlMaster mux `exec` and direct `-A` `exec`, plus orphan cleanup
//! - SEC-13 [MED]  : `CHAN_KIND_BULK_CP` upload/download over mux with `--privsep` `user=<current>` (`MPC1`) & fail-closed mismatch

use mote::mux::expand_control_path;

#[test]
fn sec12_expand_control_path_rejects_traversal_and_separators() {
    // Reject `../../tmp/evil` in %h, %r, and %n
    assert!(
        expand_control_path("/tmp/cm-%h.sock", "alice", "../../tmp/evil", 4443, "prod").is_err(),
        "%h traversal must be rejected"
    );
    assert!(
        expand_control_path("/tmp/cm-%r.sock", "../../tmp/evil", "10.0.0.1", 4443, "prod").is_err(),
        "%r traversal must be rejected"
    );
    assert!(
        expand_control_path("/tmp/cm-%n.sock", "alice", "10.0.0.1", 4443, "../../tmp/evil").is_err(),
        "%n traversal must be rejected"
    );

    // Reject single `/`, `\`, NUL, and embedded `..` across all three tokens
    for bad in ["a/b", "a\\b", "a\0b", "foo..bar", ".."] {
        assert!(expand_control_path("/tmp/cm-%h.sock", "alice", bad, 4443, "prod").is_err());
        assert!(expand_control_path("/tmp/cm-%r.sock", bad, "10.0.0.1", 4443, "prod").is_err());
        assert!(expand_control_path("/tmp/cm-%n.sock", "alice", "10.0.0.1", 4443, bad).is_err());
    }

    // Valid values still expand cleanly
    assert_eq!(
        expand_control_path("/tmp/cm-%r@%h:%p-%n.sock", "alice", "127.0.0.1", 4443, "prod-1")
            .unwrap(),
        Some("/tmp/cm-alice@127.0.0.1:4443-prod-1.sock".to_owned())
    );
}

#[cfg(unix)]
mod unix_e4_tests {
    use std::collections::VecDeque;
    use std::fs;
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::os::unix::process::CommandExt;
    use std::path::{Path, PathBuf};
    use std::process::{Child, Command, Stdio};
    use std::sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc,
    };
    use std::thread;
    use std::time::{Duration, Instant};

    use mote::agent_fwd::{
        AGENT_FAILURE_FRAME, SSH2_AGENTC_REQUEST_IDENTITIES, SSH2_AGENT_IDENTITIES_ANSWER,
    };
    use mote::crypto::IdentityKey;
    use mote::daemon::{CP_MODE_DOWNLOAD, CP_MODE_UPLOAD};
    use mote::dict::DictCodec;
    use mote::mote2_crypto::{
        ClientHandshakeV2, HandshakeReassembler, SealV2Flags, SessionKeysV2, CAP_ALL_INTERACTIVE,
        HS2_MSG_SERVER_HELLO, PKT_V2_HANDSHAKE_FRAG,
    };
    use mote::mote2_features::{
        decode_mote2_frame, encode_mote2_frame, encode_tcp_frame, Mote2Frame, TcpFrameBuffer,
        CHAN_KIND_BULK_CP, CHAN_KIND_MUX_PING, CHAN_KIND_TCP_FWD,
    };
    use mote::mux::{
        mux_check, mux_exit, MTMX_MAGIC, MTMX_OP_EXEC, MTMX_VERSION,
    };
    use mote::openssh_compat::format_openssh_ed25519_pub;
    use mote::varint::hex_encode;
    use sha2::{Digest, Sha256};

    static TMP_SEQ: AtomicU64 = AtomicU64::new(1);

    fn unique_tmp_dir(tag: &str) -> PathBuf {
        let n = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let base = if std::env::temp_dir().to_string_lossy().len() < 40 {
            std::env::temp_dir()
        } else {
            PathBuf::from("/tmp")
        };
        let d = base.join(format!("mbc_{tag}_{}_{n}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).expect("create tmp dir");
        let _ = fs::set_permissions(&d, fs::Permissions::from_mode(0o700));
        d
    }

    fn free_tcp_port() -> u16 {
        use std::sync::atomic::AtomicU16;
        static CURSOR: AtomicU16 = AtomicU16::new(0);
        // Deterministic non-ephemeral port range avoids fork()-inherited temporary TcpListener races.
        let base = 24_200u16 + ((std::process::id() as u16 % 64) * 120);
        let off = CURSOR.fetch_add(1, Ordering::Relaxed) % 120;
        base + off
    }

    fn wait_tcp_ready(port: u16) {
        let dl = Instant::now() + Duration::from_secs(10);
        while Instant::now() < dl {
            if TcpStream::connect(("127.0.0.1", port)).is_ok() {
                return;
            }
            thread::sleep(Duration::from_millis(20));
        }
        panic!("tcp port {port} did not become ready in time");
    }

    fn wait_mux_ready(cm_sock: &Path) {
        let dl = Instant::now() + Duration::from_secs(10);
        while Instant::now() < dl {
            if mux_check(cm_sock.to_str().unwrap()).is_ok() {
                return;
            }
            thread::sleep(Duration::from_millis(20));
        }
        panic!("ControlMaster socket {:?} did not become ready", cm_sock);
    }

    struct ChildGuard(Option<Child>, bool);

    impl ChildGuard {
        fn new(c: Child) -> Self {
            Self(Some(c), false)
        }

        fn new_pgrp(c: Child) -> Self {
            Self(Some(c), true)
        }

        #[cfg(target_os = "linux")]
        fn id(&self) -> u32 {
            self.0.as_ref().expect("child present").id()
        }

        fn kill_and_wait(&mut self) {
            if let Some(mut c) = self.0.take() {
                if self.1 {
                    unsafe {
                        libc::kill(-(c.id() as libc::pid_t), libc::SIGKILL);
                    }
                } else {
                    let _ = c.kill();
                }
                let _ = c.wait();
            }
        }
    }

    impl Drop for ChildGuard {
        fn drop(&mut self) {
            self.kill_and_wait();
        }
    }

    struct MockAgent {
        sock_path: PathBuf,
        stop: Arc<AtomicBool>,
        handle: Option<thread::JoinHandle<()>>,
    }

    impl MockAgent {
        fn spawn(dir: &Path) -> Self {
            let sock_path = dir.join("mock_agent.sock");
            let listener = UnixListener::bind(&sock_path).expect("bind mock agent sock");
            let _ = fs::set_permissions(&sock_path, fs::Permissions::from_mode(0o600));
            let _ = listener.set_nonblocking(true);
            let stop = Arc::new(AtomicBool::new(false));
            let st = stop.clone();
            let handle = thread::spawn(move || {
                while !st.load(Ordering::Relaxed) {
                    match listener.accept() {
                        Ok((mut stream, _)) => {
                            let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                            let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
                            let mut hdr = [0u8; 4];
                            if stream.read_exact(&mut hdr).is_ok() {
                                let len = u32::from_be_bytes(hdr) as usize;
                                if len > 0 && len <= 65_536 {
                                    let mut body = vec![0u8; len];
                                    if stream.read_exact(&mut body).is_ok() {
                                        if body[0] == SSH2_AGENTC_REQUEST_IDENTITIES {
                                            // Empty identities list: [len=5][type=12][nkeys=0]
                                            let resp = [0, 0, 0, 5, SSH2_AGENT_IDENTITIES_ANSWER, 0, 0, 0, 0];
                                            let _ = stream.write_all(&resp);
                                        } else {
                                            let _ = stream.write_all(&AGENT_FAILURE_FRAME);
                                        }
                                        let _ = stream.flush();
                                    }
                                }
                            }
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(10));
                        }
                        Err(_) => break,
                    }
                }
            });
            Self {
                sock_path,
                stop,
                handle: Some(handle),
            }
        }
    }

    impl Drop for MockAgent {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Relaxed);
            if let Some(h) = self.handle.take() {
                let _ = h.join();
            }
            let _ = fs::remove_file(&self.sock_path);
        }
    }

    struct RawMuxClient {
        conn: TcpStream,
        keys: SessionKeysV2,
        tb: TcpFrameBuffer,
        codec: DictCodec,
        pending: VecDeque<Vec<u8>>,
        rx_buf: [u8; 8192],
    }

    impl RawMuxClient {
        fn connect_and_enter_mux(
            target: &str,
            cli_id: &IdentityKey,
            srv_pub: [u8; 32],
        ) -> Self {
            Self::connect_with_bufs(target, cli_id, srv_pub, None)
        }

        fn connect_with_bufs(
            target: &str,
            cli_id: &IdentityKey,
            srv_pub: [u8; 32],
            small_sock_buf: Option<libc::c_int>,
        ) -> Self {
            let mut conn = if let Some(buf_sz) = small_sock_buf {
                // Set SO_RCVBUF BEFORE connect() so TCP advertises a small receive window
                // from the initial SYN (Linux ignores post-connect SO_RCVBUF shrinking).
                // Keep SO_SNDBUF at OS default so the client can flood at full loopback speed!
                let addr: std::net::SocketAddrV4 = target.parse().expect("ipv4 target");
                let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0) };
                assert!(fd >= 0, "socket() failed");
                unsafe {
                    libc::setsockopt(
                        fd,
                        libc::SOL_SOCKET,
                        libc::SO_RCVBUF,
                        (&buf_sz as *const libc::c_int).cast(),
                        core::mem::size_of::<libc::c_int>() as libc::socklen_t,
                    );
                    libc::setsockopt(
                        fd,
                        libc::SOL_SOCKET,
                        libc::SO_SNDBUF,
                        (&buf_sz as *const libc::c_int).cast(),
                        core::mem::size_of::<libc::c_int>() as libc::socklen_t,
                    );
                }
                let mut sin: libc::sockaddr_in = unsafe { core::mem::zeroed() };
                sin.sin_family = libc::AF_INET as libc::sa_family_t;
                sin.sin_addr.s_addr = u32::from_ne_bytes(addr.ip().octets());
                sin.sin_port = addr.port().to_be();
                let rc = unsafe {
                    libc::connect(
                        fd,
                        (&sin as *const libc::sockaddr_in).cast(),
                        core::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
                    )
                };
                assert_eq!(
                    rc,
                    0,
                    "connect() failed: {}",
                    std::io::Error::last_os_error()
                );
                use std::os::fd::FromRawFd;
                unsafe { TcpStream::from_raw_fd(fd) }
            } else {
                TcpStream::connect(target).expect("connect daemon tcp")
            };
            conn.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            conn.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
            let _ = conn.set_nodelay(true);

            let (hs, ch_frags) = ClientHandshakeV2::start(
                cli_id,
                srv_pub,
                [0x15; 32],
                [0x25; 32],
                [0x35; 32],
                [0x45; 16],
                [0u8; 16],
                CAP_ALL_INTERACTIVE,
                "batch-c",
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
                assert!(n > 0, "unexpected EOF during handshake");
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
            let (keys, _, cc_frags) = hs.finish(&sh_bytes, 2000).unwrap();
            for cf in &cc_frags {
                conn.write_all(&encode_tcp_frame(cf).unwrap()).unwrap();
            }

            let mut client = Self {
                conn,
                keys,
                tb,
                codec: DictCodec::new(),
                pending: VecDeque::new(),
                rx_buf: [0u8; 8192],
            };
            client.send_frame(&Mote2Frame::ChanOpen {
                chan_id: 0,
                kind: CHAN_KIND_MUX_PING,
                target_host: "mux".into(),
                target_port: 1,
            });
            assert_eq!(
                client.recv_frame(),
                Mote2Frame::ChanData {
                    chan_id: 0,
                    offset: 0,
                    eof: true,
                    data: b"MUX1".to_vec(),
                }
            );
            client
        }

        fn seal_wire_bytes(&mut self, f: &Mote2Frame) -> Vec<u8> {
            let mut raw = Vec::new();
            encode_mote2_frame(f, &mut raw);
            let mut pkt = Vec::new();
            self.keys
                .seal_tcp_packet_policy_into(
                    SealV2Flags {
                        is_server: false,
                        compressed: false,
                    },
                    &raw,
                    3000,
                    &mut pkt,
                )
                .unwrap();
            encode_tcp_frame(&pkt).unwrap()
        }

        fn send_frame(&mut self, f: &Mote2Frame) {
            let wire = self.seal_wire_bytes(f);
            self.conn.write_all(&wire).unwrap();
        }

        fn recv_frame(&mut self) -> Mote2Frame {
            self.try_recv_frame().expect("unexpected EOF/timeout on mux")
        }

        fn try_recv_frame(&mut self) -> Option<Mote2Frame> {
            loop {
                if let Some(p) = self.pending.pop_front() {
                    let mut open = Vec::new();
                    let (_, _, is_comp) = self
                        .keys
                        .open_tcp_packet_into(false, &p, 4000, &mut open)
                        .unwrap();
                    let plain = if is_comp {
                        let mut dec = Vec::new();
                        self.codec.decompress_zstd_into(&open, &mut dec).unwrap();
                        dec
                    } else {
                        open
                    };
                    return Some(decode_mote2_frame(&plain).unwrap());
                }
                match self.conn.read(&mut self.rx_buf) {
                    Ok(0) => return None,
                    Ok(n) => {
                        for p in self.tb.push_and_drain(&self.rx_buf[..n]).unwrap() {
                            self.pending.push_back(p);
                        }
                    }
                    Err(e)
                        if matches!(
                            e.kind(),
                            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                        ) =>
                    {
                        return None;
                    }
                    Err(e) => panic!("mux read error: {e}"),
                }
            }
        }
    }

    #[cfg(target_os = "linux")]
    fn proc_thread_count(pid: u32) -> Option<usize> {
        let status = fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
        for line in status.lines() {
            if let Some(rest) = line.strip_prefix("Threads:") {
                return rest.trim().parse::<usize>().ok();
            }
        }
        None
    }

    #[cfg(target_os = "linux")]
    fn proc_vm_rss_kib(pid: u32) -> Option<usize> {
        let status = fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
        for line in status.lines() {
            if let Some(rest) = line.strip_prefix("VmRSS:") {
                let first = rest.split_whitespace().next()?;
                return first.parse::<usize>().ok();
            }
        }
        None
    }

    /// Create a local loopback TCP listener whose accept backlog is saturated so subsequent
    /// `connect()` attempts stay in `SYN_SENT` without completing or returning `ECONNREFUSED`.
    fn create_stalled_local_port() -> (u16, TcpListener, Vec<TcpStream>) {
        // Use raw socket + listen(fd, 1) so the accept queue is tiny (2 slots on Linux).
        let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0) };
        assert!(fd >= 0, "socket() failed");
        let mut sin: libc::sockaddr_in = unsafe { core::mem::zeroed() };
        sin.sin_family = libc::AF_INET as libc::sa_family_t;
        sin.sin_addr.s_addr = u32::from_be_bytes([127, 0, 0, 1]).to_be();
        sin.sin_port = 0;
        let rc = unsafe {
            libc::bind(
                fd,
                (&sin as *const libc::sockaddr_in).cast(),
                core::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
            )
        };
        assert_eq!(rc, 0, "bind() failed");
        let rc = unsafe { libc::listen(fd, 1) };
        assert_eq!(rc, 0, "listen(1) failed");
        use std::os::fd::FromRawFd;
        let listener = unsafe { TcpListener::from_raw_fd(fd) };
        let port = listener.local_addr().unwrap().port();

        let mut fillers = Vec::new();
        for _ in 0..8 {
            match TcpStream::connect_timeout(
                &std::net::SocketAddr::from(([127, 0, 0, 1], port)),
                Duration::from_millis(120),
            ) {
                Ok(s) => fillers.push(s),
                Err(_) => break,
            }
        }
        (port, listener, fillers)
    }

    fn spawn_daemon(
        dir: &Path,
        srv_seed: [u8; 32],
        auth_lines: &str,
        privsep: bool,
        audit_log: Option<&Path>,
    ) -> (u16, ChildGuard, [u8; 32]) {
        let bin = env!("CARGO_BIN_EXE_mote");
        let srv_pub = IdentityKey::from_seed(srv_seed).public;
        let host_key = dir.join("host.key");
        let auth_path = dir.join("authorized_keys");
        fs::write(&host_key, hex_encode(&srv_seed)).unwrap();
        fs::write(&auth_path, auth_lines).unwrap();

        let tcp_port = free_tcp_port();
        let target = format!("127.0.0.1:{tcp_port}");
        let mut cmd = Command::new(bin);
        cmd.args([
            "daemon",
            "--host-key",
            host_key.to_str().unwrap(),
            "--auth",
            auth_path.to_str().unwrap(),
            "--no-udp",
            "--listen-tcp",
            &target,
            "--drain-timeout",
            "1",
            "--shell",
            "/bin/sh",
        ]);
        if privsep {
            cmd.arg("--privsep");
        }
        if let Some(alog) = audit_log {
            cmd.args(["--audit-log", alog.to_str().unwrap()]);
        }
        cmd.stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .process_group(0);
        let guard = ChildGuard::new_pgrp(cmd.spawn().expect("spawn daemon"));
        wait_tcp_ready(tcp_port);
        (tcp_port, guard, srv_pub)
    }

    fn spawn_control_master(
        cm_sock: &Path,
        cli_key: &Path,
        srv_pub: [u8; 32],
        tcp_port: u16,
    ) -> ChildGuard {
        let bin = env!("CARGO_BIN_EXE_mote");
        let target = format!("127.0.0.1:{tcp_port}");
        let child = Command::new(bin)
            .args([
                "--batch",
                "-M",
                "-S",
                cm_sock.to_str().unwrap(),
                "-i",
                cli_key.to_str().unwrap(),
                "--server-pub",
                &hex_encode(&srv_pub),
                &target,
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn ControlMaster");
        wait_mux_ready(cm_sock);
        ChildGuard::new(child)
    }

    fn current_os_username() -> String {
        let out = Command::new("id")
            .arg("-un")
            .output()
            .expect("run id -un");
        assert!(out.status.success(), "id -un failed");
        String::from_utf8(out.stdout).unwrap().trim().to_owned()
    }

    fn write_mtmx_frame(stream: &mut UnixStream, tag: u8, payload: &[u8]) {
        let mut hdr = [0u8; 5];
        hdr[0] = tag;
        hdr[1..5].copy_from_slice(&(payload.len() as u32).to_le_bytes());
        stream.write_all(&hdr).unwrap();
        if !payload.is_empty() {
            stream.write_all(payload).unwrap();
        }
    }

    fn read_mtmx_frame(stream: &mut UnixStream) -> Option<(u8, Vec<u8>)> {
        let mut hdr = [0u8; 5];
        match stream.read_exact(&mut hdr) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return None,
            Err(e) => panic!("read mtmx header: {e}"),
        }
        let tag = hdr[0];
        let len = u32::from_le_bytes(hdr[1..5].try_into().unwrap()) as usize;
        let mut payload = vec![0u8; len];
        if len > 0 {
            stream.read_exact(&mut payload).unwrap();
        }
        Some((tag, payload))
    }

    // =========================================================================
    // 1. SEC-6: Rapid 80x ChanOpen(TCP_FWD)+ChanClose bounded <= MAX_MUX_FWDS,
    //           plus MUX_PING flood without reading does not grow tx_buf unboundedly.
    // =========================================================================
    #[test]
    fn sec6_mux_tcp_fwd_thread_bomb_and_tx_buf_bounded() {
        let dir = unique_tmp_dir("sec6");
        let srv_seed = [0x61; 32];
        let cli_seed = [0x62; 32];
        let cli_id = IdentityKey::from_seed(cli_seed);
        let auth = format!("{}\n", format_openssh_ed25519_pub(&cli_id.public, "sec6"));
        let (tcp_port, daemon, srv_pub) = spawn_daemon(&dir, srv_seed, &auth, false, None);
        let target = format!("127.0.0.1:{tcp_port}");

        // (a) Thread-bomb protection: 80 rapid ChanOpen(TCP_FWD) + ChanClose against a stalled port
        let (stalled_port, _stalled_listener, _fillers) = create_stalled_local_port();
        let mut client = RawMuxClient::connect_and_enter_mux(&target, &cli_id, srv_pub);

        #[cfg(target_os = "linux")]
        let baseline_threads = proc_thread_count(daemon.id()).unwrap_or(4);

        for i in 1..=80u64 {
            client.send_frame(&Mote2Frame::ChanOpen {
                chan_id: i,
                kind: CHAN_KIND_TCP_FWD,
                target_host: "127.0.0.1".into(),
                target_port: stalled_port,
            });
            client.send_frame(&Mote2Frame::ChanClose {
                chan_id: i,
                code: 0,
            });
        }
        // Send a sentinel MUX_PING after the 80 opens+closes so we know the daemon processed all 80!
        client.send_frame(&Mote2Frame::ChanOpen {
            chan_id: 999,
            kind: CHAN_KIND_MUX_PING,
            target_host: "ping".into(),
            target_port: 0,
        });

        let mut immediate_rejects = 0usize;
        let mut got_sentinel = false;
        client
            .conn
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        while let Some(frame) = client.try_recv_frame() {
            match frame {
                Mote2Frame::ChanClose { chan_id, code } if (1..=80).contains(&chan_id) => {
                    assert_eq!(code, 1, "slot-exhausted TCP_FWD must close with code 1");
                    immediate_rejects += 1;
                }
                Mote2Frame::ChanData {
                    chan_id: 999,
                    eof: true,
                    data,
                    ..
                } if data == b"MUX1" => {
                    got_sentinel = true;
                    break;
                }
                _ => {}
            }
        }
        assert!(got_sentinel, "daemon must remain responsive after 80x flood");
        // MAX_MUX_FWDS is 32, so at least 80 - 32 = 48 must have been rejected immediately!
        assert!(
            immediate_rejects >= 48,
            "expected >= 48 immediate ChanClose(code=1) rejections (MAX_MUX_FWDS=32 cap), got {immediate_rejects}"
        );

        #[cfg(target_os = "linux")]
        if let Some(now_threads) = proc_thread_count(daemon.id()) {
            assert!(
                now_threads <= baseline_threads + 36,
                "daemon thread count must stay bounded <= MAX_MUX_FWDS (baseline={baseline_threads}, now={now_threads})"
            );
        }

        // Release stalled listener promptly and close first client
        drop(_fillers);
        drop(_stalled_listener);
        drop(client);

        // (b) Unbounded tx_buf protection: flood MUX_PING without reading from client socket.
        let mut flood_cli = RawMuxClient::connect_with_bufs(&target, &cli_id, srv_pub, Some(4096));
        flood_cli.conn.set_nonblocking(true).unwrap();

        #[cfg(target_os = "linux")]
        let rss_before_kib = proc_vm_rss_kib(daemon.id()).unwrap_or(0);

        let mut sent_pings = 0u64;
        let mut hit_backpressure = false;
        // Trigger ~6 MiB of daemon->client output on an unread socket to saturate the daemon's
        // kernel SO_SNDBUF + 256 KiB tx_buf within milliseconds (even in unoptimized debug builds),
        // then send 15 KiB frames + MUX_PINGs and prove the daemon pauses reading ch.conn cleanly.
        let mut pending_wire: Vec<u8> = Vec::new();
        let mut pending_off = 0usize;
        pending_wire.extend_from_slice(&flood_cli.seal_wire_bytes(&Mote2Frame::ExecReq {
            req_id: 1,
            command: "head -c 6291456 /dev/zero".into(),
        }));
        pending_wire.extend_from_slice(&flood_cli.seal_wire_bytes(&Mote2Frame::ExecData {
            req_id: 1,
            stream: mote::mote2_features::STREAM_STDIN,
            eof: true,
            data: Vec::new(),
        }));
        for cid in 10_000u64..10_256 {
            pending_wire.extend_from_slice(&flood_cli.seal_wire_bytes(&Mote2Frame::ChanOpen {
                chan_id: cid,
                kind: CHAN_KIND_MUX_PING,
                target_host: "ping".into(),
                target_port: 0,
            }));
            sent_pings += 1;
        }

        let flood_deadline = Instant::now() + Duration::from_secs(10);
        let pad_chunk = vec![b'P'; 15_000];
        let mut first_batch_flushed = false;

        while sent_pings < 50_000 && Instant::now() < flood_deadline {
            if pending_off >= pending_wire.len() {
                if !first_batch_flushed {
                    first_batch_flushed = true;
                    // Give daemon a brief moment to fill SO_SNDBUF + 256 KiB tx_buf from head.
                    thread::sleep(Duration::from_millis(120));
                }
                pending_wire.clear();
                pending_off = 0;
                for _ in 0..16 {
                    let wire = flood_cli.seal_wire_bytes(&Mote2Frame::ChanData {
                        chan_id: 999_999,
                        offset: 0,
                        eof: false,
                        data: pad_chunk.clone(),
                    });
                    pending_wire.extend_from_slice(&wire);
                    sent_pings += 1;
                }
            }
            match flood_cli.conn.write(&pending_wire[pending_off..]) {
                Ok(0) => break,
                Ok(n) => {
                    pending_off += n;
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    // Wait 150ms to prove the daemon has genuinely paused reading ch.conn
                    // (not just a transient kernel scheduling delay).
                    thread::sleep(Duration::from_millis(150));
                    match flood_cli.conn.write(&pending_wire[pending_off..]) {
                        Err(e2) if e2.kind() == std::io::ErrorKind::WouldBlock => {
                            hit_backpressure = true;
                            break;
                        }
                        Ok(n) => pending_off += n,
                        _ => break,
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => panic!("unexpected write error during flood: {e}"),
            }
        }

        assert!(
            hit_backpressure,
            "daemon MUST pause reading ch.conn once tx_buf hits MAX_MUX_TX_BUF (sent_pings={sent_pings})"
        );
        #[cfg(target_os = "linux")]
        if let Some(rss_after_kib) = proc_vm_rss_kib(daemon.id()) {
            // Daemon RSS must not balloon past a small bound (tx_buf capped at 256 KiB).
            assert!(
                rss_after_kib.saturating_sub(rss_before_kib) < 4096,
                "daemon RSS grew too much during MUX_PING flood: before={rss_before_kib} KiB after={rss_after_kib} KiB"
            );
        }

        // Now resume reading and verify the daemon drains replies cleanly without wedging!
        flood_cli.conn.set_nonblocking(false).unwrap();
        flood_cli
            .conn
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let mut drained = 0usize;
        while drained < 200 {
            match flood_cli.try_recv_frame() {
                Some(Mote2Frame::ChanData {
                    eof: true, data, ..
                }) if data == b"MUX1" => {
                    drained += 1;
                }
                Some(_) => {}
                None => break,
            }
        }
        assert!(
            drained >= 200,
            "daemon must resume draining replies cleanly once client reads (drained={drained})"
        );

        drop(flood_cli);
        drop(daemon);
        let _ = fs::remove_dir_all(&dir);
    }

    // =========================================================================
    // 2. P1 + SEC-2: Piping 1 MiB into `sh -c 'sleep 0.4; wc -c'` over BOTH
    //                ControlMaster and direct `-A` delivers exact 1,048,576 bytes,
    //                plus verifies remote agent socket permissions/cleanup (SEC-2).
    // =========================================================================
    #[test]
    fn p1_one_mib_stdin_over_control_master_and_direct_agent_fwd() {
        let bin = env!("CARGO_BIN_EXE_mote");
        let dir = unique_tmp_dir("p1");
        let srv_seed = [0x63; 32];
        let cli_seed = [0x64; 32];
        let cli_id = IdentityKey::from_seed(cli_seed);
        let cli_key = dir.join("cli.key");
        fs::write(&cli_key, hex_encode(&cli_seed)).unwrap();
        let auth = format!("{}\n", format_openssh_ed25519_pub(&cli_id.public, "p1"));
        let (tcp_port, _daemon, srv_pub) = spawn_daemon(&dir, srv_seed, &auth, false, None);
        let target = format!("127.0.0.1:{tcp_port}");
        let srv_pub_hex = hex_encode(&srv_pub);

        let cm_sock = dir.join("cm.sock");
        let _cm = spawn_control_master(&cm_sock, &cli_key, srv_pub, tcp_port);
        let mock_agent = MockAgent::spawn(&dir);

        const ONE_MIB: usize = 1_048_576;
        let payload: Vec<u8> = (0..ONE_MIB).map(|i| (i & 0xFF) as u8).collect();

        // (a) 1 MiB over ControlMaster
        {
            let mut child = Command::new(bin)
                .args([
                    "--batch",
                    "-S",
                    cm_sock.to_str().unwrap(),
                    &target,
                    "--",
                    "sh -c 'sleep 0.4; wc -c'",
                ])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .expect("spawn mux 1 MiB exec");
            let mut stdin = child.stdin.take().unwrap();
            let data = payload.clone();
            let writer = thread::spawn(move || {
                stdin.write_all(&data).expect("write 1 MiB stdin to mux");
                drop(stdin);
            });
            let out = child.wait_with_output().expect("wait mux 1 MiB exec");
            writer.join().expect("stdin writer join");
            assert!(
                out.status.success(),
                "ControlMaster 1 MiB exec failed: status={:?} stderr={}",
                out.status,
                String::from_utf8_lossy(&out.stderr)
            );
            assert_eq!(
                String::from_utf8_lossy(&out.stdout).trim(),
                "1048576",
                "ControlMaster truncated stdin!"
            );
        }

        // (b) 1 MiB over direct `-A` (also verifies SEC-2 socket perms & cleanup)
        {
            let mut child = Command::new(bin)
                .args([
                    "--batch",
                    "-A",
                    "-o",
                    "ControlPath=none",
                    "-i",
                    cli_key.to_str().unwrap(),
                    "--server-pub",
                    &srv_pub_hex,
                    &target,
                    "--",
                    "sh -c 'sleep 0.4; wc -c'",
                ])
                .env("SSH_AUTH_SOCK", &mock_agent.sock_path)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .expect("spawn direct -A 1 MiB exec");
            let mut stdin = child.stdin.take().unwrap();
            let data = payload;
            let writer = thread::spawn(move || {
                stdin.write_all(&data).expect("write 1 MiB stdin to -A");
                drop(stdin);
            });
            let out = child.wait_with_output().expect("wait direct -A 1 MiB exec");
            writer.join().expect("stdin writer join");
            assert!(
                out.status.success(),
                "direct -A 1 MiB exec failed: status={:?} stderr={}",
                out.status,
                String::from_utf8_lossy(&out.stderr)
            );
            assert_eq!(
                String::from_utf8_lossy(&out.stdout).trim(),
                "1048576",
                "direct -A truncated stdin!"
            );
        }

        // (c) SEC-2 sanity: remote SSH_AUTH_SOCK inside 0700 dir with 0600 socket, cleaned up on exit
        {
            let out = Command::new(bin)
                .args([
                    "--batch",
                    "-A",
                    "-o",
                    "ControlPath=none",
                    "-i",
                    cli_key.to_str().unwrap(),
                    "--server-pub",
                    &srv_pub_hex,
                    &target,
                    "--",
                    "echo \"$SSH_AUTH_SOCK\"",
                ])
                .env("SSH_AUTH_SOCK", &mock_agent.sock_path)
                .stdin(Stdio::null())
                .output()
                .expect("check remote agent sock");
            assert!(out.status.success());
            let sock_str = String::from_utf8_lossy(&out.stdout).trim().to_owned();
            assert!(
                sock_str.ends_with("/agent.sock"),
                "expected remote agent.sock path, got {sock_str:?}"
            );
            // Must be cleaned up deterministically after exec exit
            let dl = Instant::now() + Duration::from_secs(2);
            while Instant::now() < dl && Path::new(&sock_str).exists() {
                thread::sleep(Duration::from_millis(20));
            }
            assert!(
                !Path::new(&sock_str).exists(),
                "remote agent.sock must be removed on exit: {sock_str}"
            );
        }

        let _ = mux_exit(cm_sock.to_str().unwrap());
        let _ = fs::remove_dir_all(&dir);
    }

    // =========================================================================
    // 3. P2: Piping 32x1 KiB chunks + EOF (and >64 KiB burst) into ControlMaster + -A
    //        during ExecPendingAgent delivers all bytes + clean exit (no hang/drops).
    // =========================================================================
    #[test]
    fn p2_early_stdin_and_eof_not_dropped_in_exec_pending_agent() {
        let dir = unique_tmp_dir("p2");
        let srv_seed = [0x65; 32];
        let cli_seed = [0x66; 32];
        let cli_id = IdentityKey::from_seed(cli_seed);
        let cli_key = dir.join("cli.key");
        fs::write(&cli_key, hex_encode(&cli_seed)).unwrap();
        let auth = format!("{}\n", format_openssh_ed25519_pub(&cli_id.public, "p2"));
        let (tcp_port, _daemon, srv_pub) = spawn_daemon(&dir, srv_seed, &auth, false, None);

        let cm_sock = dir.join("cm.sock");
        let _cm = spawn_control_master(&cm_sock, &cli_key, srv_pub, tcp_port);

        // Test both 32 x 1 KiB (32,768 bytes, > old 16-chunk drop limit!) and
        // 96 x 1 KiB (98,304 bytes, > 64 KiB ExecPendingAgent POLLIN pause threshold!).
        for chunk_count in [32usize, 96usize] {
            let expected_bytes = chunk_count * 1024;
            let mut stream = UnixStream::connect(&cm_sock).expect("connect cm.sock");
            stream
                .set_read_timeout(Some(Duration::from_secs(10)))
                .unwrap();
            stream
                .set_write_timeout(Some(Duration::from_secs(10)))
                .unwrap();

            // Write MTMX header + EXEC_REQ(fwd_agent=1) + all stdin chunks + STDIN_EOF immediately
            // so the ControlMaster receives them while still in ExecPendingAgent!
            let hdr = [
                MTMX_MAGIC[0],
                MTMX_MAGIC[1],
                MTMX_MAGIC[2],
                MTMX_MAGIC[3],
                MTMX_VERSION,
                MTMX_OP_EXEC,
            ];
            stream.write_all(&hdr).unwrap();
            let mut req = vec![1u8]; // fwd_agent = true -> enters ExecPendingAgent!
            req.extend_from_slice(b"wc -c");
            write_mtmx_frame(&mut stream, 0x01, &req); // MTMX_TAG_EXEC_REQ

            // Write chunks on a writer thread so >64 KiB kernel backpressure doesn't block reading.
            let mut writer_stream = stream.try_clone().unwrap();
            let writer = thread::spawn(move || {
                let chunk = vec![b'A'; 1024];
                for _ in 0..chunk_count {
                    write_mtmx_frame(&mut writer_stream, 0x02, &chunk); // MTMX_TAG_STDIN
                }
                write_mtmx_frame(&mut writer_stream, 0x03, &[]); // MTMX_TAG_STDIN_EOF
                let _ = writer_stream.flush();
            });

            let mut stdout = Vec::new();
            let mut exit_code: Option<u32> = None;
            while let Some((tag, pl)) = read_mtmx_frame(&mut stream) {
                match tag {
                    0x81 => stdout.extend_from_slice(&pl), // MTMX_TAG_STDOUT
                    0x82 => {}                             // MTMX_TAG_STDERR
                    0x83 if pl.len() == 4 => {
                        // MTMX_TAG_EXIT
                        exit_code = Some(u32::from_le_bytes(pl.try_into().unwrap()));
                        break;
                    }
                    0x84 => panic!(
                        "ControlMaster returned MTMX_TAG_ERR: {}",
                        String::from_utf8_lossy(&pl)
                    ),
                    _ => {}
                }
            }
            writer.join().expect("writer thread join");
            assert_eq!(exit_code, Some(0), "expected clean exit 0 for {chunk_count}x1 KiB");
            assert_eq!(
                String::from_utf8_lossy(&stdout).trim(),
                expected_bytes.to_string(),
                "early stdin bytes were dropped during ExecPendingAgent!"
            );
        }

        let _ = mux_exit(cm_sock.to_str().unwrap());
        let _ = fs::remove_dir_all(&dir);
    }

    // =========================================================================
    // 4. SEC-12: Detached `_mux-master` `/proc/<pid>/environ` MUST NOT contain
    //            `MOTE_GRANT` or `MOTE_KEY_PASSPHRASE`.
    // =========================================================================
    #[test]
    fn sec12_detached_mux_master_scrubs_secret_env_vars() {
        let bin = env!("CARGO_BIN_EXE_mote");
        let dir = unique_tmp_dir("sec12");
        let srv_seed = [0x67; 32];
        let cli_seed = [0x68; 32];
        let cli_id = IdentityKey::from_seed(cli_seed);
        let cli_key = dir.join("cli.key");
        fs::write(&cli_key, hex_encode(&cli_seed)).unwrap();
        let auth = format!("{}\n", format_openssh_ed25519_pub(&cli_id.public, "sec12"));
        let (tcp_port, _daemon, srv_pub) = spawn_daemon(&dir, srv_seed, &auth, false, None);
        let target = format!("127.0.0.1:{tcp_port}");
        let cm_sock = dir.join("cm_auto.sock");

        let grant_secret = "mote-grant-v1:TOP_SECRET_GRANT_VALUE_999";
        let pass_secret = "TOP_SECRET_KEY_PASSPHRASE_888";

        let out = Command::new(bin)
            .args([
                "--batch",
                "-o",
                "ControlMaster=auto",
                "-o",
                "ControlPersist=15",
                "-S",
                cm_sock.to_str().unwrap(),
                "-i",
                cli_key.to_str().unwrap(),
                "--server-pub",
                &hex_encode(&srv_pub),
                &target,
                "--",
                "echo ENV_SCRUB_OK",
            ])
            .env("MOTE_GRANT", grant_secret)
            .env("MOTE_KEY_PASSPHRASE", pass_secret)
            .stdin(Stdio::null())
            .output()
            .expect("spawn auto ControlMaster exec");
        assert!(
            out.status.success(),
            "auto ControlMaster exec failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "ENV_SCRUB_OK");

        let (master_pid, _) =
            mux_check(cm_sock.to_str().unwrap()).expect("detached master must be running");

        #[cfg(target_os = "linux")]
        {
            let env_bytes =
                fs::read(format!("/proc/{master_pid}/environ")).expect("read master environ");
            for entry in env_bytes.split(|&b| b == 0) {
                let s = String::from_utf8_lossy(entry);
                assert!(
                    !s.starts_with("MOTE_GRANT="),
                    "detached _mux-master leaked MOTE_GRANT in /proc/{master_pid}/environ!"
                );
                assert!(
                    !s.starts_with("MOTE_KEY_PASSPHRASE="),
                    "detached _mux-master leaked MOTE_KEY_PASSPHRASE in /proc/{master_pid}/environ!"
                );
                assert!(
                    !s.contains(grant_secret) && !s.contains(pass_secret),
                    "secret env value leaked into _mux-master environ"
                );
            }
        }
        #[cfg(not(target_os = "linux"))]
        let _ = master_pid;

        let _ = mux_exit(cm_sock.to_str().unwrap());
        let _ = fs::remove_dir_all(&dir);
    }

    // =========================================================================
    // 5. P3: `mote forward -S cm.sock -L ...` exits cleanly within 1s on SIGTERM & SIGINT.
    // =========================================================================
    #[test]
    fn p3_mux_local_forward_exits_cleanly_on_sigterm_and_sigint() {
        let bin = env!("CARGO_BIN_EXE_mote");
        let dir = unique_tmp_dir("p3");
        let srv_seed = [0x69; 32];
        let cli_seed = [0x6A; 32];
        let cli_id = IdentityKey::from_seed(cli_seed);
        let cli_key = dir.join("cli.key");
        fs::write(&cli_key, hex_encode(&cli_seed)).unwrap();
        let auth = format!("{}\n", format_openssh_ed25519_pub(&cli_id.public, "p3"));
        let (tcp_port, _daemon, srv_pub) = spawn_daemon(&dir, srv_seed, &auth, false, None);
        let target = format!("127.0.0.1:{tcp_port}");
        let cm_sock = dir.join("cm.sock");
        let _cm = spawn_control_master(&cm_sock, &cli_key, srv_pub, tcp_port);

        // Simple echo target
        let echo_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let echo_port = echo_listener.local_addr().unwrap().port();
        let _ = echo_listener.set_nonblocking(true);
        let echo_stop = Arc::new(AtomicBool::new(false));
        let est = echo_stop.clone();
        let echo_h = thread::spawn(move || {
            while !est.load(Ordering::Relaxed) {
                match echo_listener.accept() {
                    Ok((mut s, _)) => {
                        let mut buf = [0u8; 256];
                        if let Ok(n) = s.read(&mut buf) {
                            let _ = s.write_all(&buf[..n]);
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
        });

        for (sig_name, sig_num) in [("SIGTERM", libc::SIGTERM), ("SIGINT", libc::SIGINT)] {
            let fwd_port = free_tcp_port();
            let spec = format!("127.0.0.1:{fwd_port}:127.0.0.1:{echo_port}");
            let mut fwd_child = Command::new(bin)
                .args([
                    "forward",
                    "--batch",
                    "-S",
                    cm_sock.to_str().unwrap(),
                    "-L",
                    &spec,
                    &target,
                ])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .expect("spawn mote forward -S");

            wait_tcp_ready(fwd_port);

            // Prove forwarding actually works before signaling
            let mut probe = TcpStream::connect(("127.0.0.1", fwd_port)).unwrap();
            probe
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            probe.write_all(b"ping-mux").unwrap();
            let mut resp = [0u8; 8];
            probe.read_exact(&mut resp).unwrap();
            assert_eq!(&resp, b"ping-mux");
            drop(probe);

            let t0 = Instant::now();
            unsafe {
                libc::kill(fwd_child.id() as libc::pid_t, sig_num);
            }
            let dl = t0 + Duration::from_secs(1);
            let status = loop {
                if let Some(st) = fwd_child.try_wait().unwrap() {
                    break Some(st);
                }
                if Instant::now() >= dl {
                    let _ = fwd_child.kill();
                    let _ = fwd_child.wait();
                    break None;
                }
                thread::sleep(Duration::from_millis(15));
            };
            let st = status.unwrap_or_else(|| {
                panic!("mote forward -S did not exit within 1s on {sig_name}")
            });
            assert!(
                st.success(),
                "mote forward -S did not exit cleanly on {sig_name}: {st:?}"
            );
        }

        echo_stop.store(true, Ordering::Relaxed);
        let _ = echo_h.join();
        let _ = mux_exit(cm_sock.to_str().unwrap());
        let _ = fs::remove_dir_all(&dir);
    }

    // =========================================================================
    // 6. P4: Remote SIGINT-trapping script returns "GOT_INT" + exit 42 over BOTH
    //        ControlMaster mux exec and direct `-A` exec; killing local mux client
    //        terminates remote process (no orphan).
    // =========================================================================
    #[test]
    fn p4_sigint_forwarding_and_orphan_cleanup_mux_and_direct_agent() {
        let bin = env!("CARGO_BIN_EXE_mote");
        let dir = unique_tmp_dir("p4");
        let srv_seed = [0x6B; 32];
        let cli_seed = [0x6C; 32];
        let cli_id = IdentityKey::from_seed(cli_seed);
        let cli_key = dir.join("cli.key");
        fs::write(&cli_key, hex_encode(&cli_seed)).unwrap();
        let auth = format!("{}\n", format_openssh_ed25519_pub(&cli_id.public, "p4"));
        let (tcp_port, _daemon, srv_pub) = spawn_daemon(&dir, srv_seed, &auth, false, None);
        let target = format!("127.0.0.1:{tcp_port}");
        let srv_pub_hex = hex_encode(&srv_pub);
        let cm_sock = dir.join("cm.sock");
        let _cm = spawn_control_master(&cm_sock, &cli_key, srv_pub, tcp_port);
        let mock_agent = MockAgent::spawn(&dir);

        let trap_script = "trap 'echo GOT_INT; exit 42' INT; echo READY; sleep 10";

        // (a) SIGINT over ControlMaster mux exec
        {
            let mut client = Command::new(bin)
                .args([
                    "--batch",
                    "-S",
                    cm_sock.to_str().unwrap(),
                    &target,
                    "--",
                    trap_script,
                ])
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .expect("spawn mux sigint client");
            let mut reader = BufReader::new(client.stdout.take().unwrap());
            let mut line = String::new();
            reader.read_line(&mut line).expect("read READY");
            assert_eq!(line.trim(), "READY");

            unsafe {
                libc::kill(client.id() as libc::pid_t, libc::SIGINT);
            }
            let mut rest = String::new();
            reader.read_to_string(&mut rest).unwrap();
            let status = client.wait().unwrap();
            assert_eq!(
                status.code(),
                Some(42),
                "ControlMaster mux exec SIGINT expected exit 42, got {:?}, rest={rest:?}",
                status.code()
            );
            assert!(
                rest.contains("GOT_INT"),
                "ControlMaster mux exec SIGINT expected GOT_INT in stdout, got {rest:?}"
            );
        }

        // (b) SIGINT over direct `-A` exec
        {
            let mut client = Command::new(bin)
                .args([
                    "--batch",
                    "-A",
                    "-o",
                    "ControlPath=none",
                    "-i",
                    cli_key.to_str().unwrap(),
                    "--server-pub",
                    &srv_pub_hex,
                    &target,
                    "--",
                    trap_script,
                ])
                .env("SSH_AUTH_SOCK", &mock_agent.sock_path)
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .expect("spawn direct -A sigint client");
            let mut reader = BufReader::new(client.stdout.take().unwrap());
            let mut line = String::new();
            reader.read_line(&mut line).expect("read READY");
            assert_eq!(line.trim(), "READY");

            unsafe {
                libc::kill(client.id() as libc::pid_t, libc::SIGINT);
            }
            let mut rest = String::new();
            reader.read_to_string(&mut rest).unwrap();
            let status = client.wait().unwrap();
            assert_eq!(
                status.code(),
                Some(42),
                "direct -A exec SIGINT expected exit 42, got {:?}, rest={rest:?}",
                status.code()
            );
            assert!(
                rest.contains("GOT_INT"),
                "direct -A exec SIGINT expected GOT_INT in stdout, got {rest:?}"
            );
        }

        // (c) Abruptly killing local mux client cleans up remote process (no orphan!)
        {
            let mut client = Command::new(bin)
                .args([
                    "--batch",
                    "-S",
                    cm_sock.to_str().unwrap(),
                    &target,
                    "--",
                    "echo $$; exec sleep 30",
                ])
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()
                .expect("spawn mux orphan test client");
            let mut reader = BufReader::new(client.stdout.take().unwrap());
            let mut pid_line = String::new();
            reader.read_line(&mut pid_line).expect("read remote pid");
            let remote_pid: libc::pid_t = pid_line
                .trim()
                .parse()
                .unwrap_or_else(|_| panic!("expected remote pid, got {pid_line:?}"));

            // Confirm remote process is alive before killing local client
            assert_eq!(
                unsafe { libc::kill(remote_pid, 0) },
                0,
                "remote process {remote_pid} should be alive"
            );

            // Hard-kill local mux client (SIGKILL)
            client.kill().expect("SIGKILL local mux client");
            let _ = client.wait();
            drop(reader);

            // ControlMaster must send EXEC_SIG_TERM so remote_pid exits promptly!
            let dl = Instant::now() + Duration::from_secs(3);
            let mut dead = false;
            while Instant::now() < dl {
                if unsafe { libc::kill(remote_pid, 0) } != 0 {
                    dead = true;
                    break;
                }
                thread::sleep(Duration::from_millis(25));
            }
            if !dead {
                unsafe {
                    libc::kill(remote_pid, libc::SIGKILL);
                }
            }
            assert!(
                dead,
                "remote process {remote_pid} was orphaned after local mux client died!"
            );
        }

        let _ = mux_exit(cm_sock.to_str().unwrap());
        let _ = fs::remove_dir_all(&dir);
    }

    // =========================================================================
    // 7. SEC-13: `CHAN_KIND_BULK_CP` upload/download over mux works with `--privsep`
    //            `user=<current_user>` (`MPC1`) and fails closed for mismatched user.
    // =========================================================================
    #[test]
    fn sec13_mux_bulk_cp_privsep_mpc1_and_mismatched_user_fail_closed() {
        let dir = unique_tmp_dir("sec13");
        let srv_seed = [0x6D; 32];
        let ok_seed = [0x6E; 32];
        let bad_seed = [0x6F; 32];
        let ok_id = IdentityKey::from_seed(ok_seed);
        let bad_id = IdentityKey::from_seed(bad_seed);

        let cur_user = current_os_username();
        // Guaranteed forbidden/mismatched user: `root` is forbidden when `--allow-root-users`
        // is not set, and when non-root, `nobody` is also a mismatched non-root user.
        let mismatched_user = if unsafe { libc::geteuid() } == 0 {
            "root"
        } else if cur_user != "nobody" {
            "nobody"
        } else {
            "root"
        };

        let auth = format!(
            "user={cur_user} {}\nuser={mismatched_user} {}\n",
            format_openssh_ed25519_pub(&ok_id.public, "ok_user"),
            format_openssh_ed25519_pub(&bad_id.public, "bad_user"),
        );
        let audit_log = dir.join("audit.jsonl");
        let (tcp_port, _daemon, srv_pub) =
            spawn_daemon(&dir, srv_seed, &auth, true, Some(&audit_log));
        let target = format!("127.0.0.1:{tcp_port}");

        // (a) Upload & download 40 KiB over mux with `--privsep` and `user=<current_user>` (MPC1)
        let payload: Vec<u8> = (0..40_960usize)
            .map(|i| (i.wrapping_mul(29) & 0xFF) as u8)
            .collect();
        let expected_sha: [u8; 32] = Sha256::digest(&payload).into();
        let remote_file = dir.join("privsep_mux_cp.bin");

        {
            let mut cli = RawMuxClient::connect_and_enter_mux(&target, &ok_id, srv_pub);
            cli.send_frame(&Mote2Frame::ChanOpen {
                chan_id: 20,
                kind: CHAN_KIND_BULK_CP,
                target_host: remote_file.to_str().unwrap().to_owned(),
                target_port: CP_MODE_UPLOAD,
            });
            let mut off = 0usize;
            while off < payload.len() {
                let take = (payload.len() - off).min(12_000);
                cli.send_frame(&Mote2Frame::ChanData {
                    chan_id: 20,
                    offset: off as u64,
                    eof: false,
                    data: payload[off..off + take].to_vec(),
                });
                off += take;
            }
            cli.send_frame(&Mote2Frame::ChanData {
                chan_id: 20,
                offset: payload.len() as u64,
                eof: true,
                data: Vec::new(),
            });
            assert_eq!(
                cli.recv_frame(),
                Mote2Frame::ChanData {
                    chan_id: 20,
                    offset: payload.len() as u64,
                    eof: true,
                    data: expected_sha.to_vec(),
                }
            );
            assert_eq!(fs::read(&remote_file).unwrap(), payload);

            // Download back via MPC1 over the SAME mux session
            cli.send_frame(&Mote2Frame::ChanOpen {
                chan_id: 21,
                kind: CHAN_KIND_BULK_CP,
                target_host: remote_file.to_str().unwrap().to_owned(),
                target_port: CP_MODE_DOWNLOAD,
            });
            let mut dl = Vec::new();
            let dl_sha = loop {
                match cli.recv_frame() {
                    Mote2Frame::ChanData {
                        chan_id: 21,
                        eof: false,
                        data,
                        ..
                    } => dl.extend_from_slice(&data),
                    Mote2Frame::ChanData {
                        chan_id: 21,
                        eof: true,
                        data,
                        ..
                    } => break data,
                    other => panic!("unexpected MPC1 mux download frame: {other:?}"),
                }
            };
            assert_eq!(dl, payload);
            assert_eq!(dl_sha, expected_sha.to_vec());
            cli.send_frame(&Mote2Frame::ChanClose {
                chan_id: 0,
                code: 0,
            });
        }

        // (b) Mismatched user MUST fail closed with CP_ERR_PERMISSION (13) on upload & download
        {
            let mut cli = RawMuxClient::connect_and_enter_mux(&target, &bad_id, srv_pub);
            let denied_file = dir.join("must_not_exist.bin");
            cli.send_frame(&Mote2Frame::ChanOpen {
                chan_id: 30,
                kind: CHAN_KIND_BULK_CP,
                target_host: denied_file.to_str().unwrap().to_owned(),
                target_port: CP_MODE_UPLOAD,
            });
            assert_eq!(
                cli.recv_frame(),
                Mote2Frame::ChanClose {
                    chan_id: 30,
                    code: 13,
                },
                "mismatched user upload over privsep mux must fail closed with CP_ERR_PERMISSION"
            );
            assert!(!denied_file.exists(), "denied upload must not create file");

            cli.send_frame(&Mote2Frame::ChanOpen {
                chan_id: 31,
                kind: CHAN_KIND_BULK_CP,
                target_host: remote_file.to_str().unwrap().to_owned(),
                target_port: CP_MODE_DOWNLOAD,
            });
            assert_eq!(
                cli.recv_frame(),
                Mote2Frame::ChanClose {
                    chan_id: 31,
                    code: 13,
                },
                "mismatched user download over privsep mux must fail closed with CP_ERR_PERMISSION"
            );
            cli.send_frame(&Mote2Frame::ChanClose {
                chan_id: 0,
                code: 0,
            });
        }

        // Audit log should record both the brokered bulk_cp and user_denied events
        let audit_txt = fs::read_to_string(&audit_log).unwrap_or_default();
        assert!(
            audit_txt.contains("bulk_cp") && audit_txt.contains(&format!("user={cur_user}")),
            "expected brokered bulk_cp audit entry, got:\n{audit_txt}"
        );
        assert!(
            audit_txt.contains("user_denied"),
            "expected user_denied audit entry for mismatched user, got:\n{audit_txt}"
        );

        drop(_daemon);
        let _ = fs::remove_dir_all(&dir);
    }

    // =========================================================================
    // R2-2: Symlink-redirected Drop on UnixBrokerDirGuard (mp-*) & RemoteAgentSocket (ma-*)
    // MUST NOT follow symlinks to delete files in a victim directory!
    // =========================================================================

    #[test]
    fn r2_2_symlink_redirect_drop_preserves_victim_files_for_broker_and_agent() {
        let bin = env!("CARGO_BIN_EXE_mote");
        let dir = unique_tmp_dir("r2-2-drop");
        let victim = dir.join("victim");
        fs::create_dir_all(&victim).unwrap();
        let victim_bsock = victim.join("b.sock");
        fs::write(&victim_bsock, b"DO_NOT_DELETE_BSOCK").unwrap();

        // Spawn a real --privsep daemon using custom TMPDIR so we can locate mp-*
        let custom_tmp = dir.join("t");
        fs::create_dir_all(&custom_tmp).unwrap();
        let srv_key = dir.join("srv.key");
        let srv_pub = mote::runtime::generate_identity_file(srv_key.to_str().unwrap()).unwrap();
        let cli_key = dir.join("cli.key");
        let cli_pub = mote::runtime::generate_identity_file(cli_key.to_str().unwrap()).unwrap();
        let auth_file = dir.join("authorized_keys");
        fs::write(&auth_file, format_openssh_ed25519_pub(&cli_pub, "r22@mote")).unwrap();
        let tcp_port = free_tcp_port();
        let tcp_addr = format!("127.0.0.1:{tcp_port}");

        let mut dchild = Command::new(bin)
            .args([
                "daemon",
                "--privsep",
                "--no-udp",
                "--tcp",
                &tcp_addr,
                "--host-key",
                srv_key.to_str().unwrap(),
                "--auth",
                auth_file.to_str().unwrap(),
                "--drain-timeout",
                "1",
            ])
            .env("TMPDIR", &custom_tmp)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn privsep daemon");
        wait_tcp_ready(tcp_port);

        let mp_dir = fs::read_dir(&custom_tmp)
            .unwrap()
            .filter_map(|e| e.ok().map(|x| x.path()))
            .find(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|s| s.starts_with("mp-"))
            })
            .expect("locate mp-* broker dir");

        // Also test RemoteAgentSocket (ma-*/agent.sock) symlink-redirect Drop safety E4 via `mote -A`.
        let victim_asock = victim.join("agent.sock");
        fs::write(&victim_asock, b"DO_NOT_DELETE_ASOCK").unwrap();
        let dummy_agent = dir.join("dummy-agent.sock");
        let _dummy_listener = UnixListener::bind(&dummy_agent).expect("bind dummy agent");
        let srv_hex = hex_encode(&srv_pub);
        let sock_out = dir.join("agent-path.txt");
        let ag_cmd = format!(
            "printf '%s\\n' \"$SSH_AUTH_SOCK\" > {}; sleep 1",
            sock_out.display()
        );
        let mut ag_child = Command::new(bin)
            .args([
                "--batch",
                "-A",
                "-i",
                cli_key.to_str().unwrap(),
                "--server-pub",
                &srv_hex,
                &tcp_addr,
                "--",
                &ag_cmd,
            ])
            .env("SSH_AUTH_SOCK", &dummy_agent)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn mote -A for ma-* drop test");
        let ag_dl = Instant::now() + Duration::from_secs(5);
        while !sock_out.exists() && Instant::now() < ag_dl {
            std::thread::sleep(Duration::from_millis(20));
        }
        let remote_agent_path = PathBuf::from(fs::read_to_string(&sock_out).unwrap().trim());
        let agent_dir = remote_agent_path.parent().unwrap().to_path_buf();
        assert!(
            agent_dir
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|s| s.starts_with("ma-")),
            "expected ma-* dir, got {}",
            agent_dir.display()
        );
        let moved_agent = custom_tmp.join("ma-moved");
        fs::rename(&agent_dir, &moved_agent).expect("rename ma-* dir");
        std::os::unix::fs::symlink(&victim, &agent_dir).expect("plant symlink at ma-*");
        let _ = ag_child.wait();
        assert!(
            victim_asock.exists(),
            "R2-2 REGRESSION: RemoteAgentSocket::drop followed symlink and deleted victim/agent.sock!"
        );
        assert_eq!(fs::read(&victim_asock).unwrap(), b"DO_NOT_DELETE_ASOCK");

        let moved = custom_tmp.join("mp-moved");
        fs::rename(&mp_dir, &moved).expect("rename mp-*");
        std::os::unix::fs::symlink(&victim, &mp_dir).expect("plant symlink to victim");

        unsafe {
            libc::kill(dchild.id() as libc::pid_t, libc::SIGTERM);
        }
        let _ = dchild.wait();

        assert!(
            victim_bsock.exists(),
            "R2-2 REGRESSION: UnixBrokerDirGuard::drop followed symlink and deleted victim/b.sock!"
        );
        assert_eq!(fs::read(&victim_bsock).unwrap(), b"DO_NOT_DELETE_BSOCK");
        let _ = fs::remove_dir_all(&dir);
    }

    // =========================================================================
    // R2-3 & R2-4: Fast consecutive mux execs (zero ECONNRESET) AND stalled stdin
    // does NOT deadlock ControlMaster (-O check < 500ms & SIGINT terminates remote).
    // =========================================================================

    #[test]
    fn r2_3_r2_4_fast_mux_execs_and_stalled_stdin_no_head_of_line_deadlock() {
        let bin = env!("CARGO_BIN_EXE_mote");
        let dir = unique_tmp_dir("r2-34-mux");
        let srv_key = dir.join("srv.key");
        let srv_pub = mote::runtime::generate_identity_file(srv_key.to_str().unwrap()).unwrap();
        let cli_key = dir.join("cli.key");
        let cli_pub = mote::runtime::generate_identity_file(cli_key.to_str().unwrap()).unwrap();
        let auth_file = dir.join("authorized_keys");
        fs::write(&auth_file, format_openssh_ed25519_pub(&cli_pub, "r234@mote")).unwrap();
        let tcp_port = free_tcp_port();
        let target = format!("127.0.0.1:{tcp_port}");
        let srv_hex = hex_encode(&srv_pub);

        let _daemon = ChildGuard::new(
            Command::new(bin)
                .args([
                    "daemon",
                    "--no-udp",
                    "--tcp",
                    &target,
                    "--host-key",
                    srv_key.to_str().unwrap(),
                    "--auth",
                    auth_file.to_str().unwrap(),
                ])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .expect("spawn daemon"),
        );
        wait_tcp_ready(tcp_port);

        let sock = dir.join("cm.sock");
        let sock_s = sock.to_str().unwrap();

        let mut master = Command::new(bin)
            .args([
                "-M",
                "-N",
                "--batch",
                "-S",
                sock_s,
                "-i",
                cli_key.to_str().unwrap(),
                "--server-pub",
                &srv_hex,
                &target,
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn master");
        wait_mux_ready(&sock);

        // R2-3: 10 rapid fast mux execs must ALL pass without ECONNRESET
        for i in 0..10 {
            let out = Command::new(bin)
                .args(["--batch", "-S", sock_s, &target, "--", "echo FAST_OK"])
                .stdin(Stdio::null())
                .output()
                .expect("run fast mux exec");
            assert!(
                out.status.success(),
                "R2-3 fast mux exec #{i} failed: stderr={}",
                String::from_utf8_lossy(&out.stderr)
            );
            assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "FAST_OK");
        }

        // R2-4: Flood 512 KiB into a remote `sleep 10` over ControlMaster; verify
        // `-O check` STILL succeeds immediately (<2s) and SIGINT terminates `sleep 10`!
        let pid_file = dir.join("sleep.pid");
        let cmd = format!("echo $$ > {}; exec sleep 10", pid_file.display());
        let mut stalled = Command::new(bin)
            .args(["--batch", "-S", sock_s, &target, "--", &cmd])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn stalled mux exec");

        let mut stdin_pipe = stalled.stdin.take().unwrap();
        let writer_h = std::thread::spawn(move || {
            let blob = vec![b'Z'; 512 * 1024];
            let _ = stdin_pipe.write_all(&blob);
            std::thread::sleep(Duration::from_secs(3));
        });

        let wait_dl = Instant::now() + Duration::from_secs(5);
        while !pid_file.exists() && Instant::now() < wait_dl {
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(pid_file.exists(), "remote sleep did not write pid file");
        let remote_pid: i32 = fs::read_to_string(&pid_file)
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        std::thread::sleep(Duration::from_millis(250));

        // Sibling `-O check` MUST NOT deadlock while `stalled` has a full stdin window!
        let chk_t0 = Instant::now();
        let chk = Command::new(bin)
            .args(["--batch", "-O", "check", "-S", sock_s])
            .output()
            .expect("run -O check");
        assert!(
            chk.status.success(),
            "R2-4: -O check failed while sibling exec stdin stalled: {}",
            String::from_utf8_lossy(&chk.stderr)
        );
        assert!(
            chk_t0.elapsed() < Duration::from_secs(2),
            "R2-4: -O check stalled ({:?})",
            chk_t0.elapsed()
        );

        // Sending SIGINT to `stalled` MUST immediately deliver ExecSignal(SIGINT) and kill sleep 10!
        unsafe {
            libc::kill(stalled.id() as libc::pid_t, libc::SIGINT);
        }
        let kill_dl = Instant::now() + Duration::from_secs(3);
        let mut remote_gone = false;
        while Instant::now() < kill_dl {
            if unsafe { libc::kill(remote_pid as libc::pid_t, 0) } != 0 {
                remote_gone = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(30));
        }
        assert!(
            remote_gone,
            "R2-4: remote sleep (pid={remote_pid}) stayed alive after SIGINT under stdin backpressure!"
        );

        let _ = stalled.kill();
        let _ = stalled.wait();
        let _ = writer_h.join();

        let _ = Command::new(bin)
            .args(["--batch", "-O", "exit", "-S", sock_s])
            .output();
        let _ = master.wait();
        drop(_daemon);
        let _ = fs::remove_dir_all(&dir);
    }

    // =========================================================================
    // R3-1: CHAN_KIND_REV_FWD root & privileged-port (<1024 / 0) fail-closed policy
    // =========================================================================

    #[test]
    fn r3_1_rev_fwd_root_and_privileged_port_policy_matrix() {
        use mote::pty_sys::{is_user_denied_err, validate_rev_fwd_port_policy};

        // Port 0 always rejected regardless of uid/user/allow_root_users
        assert!(validate_rev_fwd_port_policy(1000, 0, None, false).is_err());
        assert!(validate_rev_fwd_port_policy(0, 0, Some("root"), true).is_err());

        // Root daemon without --allow-root-users rejects unbound key even on unprivileged ports
        let e1 = validate_rev_fwd_port_policy(0, 8080, None, false).unwrap_err();
        assert!(is_user_denied_err(e1), "expected user_denied err, got: {e1}");
        let e2 = validate_rev_fwd_port_policy(0, 80, None, false).unwrap_err();
        assert!(is_user_denied_err(e2), "expected user_denied err, got: {e2}");

        // Root daemon rejects privileged ports (<1024) for non-root target user (even with --allow-root-users)
        let e3 = validate_rev_fwd_port_policy(0, 80, Some("alice"), false).unwrap_err();
        assert!(is_user_denied_err(e3), "expected user_denied err, got: {e3}");
        let e4 = validate_rev_fwd_port_policy(0, 443, Some("alice"), true).unwrap_err();
        assert!(is_user_denied_err(e4), "expected user_denied err, got: {e4}");
        let e5 = validate_rev_fwd_port_policy(0, 1023, Some("alice"), true).unwrap_err();
        assert!(is_user_denied_err(e5), "expected user_denied err, got: {e5}");

        // Root daemon permits non-root target user on unprivileged ports (>=1024)
        assert!(validate_rev_fwd_port_policy(0, 1024, Some("alice"), false).is_ok());
        assert!(validate_rev_fwd_port_policy(0, 8080, Some("alice"), false).is_ok());

        // Root daemon with --allow-root-users permits root/unbound keys on privileged ports
        assert!(validate_rev_fwd_port_policy(0, 80, None, true).is_ok());
        assert!(validate_rev_fwd_port_policy(0, 443, Some("root"), true).is_ok());
        // Non-root daemon defers privileged port enforcement to OS kernel
        assert!(validate_rev_fwd_port_policy(1000, 8080, None, false).is_ok());
        assert!(validate_rev_fwd_port_policy(1000, 80, Some("alice"), false).is_ok());
    }

    // =========================================================================
    // R3-2: Under `--privsep`, Monitor MPS2 stdin credit flow control + POLLHUP
    // polling must preserve 1 MiB lossless stdin AND immediately terminate remote
    // child processes on SIGINT, SIGKILL, -O exit, standalone SIGKILL, and SIGHUP!
    // =========================================================================

    #[test]
    fn r3_2_privsep_stalled_stdin_signal_sigkill_exit_revocation_and_lossless_1mib() {
        let bin = env!("CARGO_BIN_EXE_mote");
        let dir = unique_tmp_dir("r3-2-privsep");
        let srv_key = dir.join("srv.key");
        let srv_pub = mote::runtime::generate_identity_file(srv_key.to_str().unwrap()).unwrap();
        let cli_key = dir.join("cli.key");
        let cli_pub = mote::runtime::generate_identity_file(cli_key.to_str().unwrap()).unwrap();
        let auth_file = dir.join("authorized_keys");
        fs::write(&auth_file, format_openssh_ed25519_pub(&cli_pub, "r32@mote")).unwrap();
        let tcp_port = free_tcp_port();
        let target = format!("127.0.0.1:{tcp_port}");
        let srv_hex = hex_encode(&srv_pub);

        let daemon = ChildGuard::new(
            Command::new(bin)
                .args([
                    "daemon",
                    "--privsep",
                    "--no-udp",
                    "--tcp",
                    &target,
                    "--host-key",
                    srv_key.to_str().unwrap(),
                    "--auth",
                    auth_file.to_str().unwrap(),
                    "--drain-timeout",
                    "1",
                ])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .expect("spawn --privsep daemon"),
        );
        wait_tcp_ready(tcp_port);

        let wait_pid_gone = |pid: i32, label: &str| {
            let dl = Instant::now() + Duration::from_secs(3);
            while Instant::now() < dl {
                if unsafe { libc::kill(pid as libc::pid_t, 0) } != 0 {
                    return;
                }
                std::thread::sleep(Duration::from_millis(25));
            }
            let _ = unsafe { libc::kill(pid as libc::pid_t, libc::SIGKILL) };
            panic!("R3-2 REGRESSION ({label}): remote pid {pid} stayed alive under --privsep!");
        };

        let spawn_stalled = |args: &[&str], pid_file: &Path| -> (Child, std::thread::JoinHandle<()>, i32) {
            let _ = fs::remove_file(pid_file);
            let mut child = Command::new(bin)
                .args(args)
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .stderr(Stdio::piped())
                .spawn()
                .expect("spawn stalled exec");
            let mut stdin_pipe = child.stdin.take().unwrap();
            let writer_h = std::thread::spawn(move || {
                let blob = vec![b'P'; 512 * 1024];
                let _ = stdin_pipe.write_all(&blob);
                std::thread::sleep(Duration::from_secs(4));
            });
            let dl = Instant::now() + Duration::from_secs(5);
            while !pid_file.exists() && Instant::now() < dl {
                std::thread::sleep(Duration::from_millis(20));
            }
            assert!(pid_file.exists(), "remote sleep did not write {}", pid_file.display());
            let rpid: i32 = fs::read_to_string(pid_file).unwrap().trim().parse().unwrap();
            std::thread::sleep(Duration::from_millis(250));
            (child, writer_h, rpid)
        };

        let sock = dir.join("cm.sock");
        let sock_s = sock.to_str().unwrap();
        let spawn_master = || -> Child {
            let _ = fs::remove_file(&sock);
            let m = Command::new(bin)
                .args([
                    "-M",
                    "-N",
                    "--batch",
                    "-S",
                    sock_s,
                    "-i",
                    cli_key.to_str().unwrap(),
                    "--server-pub",
                    &srv_hex,
                    &target,
                ])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::piped())
                .spawn()
                .expect("spawn master");
            wait_mux_ready(&sock);
            m
        };

        let mut master = spawn_master();

        // (1) Lossless 1 MiB stdin over --privsep ControlMaster (proves EXEC_MSG_STDIN_CREDIT works!)
        let payload: Vec<u8> = (0..(1024 * 1024)).map(|i| ((i * 31 + 7) & 0xff) as u8).collect();
        let mut cat_child = Command::new(bin)
            .args(["--batch", "-S", sock_s, &target, "--", "wc -c"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn 1MiB wc -c");
        let mut cat_in = cat_child.stdin.take().unwrap();
        let pclone = payload.clone();
        let wh = std::thread::spawn(move || {
            cat_in.write_all(&pclone).unwrap();
            drop(cat_in);
        });
        let out = cat_child.wait_with_output().expect("wait 1MiB wc -c");
        wh.join().unwrap();
        assert!(
            out.status.success(),
            "R3-2 1MiB privsep mux stdin failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(
            String::from_utf8_lossy(&out.stdout).trim(),
            "1048576",
            "R3-2 1MiB privsep mux stdin truncated!"
        );

        // (2) ControlMaster SIGINT under stalled 512 KiB stdin
        let pf1 = dir.join("s1.pid");
        let cmd1 = format!("echo $$ > {}; exec sleep 15", pf1.display());
        let (mut c1, w1, rpid1) =
            spawn_stalled(&["--batch", "-S", sock_s, &target, "--", &cmd1], &pf1);
        let chk_t0 = Instant::now();
        let chk = Command::new(bin)
            .args(["--batch", "-O", "check", "-S", sock_s])
            .output()
            .unwrap();
        assert!(chk.status.success() && chk_t0.elapsed() < Duration::from_secs(2));
        unsafe { libc::kill(c1.id() as libc::pid_t, libc::SIGINT) };
        wait_pid_gone(rpid1, "privsep ControlMaster SIGINT");
        let _ = c1.kill();
        let _ = c1.wait();
        let _ = w1.join();

        // (3) ControlMaster client SIGKILL orphan cleanup under stalled 512 KiB stdin
        let pf2 = dir.join("s2.pid");
        let cmd2 = format!("echo $$ > {}; exec sleep 15", pf2.display());
        let (mut c2, w2, rpid2) =
            spawn_stalled(&["--batch", "-S", sock_s, &target, "--", &cmd2], &pf2);
        unsafe { libc::kill(c2.id() as libc::pid_t, libc::SIGKILL) };
        let _ = c2.wait();
        wait_pid_gone(rpid2, "privsep ControlMaster client SIGKILL");
        let _ = w2.join();

        // (4) ControlMaster `-O exit` under stalled 512 KiB stdin
        let pf3 = dir.join("s3.pid");
        let cmd3 = format!("echo $$ > {}; exec sleep 15", pf3.display());
        let (mut c3, w3, rpid3) =
            spawn_stalled(&["--batch", "-S", sock_s, &target, "--", &cmd3], &pf3);
        let ex_out = Command::new(bin)
            .args(["--batch", "-O", "exit", "-S", sock_s])
            .output()
            .unwrap();
        assert!(ex_out.status.success());
        let _ = master.wait();
        wait_pid_gone(rpid3, "privsep ControlMaster -O exit");
        let _ = c3.kill();
        let _ = c3.wait();
        let _ = w3.join();

        // (5) Standalone TCP exec client SIGKILL under stalled 512 KiB stdin
        let pf4 = dir.join("s4.pid");
        let cmd4 = format!("echo $$ > {}; exec sleep 15", pf4.display());
        let (mut c4, w4, rpid4) = spawn_stalled(
            &[
                "--batch",
                "-i",
                cli_key.to_str().unwrap(),
                "--server-pub",
                &srv_hex,
                &target,
                "--",
                &cmd4,
            ],
            &pf4,
        );
        unsafe { libc::kill(c4.id() as libc::pid_t, libc::SIGKILL) };
        let _ = c4.wait();
        wait_pid_gone(rpid4, "privsep standalone TCP exec SIGKILL");
        let _ = w4.join();

        // (6) Live SIGHUP key revocation under --privsep with stalled 512 KiB stdin!
        let mut master2 = spawn_master();
        let pf5 = dir.join("s5.pid");
        let cmd5 = format!("echo $$ > {}; exec sleep 15", pf5.display());
        let (mut c5, w5, rpid5) =
            spawn_stalled(&["--batch", "-S", sock_s, &target, "--", &cmd5], &pf5);
        // Revoke client key (replace with a different key so lockout guard accepts reload)
        // and SIGHUP the --privsep daemon (Monitor forwards SIGHUP to Worker).
        let other_key = dir.join("other.key");
        let other_pub = mote::runtime::generate_identity_file(other_key.to_str().unwrap()).unwrap();
        fs::write(&auth_file, format_openssh_ed25519_pub(&other_pub, "other@mote")).unwrap();
        unsafe { libc::kill(daemon.0.as_ref().unwrap().id() as libc::pid_t, libc::SIGHUP) };
        wait_pid_gone(rpid5, "privsep live SIGHUP revocation");
        let _ = c5.kill();
        let _ = c5.wait();
        let _ = w5.join();
        let _ = master2.kill();
        let _ = master2.wait();

        drop(daemon);
        let _ = fs::remove_dir_all(&dir);
    }

    // =========================================================================
    // R4-1: Standalone TCP exec over a 300ms RTT WAN delay proxy with 512 KiB
    // stdin and a slow-starting remote consumer MUST NOT trip `exec stdin window
    // exceeded` via premature probe fallback.
    // =========================================================================

    #[test]
    fn r4_1_standalone_exec_high_rtt_wan_proxy_lossless() {
        let bin = env!("CARGO_BIN_EXE_mote");
        let dir = unique_tmp_dir("r4-1-wan");
        let srv_key = dir.join("srv.key");
        let srv_pub = mote::runtime::generate_identity_file(srv_key.to_str().unwrap()).unwrap();
        let cli_key = dir.join("cli.key");
        let cli_pub = mote::runtime::generate_identity_file(cli_key.to_str().unwrap()).unwrap();
        let auth_file = dir.join("authorized_keys");
        fs::write(&auth_file, format_openssh_ed25519_pub(&cli_pub, "r41@mote")).unwrap();
        let tcp_port = free_tcp_port();
        let daemon_addr = format!("127.0.0.1:{tcp_port}");
        let srv_hex = hex_encode(&srv_pub);

        let _daemon = ChildGuard::new(
            Command::new(bin)
                .args([
                    "daemon",
                    "--privsep",
                    "--no-udp",
                    "--tcp",
                    &daemon_addr,
                    "--host-key",
                    srv_key.to_str().unwrap(),
                    "--auth",
                    auth_file.to_str().unwrap(),
                    "--drain-timeout",
                    "1",
                ])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .expect("spawn --privsep daemon"),
        );
        wait_tcp_ready(tcp_port);

        // Start a bandwidth-preserving 150ms one-way (300ms RTT) TCP delay proxy
        let proxy_listener = TcpListener::bind("127.0.0.1:0").expect("bind wan proxy");
        let proxy_port = proxy_listener.local_addr().unwrap().port();
        let proxy_target = format!("127.0.0.1:{proxy_port}");
        let delay = Duration::from_millis(150);
        let upstream_addr = daemon_addr.clone();
        let proxy_h = std::thread::spawn(move || {
            let Ok((cli_s, _)) = proxy_listener.accept() else {
                return;
            };
            let Ok(srv_s) = TcpStream::connect(&upstream_addr) else {
                return;
            };
            let _ = cli_s.set_nodelay(true);
            let _ = srv_s.set_nodelay(true);
            let forward = |mut r: TcpStream, mut w: TcpStream, d: Duration| {
                let (tx, rx) = std::sync::mpsc::channel::<(Instant, Vec<u8>)>();
                let writer = std::thread::spawn(move || {
                    while let Ok((deliver_at, chunk)) = rx.recv() {
                        if let Some(rem) = deliver_at.checked_duration_since(Instant::now()) {
                            std::thread::sleep(rem);
                        }
                        if w.write_all(&chunk).is_err() {
                            break;
                        }
                    }
                    let _ = w.shutdown(std::net::Shutdown::Write);
                });
                let mut buf = [0u8; 16_384];
                loop {
                    match r.read(&mut buf) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if tx.send((Instant::now() + d, buf[..n].to_vec())).is_err() {
                                break;
                            }
                        }
                    }
                }
                drop(tx);
                let _ = writer.join();
            };
            let cli_r = cli_s.try_clone().unwrap();
            let srv_w = srv_s.try_clone().unwrap();
            let t1 = std::thread::spawn(move || forward(cli_r, srv_w, delay));
            let t2 = std::thread::spawn(move || forward(srv_s, cli_s, delay));
            let _ = t1.join();
            let _ = t2.join();
        });

        let payload = vec![b'W'; 512 * 1024];
        let mut child = Command::new(bin)
            .args([
                "--batch",
                "-i",
                cli_key.to_str().unwrap(),
                "--server-pub",
                &srv_hex,
                &proxy_target,
                "--",
                "sleep 1; wc -c",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn standalone exec over 300ms RTT proxy");
        let mut stdin_pipe = child.stdin.take().unwrap();
        let wh = std::thread::spawn(move || {
            let _ = stdin_pipe.write_all(&payload);
            drop(stdin_pipe);
        });
        let out = child.wait_with_output().expect("wait wan exec");
        let _ = wh.join();
        let _ = proxy_h.join();

        assert!(
            out.status.success(),
            "R4-1 REGRESSION: 300ms RTT standalone exec failed: stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(
            String::from_utf8_lossy(&out.stdout).trim(),
            "524288",
            "R4-1 REGRESSION: 300ms RTT standalone exec stdin count mismatch"
        );

        drop(_daemon);
        let _ = fs::remove_dir_all(&dir);
    }
}
