//! P0.1 Proof Suite: Full-Duplex Streaming `exec` (Unlimited Size + Bidirectional Open-Stdin I/O)
//! over both direct TCP MOTE/2 and `--privsep` Monitor `MPS2` streaming exec broker.

use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};
use std::thread;
use std::time::{Duration, Instant};

use zeroize::Zeroizing;

use mote::privsep::{spawn_exec_broker, ExecBrokerClient};

#[cfg(unix)]
use std::fs;
#[cfg(unix)]
use std::io::{BufRead, BufReader, Read, Write};
#[cfg(unix)]
use std::net::TcpListener;
#[cfg(unix)]
use std::path::PathBuf;
#[cfg(unix)]
use std::sync::{atomic::AtomicU64, mpsc};
#[cfg(unix)]
use std::time::{SystemTime, UNIX_EPOCH};

#[cfg(unix)]
use mote::crypto::IdentityKey;
#[cfg(unix)]
use mote::mote2_crypto::{MoteCert, CAP_EXEC};
#[cfg(unix)]
use mote::openssh_compat::format_openssh_ed25519_pub;
#[cfg(unix)]
use mote::varint::hex_encode;

#[cfg(unix)]
static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

#[cfg(unix)]
fn unique_tmp_dir(tag: &str) -> PathBuf {
    let n = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let dir = std::env::temp_dir().join(format!("mote_p0_exec_{tag}_{pid}_{n}"));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp test dir");
    dir
}

#[cfg(unix)]
struct PrivsepDaemonHarness {
    dir: PathBuf,
    daemon: std::process::Child,
    tcp_port: u16,
    srv_pub_hex: String,
    cli_key_path: PathBuf,
    ca_id: IdentityKey,
}

#[cfg(unix)]
impl PrivsepDaemonHarness {
    fn start(tag: &str) -> Self {
        use std::os::unix::process::CommandExt;
        use std::process::{Command, Stdio};

        let dir = unique_tmp_dir(tag);
        let srv_key = dir.join("host.key");
        let cli_key = dir.join("cli.key");
        let auth_file = dir.join("authorized_keys");
        let ca_file = dir.join("trusted_ca.pub");

        let srv_seed = [0x41; 32];
        let cli_seed = [0x42; 32];
        let ca_seed = [0x43; 32];
        let srv_id = IdentityKey::from_seed(srv_seed);
        let cli_id = IdentityKey::from_seed(cli_seed);
        let ca_id = IdentityKey::from_seed(ca_seed);
        let srv_pub_hex = hex_encode(&srv_id.public);

        fs::write(&srv_key, hex_encode(&srv_seed)).unwrap();
        fs::write(&cli_key, hex_encode(&cli_seed)).unwrap();
        fs::write(
            &auth_file,
            format!("{}\n", format_openssh_ed25519_pub(&cli_id.public, "p0")),
        )
        .unwrap();
        fs::write(
            &ca_file,
            format!("{}\n", format_openssh_ed25519_pub(&ca_id.public, "p0-ca")),
        )
        .unwrap();

        let tcp_port = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();

        let bin = env!("CARGO_BIN_EXE_mote");
        let mut cmd = Command::new(bin);
        cmd.args([
            "daemon",
            "--host-key",
            srv_key.to_str().unwrap(),
            "--auth",
            auth_file.to_str().unwrap(),
            "--trusted-ca",
            ca_file.to_str().unwrap(),
            "--no-udp",
            "--listen-tcp",
            &format!("127.0.0.1:{tcp_port}"),
            "--shell",
            "/bin/sh",
            "--privsep",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .process_group(0);

        let daemon = cmd.spawn().expect("spawn live --privsep daemon");

        let ready_dl = Instant::now() + Duration::from_secs(10);
        let mut ready = false;
        while Instant::now() < ready_dl {
            if std::net::TcpStream::connect(("127.0.0.1", tcp_port)).is_ok() {
                ready = true;
                break;
            }
            thread::sleep(Duration::from_millis(20));
        }
        assert!(ready, "--privsep daemon failed to open TCP listener");

        Self {
            dir,
            daemon,
            tcp_port,
            srv_pub_hex,
            cli_key_path: cli_key,
            ca_id,
        }
    }

    fn target(&self) -> String {
        format!("127.0.0.1:{}", self.tcp_port)
    }

    fn spawn_mote_exec(&self, extra_args: &[&str], remote_cmd: &str) -> std::process::Child {
        use std::process::{Command, Stdio};
        let bin = env!("CARGO_BIN_EXE_mote");
        let mut cmd = Command::new(bin);
        cmd.args([
            "-i",
            self.cli_key_path.to_str().unwrap(),
            "--server-pub",
            &self.srv_pub_hex,
        ]);
        cmd.args(extra_args);
        cmd.args([&self.target(), "--", remote_cmd]);
        cmd.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn mote CLI client")
    }
}

#[cfg(unix)]
impl Drop for PrivsepDaemonHarness {
    fn drop(&mut self) {
        let pgid = self.daemon.id() as libc::pid_t;
        unsafe {
            let _ = libc::kill(-pgid, libc::SIGKILL);
        }
        let _ = self.daemon.kill();
        let _ = self.daemon.wait();
        let _ = fs::remove_dir_all(&self.dir);
    }
}

#[cfg(target_os = "linux")]
fn read_proc_kib(pid: u32, key: &str) -> Option<u64> {
    let status = fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix(key) {
            let num = rest.split_whitespace().next()?;
            return num.parse::<u64>().ok();
        }
    }
    None
}

#[cfg(unix)]
#[test]
fn p0_test1_large_streaming_stdin_285mib_privsep() {
    const TOTAL_BYTES: usize = 285 * 1024 * 1024; // 298,844,160 bytes
    const CHUNK_SIZE: usize = 64 * 1024;
    const NUM_CHUNKS: usize = TOTAL_BYTES / CHUNK_SIZE;
    assert_eq!(TOTAL_BYTES, 298_844_160);
    assert_eq!(NUM_CHUNKS * CHUNK_SIZE, TOTAL_BYTES);

    let harness = PrivsepDaemonHarness::start("large_285mib");
    let mut child = harness.spawn_mote_exec(&[], "wc -c");
    let client_pid = child.id();
    let mut sin = child.stdin.take().unwrap();
    let mut sout = child.stdout.take().unwrap();
    let mut serr = child.stderr.take().unwrap();

    let out_h = thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = sout.read_to_end(&mut buf);
        buf
    });
    let err_h = thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = serr.read_to_end(&mut buf);
        buf
    });

    // Deterministic synthetic non-zero payload block (64 KiB).
    let mut block = vec![0u8; CHUNK_SIZE];
    for (i, b) in block.iter_mut().enumerate() {
        *b = ((i.wrapping_mul(131).wrapping_add(17)) & 0xFF) as u8;
    }

    let started = Instant::now();
    let mut max_client_rss_kib: u64 = 0;
    for chunk_idx in 0..NUM_CHUNKS {
        sin.write_all(&block)
            .expect("write synthetic 64 KiB stdin chunk to mote client");
        #[cfg(target_os = "linux")]
        if chunk_idx % 512 == 0 {
            if let Some(rss) = read_proc_kib(client_pid, "VmRSS:") {
                max_client_rss_kib = max_client_rss_kib.max(rss);
            }
            if let Some(hwm) = read_proc_kib(client_pid, "VmHWM:") {
                max_client_rss_kib = max_client_rss_kib.max(hwm);
            }
        }
        #[cfg(not(target_os = "linux"))]
        let _ = (chunk_idx, client_pid);
    }
    sin.flush().expect("flush stdin");
    #[cfg(target_os = "linux")]
    if let Some(hwm) = read_proc_kib(client_pid, "VmHWM:") {
        max_client_rss_kib = max_client_rss_kib.max(hwm);
    }
    drop(sin);

    let status = child.wait().expect("wait mote client");
    let elapsed = started.elapsed();
    let stdout_b = out_h.join().unwrap();
    let stderr_b = err_h.join().unwrap();
    let stdout_s = String::from_utf8_lossy(&stdout_b);
    let stderr_s = String::from_utf8_lossy(&stderr_b);

    assert_eq!(
        status.code(),
        Some(0),
        "285 MiB streaming exec failed: status={status:?} stdout={stdout_s:?} stderr={stderr_s:?}"
    );
    assert_eq!(
        stdout_s.trim(),
        "298844160",
        "exact byte count mismatch: got stdout={stdout_s:?} stderr={stderr_s:?}"
    );
    assert!(
        stderr_s.is_empty(),
        "unexpected stderr during 285 MiB stream: {stderr_s:?}"
    );

    let secs = elapsed.as_secs_f64().max(1e-6);
    let mib_per_sec = (TOTAL_BYTES as f64 / (1024.0 * 1024.0)) / secs;
    eprintln!(
        "[P0.1 BENCH] 285 MiB (298,844,160 B) streamed via mote CLI -> --privsep MPS2 -> wc -c in {:.3}s ({:.1} MiB/s), client peak RSS = {:.2} MiB",
        secs,
        mib_per_sec,
        max_client_rss_kib as f64 / 1024.0
    );

    #[cfg(target_os = "linux")]
    assert!(
        max_client_rss_kib < 64 * 1024,
        "client peak RSS exceeded 64 MiB bound: {max_client_rss_kib} KiB"
    );
}

#[cfg(unix)]
#[test]
fn p0_test2_bidirectional_open_stdin_rpc_privsep() {
    let harness = PrivsepDaemonHarness::start("bidir_rpc");
    let remote_cmd =
        "IFS= read -r l1; printf 'PONG1:%s\\n' \"$l1\"; IFS= read -r l2; printf 'PONG2:%s\\n' \"$l2\"; exit 0";
    let mut child = harness.spawn_mote_exec(&[], remote_cmd);
    let mut sin = child.stdin.take().unwrap();
    let sout = child.stdout.take().unwrap();
    let mut serr = child.stderr.take().unwrap();

    let (line_tx, line_rx) = mpsc::channel::<String>();
    let out_h = thread::spawn(move || {
        let mut reader = BufReader::new(sout);
        let mut line = String::new();
        loop {
            line.clear();
            match reader.read_line(&mut line) {
                Ok(0) | Err(_) => break,
                Ok(_) => {
                    if line_tx.send(line.clone()).is_err() {
                        break;
                    }
                }
            }
        }
    });
    let err_h = thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = serr.read_to_end(&mut buf);
        String::from_utf8_lossy(&buf).into_owned()
    });

    // Send line 1 while keeping stdin OPEN!
    sin.write_all(b"HELLO_STEP_1\n").expect("write line 1");
    sin.flush().expect("flush line 1");

    // Must receive PONG1 BEFORE sending line 2 (proves zero open-stdin deadlock!).
    let pong1 = line_rx
        .recv_timeout(Duration::from_secs(10))
        .expect("deadlock: did not receive PONG1 while stdin stayed open");
    assert_eq!(pong1, "PONG1:HELLO_STEP_1\n");

    // Now send line 2 and wait for PONG2.
    sin.write_all(b"HELLO_STEP_2\n").expect("write line 2");
    sin.flush().expect("flush line 2");

    let pong2 = line_rx
        .recv_timeout(Duration::from_secs(10))
        .expect("did not receive PONG2 after sending line 2");
    assert_eq!(pong2, "PONG2:HELLO_STEP_2\n");

    drop(sin);
    let status = child.wait().expect("wait bidir client");
    let _ = out_h.join();
    let stderr_s = err_h.join().unwrap();
    assert_eq!(
        status.code(),
        Some(0),
        "bidir RPC failed: status={status:?} stderr={stderr_s:?}"
    );
    assert!(stderr_s.is_empty(), "unexpected stderr: {stderr_s:?}");
}

#[cfg(unix)]
#[test]
fn p0_test3_live_streaming_stderr_early_exit_disconnect_and_cmd_prefix_privsep() {
    let harness = PrivsepDaemonHarness::start("live_early_reap_prefix");

    // --- 3a. Live streaming stdout + stderr BEFORE process exits + non-zero exit code ---
    {
        let remote_cmd = "printf 'LIVE_OUT_1\\n'; printf 'LIVE_ERR_1\\n' >&2; IFS= read -r g; printf 'LIVE_OUT_2:%s\\n' \"$g\"; printf 'LIVE_ERR_2\\n' >&2; exit 42";
        let mut child = harness.spawn_mote_exec(&[], remote_cmd);
        let mut sin = child.stdin.take().unwrap();
        let sout = child.stdout.take().unwrap();
        let serr = child.stderr.take().unwrap();

        let (out_tx, out_rx) = mpsc::channel::<String>();
        let (err_tx, err_rx) = mpsc::channel::<String>();
        let out_h = thread::spawn(move || {
            let mut r = BufReader::new(sout);
            let mut s = String::new();
            while r.read_line(&mut s).unwrap_or(0) > 0 {
                let _ = out_tx.send(s.clone());
                s.clear();
            }
        });
        let err_h = thread::spawn(move || {
            let mut r = BufReader::new(serr);
            let mut s = String::new();
            while r.read_line(&mut s).unwrap_or(0) > 0 {
                let _ = err_tx.send(s.clone());
                s.clear();
            }
        });

        // Both stdout and stderr chunk 1 MUST arrive while remote is still blocked on `read`!
        let o1 = out_rx
            .recv_timeout(Duration::from_secs(10))
            .expect("LIVE_OUT_1 did not arrive before exit");
        let e1 = err_rx
            .recv_timeout(Duration::from_secs(10))
            .expect("LIVE_ERR_1 did not arrive before exit");
        assert_eq!(o1, "LIVE_OUT_1\n");
        assert_eq!(e1, "LIVE_ERR_1\n");
        assert!(
            child.try_wait().unwrap().is_none(),
            "remote command should still be running before gate line is sent"
        );

        sin.write_all(b"RELEASE\n").unwrap();
        sin.flush().unwrap();
        drop(sin);

        let o2 = out_rx
            .recv_timeout(Duration::from_secs(10))
            .expect("LIVE_OUT_2 missing");
        let e2 = err_rx
            .recv_timeout(Duration::from_secs(10))
            .expect("LIVE_ERR_2 missing");
        assert_eq!(o2, "LIVE_OUT_2:RELEASE\n");
        assert_eq!(e2, "LIVE_ERR_2\n");

        let status = child.wait().unwrap();
        let _ = out_h.join();
        let _ = err_h.join();
        assert_eq!(status.code(), Some(42), "non-zero exit code must propagate");
    }

    // --- 3b. Early child exit while client pushes 8 MiB of stdin (EPIPE tolerance) ---
    {
        let remote_cmd = "printf 'EARLY_OUT\\n'; printf 'EARLY_ERR\\n' >&2; exit 17";
        let mut child = harness.spawn_mote_exec(&[], remote_cmd);
        let mut sin = child.stdin.take().unwrap();
        let mut sout = child.stdout.take().unwrap();
        let mut serr = child.stderr.take().unwrap();

        let in_h = thread::spawn(move || {
            let chunk = vec![b'X'; 65_536];
            for _ in 0..128 {
                if sin.write_all(&chunk).is_err() {
                    break;
                }
            }
        });
        let out_h = thread::spawn(move || {
            let mut b = Vec::new();
            let _ = sout.read_to_end(&mut b);
            String::from_utf8_lossy(&b).into_owned()
        });
        let err_h = thread::spawn(move || {
            let mut b = Vec::new();
            let _ = serr.read_to_end(&mut b);
            String::from_utf8_lossy(&b).into_owned()
        });

        let status = child.wait().unwrap();
        let _ = in_h.join();
        let out_s = out_h.join().unwrap();
        let err_s = err_h.join().unwrap();
        assert_eq!(
            status.code(),
            Some(17),
            "early exit code must propagate cleanly: out={out_s:?} err={err_s:?}"
        );
        assert_eq!(out_s, "EARLY_OUT\n");
        assert_eq!(err_s, "EARLY_ERR\n");
    }

    // --- 3c. Client disconnect terminates & reaps remote child (no zombies / no orphans) ---
    {
        let pid_file = harness.dir.join("remote_sleep.pid");
        let remote_cmd = format!(
            "echo $$ > '{}'; printf 'SLEEPING_NOW\\n'; sleep 60",
            pid_file.display()
        );
        let mut child = harness.spawn_mote_exec(&[], &remote_cmd);
        let _sin = child.stdin.take().unwrap();
        let sout = child.stdout.take().unwrap();

        let (tx, rx) = mpsc::channel::<String>();
        let out_h = thread::spawn(move || {
            let mut r = BufReader::new(sout);
            let mut s = String::new();
            if r.read_line(&mut s).unwrap_or(0) > 0 {
                let _ = tx.send(s);
            }
        });
        let marker = rx
            .recv_timeout(Duration::from_secs(10))
            .expect("remote sleep did not print STARTED marker");
        assert_eq!(marker, "SLEEPING_NOW\n");

        let remote_pid: libc::pid_t = fs::read_to_string(&pid_file)
            .expect("read remote pid file")
            .trim()
            .parse()
            .expect("parse remote pid");
        assert_eq!(
            unsafe { libc::kill(remote_pid, 0) },
            0,
            "remote process should be alive before client disconnect"
        );

        // Abruptly disconnect client!
        let _ = child.kill();
        let _ = child.wait();
        drop(_sin);
        let _ = out_h.join();

        // Remote child MUST be killed AND reaped (kill(pid, 0) returns -1/ESRCH; a zombie still returns 0!).
        let reap_dl = Instant::now() + Duration::from_secs(5);
        let mut reaped = false;
        while Instant::now() < reap_dl {
            let rc = unsafe { libc::kill(remote_pid, 0) };
            if rc != 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH) {
                reaped = true;
                break;
            }
            thread::sleep(Duration::from_millis(25));
        }
        assert!(
            reaped,
            "remote process pid={remote_pid} was not terminated and reaped after client disconnect!"
        );
    }

    // --- 3d. Restricted `--cmd-prefix` CA cert over `--privsep` MPS2 ---
    {
        let restricted_seed = [0x44; 32];
        let restricted_id = IdentityKey::from_seed(restricted_seed);
        let restricted_key_path = harness.dir.join("restricted_cli.key");
        fs::write(&restricted_key_path, hex_encode(&restricted_seed)).unwrap();

        let now_s = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let cert = MoteCert::issue(
            &harness.ca_id,
            restricted_id.public,
            9001,
            now_s.saturating_sub(60),
            now_s + 3600,
            CAP_EXEC,
            "wc",
        )
        .expect("issue restricted cmd-prefix cert");
        let cert_path = harness.dir.join("restricted_wc.cert");
        fs::write(&cert_path, cert.encode().unwrap()).unwrap();

        let spawn_restricted = |remote_cmd: &str| -> std::process::Child {
            use std::process::{Command, Stdio};
            Command::new(env!("CARGO_BIN_EXE_mote"))
                .args([
                    "-i",
                    restricted_key_path.to_str().unwrap(),
                    "--cert",
                    cert_path.to_str().unwrap(),
                    "--server-pub",
                    &harness.srv_pub_hex,
                    &harness.target(),
                    "--",
                    remote_cmd,
                ])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .expect("spawn restricted mote client")
        };

        // Allowed command (`wc -c`) streams 256 KiB cleanly via direct execvp over MPS2!
        let mut ok_child = spawn_restricted("wc -c");
        let mut sin = ok_child.stdin.take().unwrap();
        let mut sout = ok_child.stdout.take().unwrap();
        let mut serr = ok_child.stderr.take().unwrap();
        let payload = vec![b'Z'; 256 * 1024];
        let in_h = thread::spawn(move || {
            sin.write_all(&payload).unwrap();
        });
        let mut out_b = Vec::new();
        sout.read_to_end(&mut out_b).unwrap();
        let mut err_b = Vec::new();
        serr.read_to_end(&mut err_b).unwrap();
        let st = ok_child.wait().unwrap();
        in_h.join().unwrap();
        assert_eq!(
            st.code(),
            Some(0),
            "restricted wc -c failed: stderr={:?}",
            String::from_utf8_lossy(&err_b)
        );
        assert_eq!(String::from_utf8_lossy(&out_b).trim(), "262144");

        // Disallowed command (`id`) MUST be rejected!
        let bad_cmd = spawn_restricted("id").wait_with_output().unwrap();
        assert!(
            !bad_cmd.status.success(),
            "disallowed command must be rejected under --cmd-prefix"
        );

        // Shell metacharacter injection (`wc -c; id`) MUST be rejected fail-closed!
        let inj_cmd = spawn_restricted("wc -c; id").wait_with_output().unwrap();
        assert!(
            !inj_cmd.status.success(),
            "shell metacharacters must be rejected under --cmd-prefix"
        );
    }

    // --- 3e. Full-duplex 20 MiB echo (`cat`) exceeding 16 MiB on BOTH stdin AND stdout ---
    {
        const ECHO_BYTES: usize = 20 * 1024 * 1024;
        const BLK: usize = 64 * 1024;
        let mut block = vec![0u8; BLK];
        for (i, b) in block.iter_mut().enumerate() {
            *b = ((i.wrapping_mul(73).wrapping_add(5)) & 0xFF) as u8;
        }
        let expected_blk = block.clone();

        let mut child = harness.spawn_mote_exec(&[], "cat");
        let mut sin = child.stdin.take().unwrap();
        let mut sout = child.stdout.take().unwrap();
        let mut serr = child.stderr.take().unwrap();

        let in_h = thread::spawn(move || {
            for _ in 0..(ECHO_BYTES / BLK) {
                sin.write_all(&block).expect("write full-duplex cat chunk");
            }
        });
        let err_h = thread::spawn(move || {
            let mut b = Vec::new();
            let _ = serr.read_to_end(&mut b);
            b
        });

        let mut recv_buf = vec![0u8; BLK];
        let mut total_read = 0usize;
        while total_read < ECHO_BYTES {
            let n = sout.read(&mut recv_buf).expect("read echoed stdout");
            assert!(n > 0, "unexpected EOF on cat stdout at {total_read} bytes");
            for (j, &byte) in recv_buf[..n].iter().enumerate() {
                let expected = expected_blk[(total_read + j) % BLK];
                assert_eq!(byte, expected, "echo byte mismatch at offset {}", total_read + j);
            }
            total_read += n;
        }
        assert_eq!(sout.read(&mut recv_buf).unwrap(), 0, "expected EOF after 20 MiB");
        let st = child.wait().unwrap();
        in_h.join().unwrap();
        let err_b = err_h.join().unwrap();
        assert_eq!(
            st.code(),
            Some(0),
            "20 MiB full-duplex cat failed: stderr={:?}",
            String::from_utf8_lossy(&err_b)
        );
        assert!(err_b.is_empty());
    }
}

#[test]
fn p0_test4_mps2_broker_auth_and_direct_stream() {
    let stop = Arc::new(AtomicBool::new(false));
    let (broker, bh) = spawn_exec_broker(stop.clone()).expect("spawn exec broker");

    // 1. Bad bearer token MUST be rejected fail-closed on MPS2!
    let bad_tok = ExecBrokerClient {
        addr: broker.addr,
        token: Zeroizing::new([0xAA; 32]),
    };
    assert!(
        bad_tok.spawn_exec_stream("echo nope", false).is_err(),
        "MPS2 broker must reject invalid bearer token"
    );

    // 2. Non-loopback broker address MUST be rejected fail-closed on MPS2!
    let non_loopback = ExecBrokerClient {
        addr: "192.0.2.55:41234".parse().unwrap(),
        token: broker.token.clone(),
    };
    assert!(
        non_loopback.spawn_exec_stream("echo nope", false).is_err(),
        "MPS2 broker must reject non-loopback address"
    );

    // 3. Valid MPS2 streaming exec with stdin + stdout + exit code
    #[cfg(unix)]
    let cmd = "cat; exit 7";
    #[cfg(windows)]
    let cmd = "more & exit /b 7";

    let mut stream = broker
        .spawn_exec_stream(cmd, false)
        .expect("spawn MPS2 streaming exec");
    let msg = b"MPS2_STREAM_HELLO\n";
    let mut off = 0usize;
    let dl = Instant::now() + Duration::from_secs(5);
    while off < msg.len() && Instant::now() < dl {
        match stream.write_stdin_nonblocking(&msg[off..]) {
            Ok(n) => off += n,
            Err(_) => thread::sleep(Duration::from_millis(5)),
        }
    }
    assert_eq!(off, msg.len());
    stream.send_stdin_eof();

    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    let mut exit_code = None;
    let dl = Instant::now() + Duration::from_secs(5);
    while Instant::now() < dl {
        match stream.read_stdout_nonblocking(&mut buf) {
            Ok(n) if n > 0 => out.extend_from_slice(&buf[..n]),
            _ => {}
        }
        if let Some(c) = stream.try_wait() {
            exit_code = Some(c);
            while let Ok(n) = stream.read_stdout_nonblocking(&mut buf) {
                if n == 0 {
                    break;
                }
                out.extend_from_slice(&buf[..n]);
            }
            break;
        }
        thread::sleep(Duration::from_millis(5));
    }
    assert!(
        String::from_utf8_lossy(&out).contains("MPS2_STREAM_HELLO"),
        "expected MPS2_STREAM_HELLO in output, got {:?}",
        String::from_utf8_lossy(&out)
    );
    assert_eq!(exit_code, Some(7));

    drop(stream);
    stop.store(true, Ordering::Relaxed);
    let _ = bh.join();
}
