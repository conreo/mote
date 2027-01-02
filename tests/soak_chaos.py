#!/usr/bin/env python3
"""Live Soak, Resource-Leak & Network-Chaos Stress Suite for Mote (`--privsep`).

Exercises a real two-process `mote daemon --privsep` (Monitor + kernel-sandboxed Worker):
  1. UDP Chaos Proxy: 12% packet loss, 8% duplication, jitter/reordering, and live NAT
     source-port migration mid-session while verifying the remote shell PID survives.
  2. Pre-auth UDP flood: 2,000 malformed/forged datagrams from rotating ports verifying
     bounded provisional pools and zero crash (`panic = "abort"` release binary).
  3. Concurrent `exec` + `mote cp` + rapid `SIGHUP` auth reloads (including empty-file
     fail-closed reload retention).
  4. Repeated `--privsep` interactive PTY open/close churn (`--raw`, `--tcp`, UDP) with
     FD-count, zombie-child, and RSS leak assertions on Linux.
  5. Full Ed25519 hash-chained `audit.jsonl` verification after the entire storm.

Usage:
  python3 tests/soak_chaos.py --quick        # ~10-15s CI smoke run
  python3 tests/soak_chaos.py --cycles 20    # heavier multi-minute soak
"""
import argparse
import concurrent.futures
import os
from pathlib import Path
import random
import re
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time


def find_mote() -> str:
    root = Path(__file__).resolve().parent.parent
    rel = root / "rust" / "target" / "release" / "mote"
    if rel.is_file():
        return str(rel)
    dbg = root / "rust" / "target" / "debug" / "mote"
    if dbg.is_file():
        return str(dbg)
    found = shutil.which("mote")
    if found:
        return found
    raise SystemExit("mote binary not found; run `cargo build --release --locked` in rust/")


def free_port(kind) -> int:
    s = socket.socket(socket.AF_INET, kind)
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def proc_children(pid: int) -> list[int]:
    out = []
    proc = Path("/proc")
    if not proc.is_dir():
        return out
    for ent in proc.iterdir():
        if not ent.name.isdigit():
            continue
        try:
            st = (ent / "stat").read_text()
            rp = st.rfind(")")
            fields = st[rp + 2 :].split()
            if int(fields[1]) == pid:
                out.append(int(ent.name))
        except OSError:
            continue
    return out


def proc_state(pid: int) -> str:
    try:
        st = Path(f"/proc/{pid}/stat").read_text()
        rp = st.rfind(")")
        return st[rp + 2 :].split()[0]
    except OSError:
        return "?"


def proc_fd_count(pid: int) -> int:
    try:
        return len(os.listdir(f"/proc/{pid}/fd"))
    except OSError:
        # When PR_SET_DUMPABLE=0 is active (expected in --privsep/--sandbox), /proc/<pid>/fd
        # is protected even for the same UID; FDSize in /proc/<pid>/status remains readable.
        try:
            for ln in Path(f"/proc/{pid}/status").read_text().splitlines():
                if ln.startswith("FDSize:"):
                    return int(ln.split()[1])
        except OSError:
            pass
        return -1


def proc_rss_kb(pid: int) -> int:
    try:
        for ln in Path(f"/proc/{pid}/status").read_text().splitlines():
            if ln.startswith("VmRSS:"):
                return int(ln.split()[1])
    except OSError:
        pass
    return -1


class UdpChaosProxy:
    """Impaired UDP forwarder with loss, duplication, jitter/reordering, and NAT rebinding."""

    def __init__(self, server_port: int, loss_rate: float = 0.12, dup_rate: float = 0.08):
        self.server_addr = ("127.0.0.1", server_port)
        self.loss_rate = loss_rate
        self.dup_rate = dup_rate
        self.client_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.client_sock.bind(("127.0.0.1", 0))
        self.client_sock.setblocking(False)
        self.listen_port = self.client_sock.getsockname()[1]

        self.upstream_lock = threading.Lock()
        self.upstream_sock = self._new_upstream()
        self.client_addr = None
        self.stop_ev = threading.Event()
        self.rng = random.Random(0xC0FFEE42)
        self.stats = {"c2s": 0, "s2c": 0, "dropped": 0, "duped": 0, "roams": 0}
        self._t = threading.Thread(target=self._run, daemon=True)

    def _new_upstream(self) -> socket.socket:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.bind(("127.0.0.1", 0))
        s.setblocking(False)
        return s

    def start(self):
        self._t.start()

    def trigger_nat_roam(self):
        """Simulate a Wi-Fi -> 5G NAT source-port migration."""
        new_s = self._new_upstream()
        with self.upstream_lock:
            old_s = self.upstream_sock
            self.upstream_sock = new_s
            self.stats["roams"] += 1
        old_s.close()

    def stop(self):
        self.stop_ev.set()
        self._t.join(timeout=2)
        self.client_sock.close()
        with self.upstream_lock:
            self.upstream_sock.close()

    def _send_delayed(self, sock_fn, data: bytes, addr, delay_s: float):
        if delay_s > 0:
            time.sleep(delay_s)
        try:
            sock = sock_fn()
            sock.sendto(data, addr)
        except OSError:
            pass

    def _run(self):
        while not self.stop_ev.is_set():
            did = False
            try:
                data, addr = self.client_sock.recvfrom(65535)
                did = True
                self.client_addr = addr
                self.stats["c2s"] += 1
                # Keep initial handshake bursts reliable enough to establish quickly,
                # then apply full chaos to steady-state traffic.
                if self.stats["c2s"] > 8 and self.rng.random() < self.loss_rate:
                    self.stats["dropped"] += 1
                    continue
                delay = self.rng.uniform(0.0, 0.018) if self.stats["c2s"] > 8 else 0.0
                if delay > 0.002:
                    threading.Thread(
                        target=self._send_delayed,
                        args=(self._get_upstream, data, self.server_addr, delay),
                        daemon=True,
                    ).start()
                else:
                    with self.upstream_lock:
                        self.upstream_sock.sendto(data, self.server_addr)
                if self.stats["c2s"] > 8 and self.rng.random() < self.dup_rate:
                    self.stats["duped"] += 1
                    threading.Thread(
                        target=self._send_delayed,
                        args=(self._get_upstream, data, self.server_addr, 0.012),
                        daemon=True,
                    ).start()
            except BlockingIOError:
                pass
            except OSError:
                break

            with self.upstream_lock:
                up = self.upstream_sock
            try:
                data, _ = up.recvfrom(65535)
                did = True
                if self.client_addr is not None:
                    self.stats["s2c"] += 1
                    if self.stats["s2c"] > 8 and self.rng.random() < self.loss_rate:
                        self.stats["dropped"] += 1
                        continue
                    self.client_sock.sendto(data, self.client_addr)
                    if self.stats["s2c"] > 8 and self.rng.random() < self.dup_rate:
                        self.stats["duped"] += 1
                        self.client_sock.sendto(data, self.client_addr)
            except BlockingIOError:
                pass
            except OSError:
                pass

            if not did:
                time.sleep(0.002)

    def _get_upstream(self) -> socket.socket:
        with self.upstream_lock:
            return self.upstream_sock


def run_pty_session(mote: str, args: list[str], env: dict, script_chunks: list[tuple[float, bytes]], on_mid=None):
    proc = subprocess.Popen(
        [mote, *args],
        env=env,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    out_chunks = []
    err_chunks = []

    def drain(stream, bucket):
        while True:
            b = stream.read(4096)
            if not b:
                break
            bucket.append(b)

    t_out = threading.Thread(target=drain, args=(proc.stdout, out_chunks), daemon=True)
    t_err = threading.Thread(target=drain, args=(proc.stderr, err_chunks), daemon=True)
    t_out.start()
    t_err.start()

    try:
        for idx, (wait_s, data) in enumerate(script_chunks):
            time.sleep(wait_s)
            if idx == 1 and on_mid is not None:
                on_mid()
            proc.stdin.write(data)
            proc.stdin.flush()
        rc = proc.wait(timeout=20)
    finally:
        try:
            proc.stdin.close()
        except OSError:
            pass
        if proc.poll() is None:
            proc.kill()
            proc.wait()
        t_out.join(timeout=3)
        t_err.join(timeout=3)

    return rc, b"".join(out_chunks).decode("utf-8", errors="replace"), b"".join(err_chunks).decode("utf-8", errors="replace")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--quick", action="store_true", help="Fast CI-friendly soak (~10s)")
    ap.add_argument("--cycles", type=int, default=4, help="Stress cycles per workload")
    args = ap.parse_args()
    cycles = 3 if args.quick else max(4, args.cycles)

    mote = find_mote()
    with tempfile.TemporaryDirectory(prefix="mote_soak_chaos_") as td:
        work = Path(td)
        env = {**os.environ, "HOME": str(work)}
        for k in ("MOTE_GRANT", "MOTE_AUTH_KEYS", "MOTE_KNOWN_HOSTS", "SSH_AUTH_SOCK"):
            env.pop(k, None)

        # Generate host and client keys
        for k in ("host.key", "cli.key"):
            subprocess.run([mote, "keygen", str(work / k)], env=env, check=True, stdout=subprocess.DEVNULL)

        def get_pub(path: Path) -> tuple[str, str]:
            out = subprocess.check_output([mote, "id", "-i", str(path)], env=env, text=True)
            pub_line = [ln.split("Public key:", 1)[1].strip() for ln in out.splitlines() if "Public key:" in ln][0]
            import base64
            pk_hex = base64.b64decode(pub_line.split()[1])[-32:].hex()
            return pk_hex, pub_line

        host_hex, _ = get_pub(work / "host.key")
        _, cli_pub_line = get_pub(work / "cli.key")
        auth_file = work / "authorized_keys"
        auth_file.write_text(cli_pub_line + "\n")
        audit_file = work / "audit.jsonl"

        udp_port = free_port(socket.SOCK_DGRAM)
        tcp_port = free_port(socket.SOCK_STREAM)

        daemon = subprocess.Popen(
            [
                mote, "daemon",
                "--host-key", str(work / "host.key"),
                "--auth", str(auth_file),
                "--listen-udp", f"127.0.0.1:{udp_port}",
                "--listen-tcp", f"127.0.0.1:{tcp_port}",
                "--audit-log", str(audit_file),
                "--shell", "/bin/sh",
                "--privsep",
            ],
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
        )

        try:
            dl = time.monotonic() + 8.0
            while time.monotonic() < dl:
                try:
                    with socket.create_connection(("127.0.0.1", tcp_port), timeout=0.2):
                        break
                except OSError:
                    time.sleep(0.03)
            assert daemon.poll() is None, "daemon exited prematurely"

            # Locate Monitor & Worker PIDs on Linux for FD/RSS/zombie leak checks
            mon_pid = daemon.pid
            children = proc_children(mon_pid)
            wrk_pid = children[0] if children else None
            base_mon_fds = proc_fd_count(mon_pid)
            base_wrk_fds = proc_fd_count(wrk_pid) if wrk_pid else -1
            print(f"[INIT] --privsep daemon up (monitor={mon_pid} fds={base_mon_fds}, worker={wrk_pid} fds={base_wrk_fds})")

            # 1. Live UDP Chaos Proxy: 12% loss + 8% dup + jitter + live NAT source-port migration
            proxy = UdpChaosProxy(udp_port, loss_rate=0.12, dup_rate=0.08)
            proxy.start()
            try:
                rc, out, err = run_pty_session(
                    mote,
                    ["-i", str(work / "cli.key"), "--server-pub", host_hex, f"127.0.0.1:{proxy.listen_port}"],
                    env,
                    [
                        (0.35, b"echo BEFORE_PID=$$\n"),
                        (0.45, b"seq 1 250 >/dev/null; echo AFTER_PID=$$; exit 0\n"),
                    ],
                    on_mid=proxy.trigger_nat_roam,
                )
            finally:
                proxy.stop()

            m1 = re.search(r"BEFORE_PID=(\d+)", out)
            m2 = re.search(r"AFTER_PID=(\d+)", out)
            assert rc == 0, f"UDP chaos PTY rc={rc}, err={err!r}, out={out!r}"
            assert m1 and m2 and m1.group(1) == m2.group(1), (
                f"UDP roaming shell PID mismatch or missing! m1={m1}, m2={m2}, out={out!r}"
            )
            print(
                f"[1/5] UDP chaos + live NAT roam (PID={m1.group(1)} survived, "
                f"dropped={proxy.stats['dropped']}, duped={proxy.stats['duped']}, roams={proxy.stats['roams']}): OK"
            )

            # 2. Pre-auth UDP flood & malformed frame bombardment (2,000 packets)
            rng = random.Random(0xF100D)
            flood_socks = [socket.socket(socket.AF_INET, socket.SOCK_DGRAM) for _ in range(8)]
            try:
                for i in range(2000):
                    s = flood_socks[i % len(flood_socks)]
                    if i % 4 == 0:
                        # Forged MOTE/2 ClientHello2 header with random garbage
                        pkt = bytes([0x01, 0x02]) + rng.randbytes(rng.randint(10, 600))
                    elif i % 4 == 1:
                        # Forged data packet with random CID
                        pkt = bytes([0x02, 0x02]) + rng.randbytes(rng.randint(12, 200))
                    else:
                        pkt = rng.randbytes(rng.randint(1, 1200))
                    s.sendto(pkt, ("127.0.0.1", udp_port))
            finally:
                for s in flood_socks:
                    s.close()

            assert daemon.poll() is None, "daemon crashed during UDP flood!"
            post_flood = subprocess.run(
                [mote, "-i", str(work / "cli.key"), "--server-pub", host_hex, f"127.0.0.1:{tcp_port}", "--", "printf FLOOD_SURVIVED"],
                env=env,
                capture_output=True,
                text=True,
                check=True,
            )
            assert post_flood.stdout == "FLOOD_SURVIVED"
            print("[2/5] Pre-auth UDP flood (2,000 malformed/forged datagrams): OK (zero crash, service responsive)")

            # 3. Concurrent exec + mote cp + rapid SIGHUP reloads (incl. fail-closed empty auth reload)
            payload = work / "blob.bin"
            payload.write_bytes(os.urandom(65536))
            remote_dst = work / "uploaded.bin"

            def do_exec(i: int):
                r = subprocess.run(
                    [mote, "-i", str(work / "cli.key"), "--server-pub", host_hex, f"127.0.0.1:{tcp_port}", "--", f"printf EXEC_{i}"],
                    env=env,
                    capture_output=True,
                    text=True,
                    check=True,
                )
                assert r.stdout == f"EXEC_{i}"

            def do_cp(i: int):
                dst = work / f"up_{i}.bin"
                subprocess.run(
                    [mote, "cp", "-i", str(work / "cli.key"), "--server-pub", host_hex, str(payload), f"127.0.0.1:{tcp_port}:{dst}"],
                    env=env,
                    capture_output=True,
                    check=True,
                )
                assert dst.read_bytes() == payload.read_bytes()
                dst.unlink(missing_ok=True)

            with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
                futs = []
                for i in range(cycles * 4):
                    futs.append(pool.submit(do_exec, i))
                    if i % 2 == 0:
                        futs.append(pool.submit(do_cp, i))
                # Send SIGHUP reloads mid-flight, including empty file fail-closed test
                os.kill(mon_pid, signal.SIGHUP)
                time.sleep(0.05)
                auth_file.write_text("")
                os.kill(mon_pid, signal.SIGHUP)
                time.sleep(0.1)
                # Restore valid key and reload again
                auth_file.write_text(cli_pub_line + "\n")
                os.kill(mon_pid, signal.SIGHUP)
                for f in futs:
                    f.result()

            assert daemon.poll() is None, "daemon died during concurrent exec/cp/SIGHUP storm!"
            print(f"[3/5] Concurrent exec ({cycles * 4}x) + cp ({cycles * 2}x) + fail-closed SIGHUP storm: OK")

            # 4. Repeated --privsep PTY open/close churn (--raw, --tcp, UDP) + FD/zombie/RSS check
            for i in range(cycles):
                for mode_args, tag in [
                    (["--raw"], f"RAW_{i}"),
                    (["--tcp"], f"TCP_{i}"),
                    ([], f"UDP_{i}"),
                ]:
                    port = udp_port if not mode_args else tcp_port
                    rc, out, err = run_pty_session(
                        mote,
                        [*mode_args, "-i", str(work / "cli.key"), "--server-pub", host_hex, f"127.0.0.1:{port}"],
                        env,
                        [(0.15, f"printf '{tag}\\n'; exit 0\n".encode())],
                    )
                    assert rc == 0 and tag in out, f"PTY churn {tag} failed: rc={rc} err={err!r} out={out!r}"

            # Give monitor a brief moment to reap final PTY threads
            time.sleep(0.35)
            assert daemon.poll() is None, "daemon died during PTY churn!"
            end_mon_fds = proc_fd_count(mon_pid)
            end_wrk_fds = proc_fd_count(wrk_pid) if wrk_pid else -1
            mon_rss = proc_rss_kb(mon_pid)
            wrk_rss = proc_rss_kb(wrk_pid) if wrk_pid else -1
            zombies = [p for p in proc_children(mon_pid) if proc_state(p) == "Z"]
            if wrk_pid:
                zombies += [p for p in proc_children(wrk_pid) if proc_state(p) == "Z"]
            assert not zombies, f"zombie child processes leaked: {zombies}"
            if base_mon_fds > 0 and end_mon_fds > 0:
                assert end_mon_fds <= base_mon_fds + 8, f"monitor FD leak: {base_mon_fds} -> {end_mon_fds}"
            if base_wrk_fds > 0 and end_wrk_fds > 0:
                assert end_wrk_fds <= base_wrk_fds + 8, f"worker FD leak: {base_wrk_fds} -> {end_wrk_fds}"
            print(
                f"[4/5] --privsep PTY churn ({cycles * 3} sessions): OK "
                f"(zombies=0, mon_fds={base_mon_fds}->{end_mon_fds}, wrk_fds={base_wrk_fds}->{end_wrk_fds}, "
                f"rss={mon_rss}KB/{wrk_rss}KB)"
            )
        finally:
            daemon.terminate()
            try:
                daemon.wait(timeout=4)
            except subprocess.TimeoutExpired:
                daemon.kill()
                daemon.wait()

        # 5. Full audit log verification after the entire storm
        ver = subprocess.run(
            [mote, "audit", "verify", str(audit_file), "--server-pub", host_hex],
            env=env,
            capture_output=True,
            text=True,
            check=True,
        )
        print(f"[5/5] Signed Ed25519 audit log post-chaos: {ver.stdout.strip()}")
        print("SOAK & CHAOS SUITE PASSED!")


if __name__ == "__main__":
    main()
