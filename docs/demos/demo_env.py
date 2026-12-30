#!/usr/bin/env python3
"""Minimal hidden loopback daemon fixture for realistic VHS terminal demos."""
import base64
import os
from pathlib import Path
import signal
import socket
import subprocess
import sys
import time

IP = "127.0.0.1"


def find_shared_port() -> int:
    for _ in range(64):
        st = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            st.bind((IP, 0))
            port = st.getsockname()[1]
            su = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            try:
                su.bind((IP, port))
                su.close()
                st.close()
                return port
            except OSError:
                su.close()
        finally:
            try:
                st.close()
            except OSError:
                pass
    raise RuntimeError("failed to bind shared loopback UDP/TCP port")


def pub_line(key_path: str) -> str:
    out = subprocess.check_output(["mote", "id", "-i", key_path], text=True)
    for line in out.splitlines():
        if "Public key:" in line:
            return line.split("Public key:", 1)[1].strip()
    raise RuntimeError(f"missing public key for {key_path}")


def pub_hex(key_path: str) -> str:
    b64 = pub_line(key_path).split()[1]
    return base64.b64decode(b64)[-32:].hex()


def wait_tcp(port: int, timeout: float = 5.0):
    dl = time.monotonic() + timeout
    while time.monotonic() < dl:
        try:
            with socket.create_connection((IP, port), timeout=0.2):
                return
        except OSError:
            time.sleep(0.03)
    raise RuntimeError(f"port {port} did not open")


def write_ssh_config(work: Path, alias: str, port: int | None = None):
    ssh_dir = work / ".ssh"
    ssh_dir.mkdir(mode=0o700, exist_ok=True)
    lines = [f"Host {alias}", f"  HostName {IP}"]
    if port is not None and port not in (4242, 4443):
        lines.append(f"  Port {port}")
    (ssh_dir / "config").write_text("\n".join(lines) + "\n")


def start_daemon(work: Path, udp: int, tcp: int, auth_file: Path | None, ca_file: Path | None):
    args = [
        "mote", "daemon",
        "--host-key", str(work / "host.key"),
        "--listen-udp", f"{IP}:{udp}",
        "--listen-tcp", f"{IP}:{tcp}",
        "--sandbox",
        "--shell", "/bin/sh",
        "--audit-log", str(work / "audit.jsonl"),
    ]
    if auth_file is not None:
        args += ["--auth", str(auth_file)]
    if ca_file is not None:
        args += ["--trusted-ca", str(ca_file)]
    env = {**os.environ, "PS1": "prod$ "}
    proc = subprocess.Popen(
        args,
        env=env,
        stdin=subprocess.DEVNULL,
        stdout=open(work / "daemon.log", "w"),
        stderr=subprocess.STDOUT,
        start_new_session=True,
    )
    (work / "daemon.pid").write_text(str(proc.pid))
    wait_tcp(tcp)


def cmd_init(scene: str):
    work = Path.cwd()
    (work / ".mote").mkdir(mode=0o700, exist_ok=True)
    (work / ".ssh").mkdir(mode=0o700, exist_ok=True)
    subprocess.run(["mote", "keygen", str(work / "host.key")], check=True, stdout=subprocess.DEVNULL)
    host_pub = pub_line(str(work / "host.key"))
    host_hex = pub_hex(str(work / "host.key"))

    if scene == "basic":
        port = find_shared_port()
        subprocess.run(["mote", "keygen", str(work / ".mote" / "id_ed25519")], check=True, stdout=subprocess.DEVNULL)
        (work / "authorized_keys").write_text(pub_line(str(work / ".mote" / "id_ed25519")) + "\n")
        (work / ".ssh" / "known_hosts").write_text(f"[{IP}]:{port} {host_pub}\n")
        (work / "app.tar").write_bytes(os.urandom(131072))
        Path("/tmp/mote-demo-app.tar").unlink(missing_ok=True)
        write_ssh_config(work, "prod", port)
        start_daemon(work, port, port, work / "authorized_keys", None)
        print(f"export MOTE_PORT={port}")
    elif scene == "pair":
        port = find_shared_port()
        (work / "authorized_keys").write_text("")
        write_ssh_config(work, "prod", port)
        watcher = subprocess.Popen(
            [sys.executable, str(work / "demo_env.py"), "watch-pair", str(port)],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
        (work / "watcher.pid").write_text(str(watcher.pid))
        print(f"export MOTE_PORT={port}")
    elif scene == "grant":
        port = find_shared_port()
        subprocess.run(["mote", "keygen", str(work / "ca.key")], check=True, stdout=subprocess.DEVNULL)
        (work / "ca.pub").write_text(pub_line(str(work / "ca.key")) + "\n")
        (work / ".ssh" / "known_hosts").write_text(f"[{IP}]:{port} {host_pub}\n")
        write_ssh_config(work, "prod", port)
        start_daemon(work, port, port, None, work / "ca.pub")
        print(f"export MOTE_PORT={port}")
        print(f"export HOST_PUB={host_hex}")
    else:
        raise SystemExit(f"unknown scene: {scene}")


def cmd_watch_pair(port: int):
    work = Path.cwd()
    auth = work / "authorized_keys"
    dl = time.monotonic() + 30.0
    while time.monotonic() < dl:
        if auth.exists() and "ssh-ed25519" in auth.read_text():
            start_daemon(work, port, port, auth, None)
            return
        time.sleep(0.05)


def cmd_verify(scene: str):
    work = Path.cwd()
    if scene == "basic":
        uploaded = Path("/tmp/mote-demo-app.tar")
        assert uploaded.is_file(), "cp upload missing"
        uploaded.unlink(missing_ok=True)
        assert "udp_pty_open" in (work / "audit.jsonl").read_text(), "udp shell did not open"
    elif scene == "pair":
        assert "ssh-ed25519" in (work / "authorized_keys").read_text(), "pairing did not write key"
        assert '"event":"exec"' in (work / "audit.jsonl").read_text(), "post-pair exec did not run"
    elif scene == "grant":
        assert "exec_denied" in (work / "audit.jsonl").read_text(), "grant denial missing from audit"
    marker = os.getenv("MOTE_DEMO_STATUS")
    if marker:
        Path(marker).write_text("ok\n")
    for pf in ("daemon.pid", "watcher.pid"):
        p = work / pf
        if p.exists():
            try:
                os.kill(int(p.read_text().strip()), signal.SIGTERM)
            except Exception:
                pass


if __name__ == "__main__":
    cmd = sys.argv[1]
    if cmd == "init":
        cmd_init(sys.argv[2])
    elif cmd == "watch-pair":
        cmd_watch_pair(int(sys.argv[2]))
    elif cmd == "verify":
        cmd_verify(sys.argv[2])
    else:
        raise SystemExit(f"unknown cmd: {cmd}")
