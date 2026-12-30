#!/usr/bin/env python3
"""Background fixture helper for VHS demos (runs hidden; screen shows only real mote commands)."""
import base64
import json
import os
from pathlib import Path
import re
import select
import signal
import socket
import subprocess
import sys
import time

IP = "127.0.0.1"


def free_udp():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind((IP, 0))
    p = s.getsockname()[1]
    s.close()
    return p


def free_tcp():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind((IP, 0))
    p = s.getsockname()[1]
    s.close()
    return p


def pub_line(key_path: str) -> str:
    out = subprocess.check_output(["mote", "id", "-i", key_path], text=True)
    for line in out.splitlines():
        if "Public key:" in line:
            return line.split("Public key:", 1)[1].strip()
    raise RuntimeError(f"could not read public key for {key_path}")


def pub_hex(key_path: str) -> str:
    line = pub_line(key_path)
    b64 = line.split()[1]
    return base64.b64decode(b64)[-32:].hex()


def wait_tcp(port: int, timeout: float = 5.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with socket.create_connection((IP, port), timeout=0.2):
                return
        except OSError:
            time.sleep(0.03)
    raise RuntimeError(f"TCP port {port} did not open in time")


def write_ssh_config(home: Path, alias: str, port: int, key_rel: str = ""):
    ssh_dir = home / ".ssh"
    ssh_dir.mkdir(mode=0o700, exist_ok=True)
    cfg = [f"Host {alias}", f"  HostName {IP}", f"  Port {port}"]
    if key_rel:
        cfg.append(f"  IdentityFile {key_rel}")
    (ssh_dir / "config").write_text("\n".join(cfg) + "\n")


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
    proc = subprocess.Popen(
        args,
        stdin=subprocess.DEVNULL,
        stdout=open(work / "daemon.log", "w"),
        stderr=subprocess.STDOUT,
        start_new_session=True,
    )
    (work / "daemon.pid").write_text(str(proc.pid))
    wait_tcp(tcp)
    return proc.pid


def cmd_init(scene: str):
    work = Path.cwd()
    (work / ".mote").mkdir(mode=0o700, exist_ok=True)
    (work / ".ssh").mkdir(mode=0o700, exist_ok=True)
    subprocess.run(["mote", "keygen", str(work / "host.key")], check=True, stdout=subprocess.DEVNULL)
    host_pub_line = pub_line(str(work / "host.key"))
    host_hex = pub_hex(str(work / "host.key"))
    udp = free_udp()
    tcp = free_tcp()

    (work / "app.tar").write_bytes(os.urandom(65536))
    (work / "authorized_keys").write_text("")

    if scene in ("hero", "pair"):
        # Write SSH config alias `prod` pointing to TCP port (used for exec/cp after pairing).
        write_ssh_config(work, "prod", tcp)
        print(f"export MOTE_UDP={udp}")
        print(f"export MOTE_TCP={tcp}")
        print(f"export HOST_PUB={host_hex}")
    elif scene == "grant":
        subprocess.run(["mote", "keygen", str(work / "ca.key")], check=True, stdout=subprocess.DEVNULL)
        (work / "ca.pub").write_text(pub_line(str(work / "ca.key")) + "\n")
        (work / ".ssh" / "known_hosts").write_text(f"[{IP}]:{tcp} {host_pub_line}\n")
        write_ssh_config(work, "prod", tcp)
        start_daemon(work, udp, tcp, None, work / "ca.pub")
        print(f"export MOTE_UDP={udp}")
        print(f"export MOTE_TCP={tcp}")
        print(f"export HOST_PUB={host_hex}")
    elif scene == "roam":
        subprocess.run(["mote", "keygen", str(work / ".mote" / "id_ed25519")], check=True, stdout=subprocess.DEVNULL)
        (work / "authorized_keys").write_text(pub_line(str(work / ".mote" / "id_ed25519")) + "\n")
        start_daemon(work, udp, tcp, work / "authorized_keys", None)
        relay_port = free_udp()
        # Start hidden UDP NAT-rebind relay in background; switches upstream source port after 3.2s
        relay_proc = subprocess.Popen(
            [sys.executable, str(work / "demo_env.py"), "relay", str(relay_port), str(udp), str(work / "relay.json")],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
        (work / "relay.pid").write_text(str(relay_proc.pid))
        (work / ".ssh" / "known_hosts").write_text(
            f"[{IP}]:{relay_port} {host_pub_line}\n[{IP}]:{tcp} {host_pub_line}\n"
        )
        write_ssh_config(work, "prod", relay_port)
        print(f"export MOTE_UDP={udp}")
        print(f"export MOTE_TCP={tcp}")
        print(f"export MOTE_RELAY={relay_port}")
        print(f"export HOST_PUB={host_hex}")
    else:
        raise SystemExit(f"unknown scene: {scene}")


def cmd_start_paired_daemon():
    work = Path.cwd()
    udp = int(os.environ["MOTE_UDP"])
    tcp = int(os.environ["MOTE_TCP"])
    if not (work / "authorized_keys").read_text().strip():
        raise RuntimeError("authorized_keys empty after pairing")
    start_daemon(work, udp, tcp, work / "authorized_keys", None)


def cmd_pair_bg():
    """Run mote pair visibly on stdout while writing extracted URI to pair.uri in background."""
    work = Path.cwd()
    udp = os.environ["MOTE_UDP"]
    tcp = os.environ["MOTE_TCP"]
    proc = subprocess.Popen(
        [
            "mote", "pair",
            "--host-key", str(work / "host.key"),
            "--auth", str(work / "authorized_keys"),
            "--bind", f"{IP}:0",
            "--udp-port", udp,
            "--tcp-port", tcp,
            "--yes",
        ],
        stderr=subprocess.PIPE,
        stdout=subprocess.DEVNULL,
        text=True,
        encoding="utf-8",
    )
    (work / "pair.pid").write_text(str(proc.pid))
    assert proc.stderr is not None
    for line in proc.stderr:
        sys.stdout.write(line)
        sys.stdout.flush()
        m = re.search(r"mote join '(mote://pair\?[^']+)'", line)
        if m:
            (work / "pair.uri").write_text(m.group(1))
            # Keep pair process alive in background until join connects!
            return


def cmd_relay(front_port: int, backend_udp: int, state_file: str):
    """Transparent UDP relay that migrates upstream source port when trigger file appears."""
    front = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    front.bind((IP, front_port))
    first = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    first.bind((IP, 0))
    second = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    second.bind((IP, 0))

    p1 = first.getsockname()[1]
    p2 = second.getsockname()[1]
    upstream = first
    client = None
    migrated = False
    trigger = Path(state_file).parent / "pid_before"
    Path(state_file).write_text(json.dumps({"p1": p1, "p2": p2, "migrated": False}))

    while True:
        if not migrated and trigger.exists():
            upstream = second
        r, _, _ = select.select([front, upstream], [], [], 0.05)
        for sock in r:
            data, addr = sock.recvfrom(65535)
            if sock is front:
                client = addr
                upstream.sendto(data, (IP, backend_udp))
            elif client and addr == (IP, backend_udp):
                if upstream is second and not migrated:
                    migrated = True
                    Path(state_file).write_text(json.dumps({"p1": p1, "p2": p2, "migrated": True}))
                front.sendto(data, client)


def cmd_verify(scene: str):
    work = Path.cwd()
    if scene in ("hero", "pair"):
        assert "ssh-ed25519" in (work / "authorized_keys").read_text(), "no key enrolled"
    elif scene == "grant":
        txt = (work / "audit.jsonl").read_text()
        assert "exec_denied" in txt, "expected exec_denied in audit.jsonl"
    elif scene == "roam":
        info = json.loads((work / "relay.json").read_text())
        assert info.get("migrated"), "UDP relay did not migrate"
        assert "udp_pty_open" in (work / "audit.jsonl").read_text(), "no udp_pty_open audit event"
        assert (work / "pid_before").read_text().strip() == (work / "pid_after").read_text().strip(), "shell PID changed!"
    marker = os.getenv("MOTE_DEMO_STATUS")
    if marker:
        Path(marker).write_text("ok\n")
    # Clean up background processes
    for pf in ("daemon.pid", "relay.pid", "pair.pid"):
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
    elif cmd == "start-paired-daemon":
        cmd_start_paired_daemon()
    elif cmd == "pair-bg":
        cmd_pair_bg()
    elif cmd == "relay":
        cmd_relay(int(sys.argv[2]), int(sys.argv[3]), sys.argv[4])
    elif cmd == "verify":
        cmd_verify(sys.argv[2])
    else:
        raise SystemExit(f"unknown cmd: {cmd}")
