#!/usr/bin/env python3
"""Drive real Mote clients against an ephemeral, loopback-only daemon."""
from contextlib import contextmanager
from pathlib import Path
import json
import os
import re
import select
import shlex
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time

IP = "127.0.0.1"


def show(args, delegated=False):
    prefix = 'MOTE_GRANT="$grant" ' if delegated else ""
    print("\033[36m$ " + prefix + shlex.join(["mote", *args]) + "\033[0m", flush=True)


def run(*args, capture=False, grant=None, check=True):
    show(args, delegated=grant is not None)
    env = os.environ if grant is None else {**os.environ, "MOTE_GRANT": grant}
    return subprocess.run(["mote", *args], env=env, check=check, timeout=45, text=True,
                          stdout=subprocess.PIPE if capture else None)


@contextmanager
def background(*args, **kwargs):
    show(args)
    proc = subprocess.Popen(["mote", *args], **kwargs)
    try:
        yield proc
    finally:
        if proc.poll() is None:
            proc.terminate()
            proc.wait(timeout=5)


def pause(seconds=1):
    if sys.stdout.isatty():
        time.sleep(seconds)


def key(name):
    result = run("keygen", name, capture=True)
    return result.stdout.strip().split("=")[1]


def pair(udp, tcp):
    with background("pair", "--key", "host", "--auth", "keys", "--bind", IP + ":0",
                    "--udp-port", str(udp), "--tcp-port", str(tcp), "--yes",
                    stderr=subprocess.PIPE, text=True, encoding="utf-8") as proc:
        for line in proc.stderr:
            print(line, end="", flush=True)
            match = re.search(r"mote join '(mote://pair\?[^']+)'", line)
            if match:
                pause(2)
                run("join", match[1], "--name", "loopback")
                break
        print(proc.communicate(timeout=5)[1], end="")
        if proc.returncode or not Path("keys").is_file():
            raise RuntimeError("pairing failed")
    run("auth", "list", "--auth", "keys")


def guardrail(endpoint, pin):
    public = run("id", "-i", "host", capture=True).stdout.split("Public key:")[-1].strip()
    Path(".ssh").mkdir(mode=0o700)
    Path(".ssh/known_hosts").write_text(f"[{IP}]:{endpoint.split(':')[1]} {public}\n")
    grant = run("grant", "--ca", "ca", "--ttl", "60", "--caps", "exec",
                "--cmd-prefix", "uname", capture=True).stdout.strip()
    run("grant", "inspect", grant=grant)
    pause()
    prefix = [endpoint, "--"]
    run(*prefix, "uname -s", grant=grant)
    pause()
    denied = run(*prefix, "id", grant=grant, check=False)
    events = [json.loads(line) for line in Path("audit.jsonl").read_text().splitlines()]
    if denied.returncode == 0 or not any(e["event"] == "exec_denied" and e["detail"] == "id"
                                         for e in events):
        raise RuntimeError("expected an audited command denial")
    for event in events:
        print(f'audit.jsonl   {event["event"]:<13} {event["detail"]}', flush=True)
    run("audit", "verify", "audit.jsonl", "--server-pub", pin)


def udp_socket():
    sock = socket.socket(type=socket.SOCK_DGRAM)
    sock.bind((IP, 0))
    return sock


def roam(udp, tcp, pin):
    # Changing the relay's upstream socket simulates a NAT rebinding. After
    # the switch, drop every reply to the old port. No keys enter the relay.
    done, migrated = threading.Event(), threading.Event()
    with udp_socket() as front, udp_socket() as first, udp_socket() as second:
        def relay():
            upstream, client = first, None
            while not done.is_set():
                if Path("rebind").exists():
                    upstream = second
                for sock in select.select([front, upstream], [], [], 0.05)[0]:
                    data, addr = sock.recvfrom(65535)
                    if sock is front:
                        client = addr
                        upstream.sendto(data, (IP, udp))
                    elif client and addr == (IP, udp):
                        if upstream is second:
                            migrated.set()
                        front.sendto(data, client)

        worker = threading.Thread(target=relay, daemon=True)
        worker.start()
        try:
            run("--server-pub", pin, "--tcp-port", str(tcp), "-s", "build",
                f"{IP}:{front.getsockname()[1]}")
        finally:
            done.set()
            worker.join()
        if (not migrated.is_set() or "udp_pty_open" not in Path("audit.jsonl").read_text()
                or Path("before").read_bytes() != Path("after").read_bytes()):
            raise RuntimeError("UDP session did not survive rebinding")
        print(f"UDP source port {first.getsockname()[1]} → {second.getsockname()[1]}"
              f"   shell PID {Path('after').read_text().strip()}")


def main(scene):
    marker = os.getenv("MOTE_DEMO_STATUS")
    with tempfile.TemporaryDirectory(prefix="mote-demo-") as tmp:
        os.chdir(tmp)
        path = os.environ["PATH"]
        os.environ.clear()
        os.environ.update(HOME=tmp, PATH=path, SHELL="/bin/sh", TERM="xterm-256color",
                          LANG="C.UTF-8", PS1="remote $ ")
        with udp_socket() as u, socket.socket() as t:
            t.bind((IP, 0))
            udp, tcp = u.getsockname()[1], t.getsockname()[1]
        endpoint = f"{IP}:{tcp}"
        pin = key("host")
        if scene == "pair":
            pair(udp, tcp)
            auth = ["--auth", "keys"]
        elif scene == "grant":
            Path("ca.pub").write_text(key("ca") + "\n")
            auth = ["--ca", "ca.pub"]
        elif scene == "roam":
            Path(".mote").mkdir(mode=0o700)
            Path("keys").write_text(key(".mote/id_ed25519") + "\n")
            auth = ["--auth", "keys"]
        else:
            raise ValueError("expected pair, roam or grant")
        with background("daemon", "--key", "host", *auth, "--udp", f"{IP}:{udp}",
                        "--tcp", endpoint, "--sandbox", "--shell", "/bin/sh",
                        "--audit-log", "audit.jsonl", stderr=subprocess.DEVNULL) as daemon:
            deadline = time.monotonic() + 5
            while True:
                try:
                    with socket.create_connection((IP, tcp), timeout=1):
                        break
                except OSError:
                    if daemon.poll() is not None or time.monotonic() > deadline:
                        raise RuntimeError("loopback daemon failed to start")
                    time.sleep(0.02)
            if scene == "pair":
                run(endpoint, "--", "uname -s")
            elif scene == "grant":
                guardrail(endpoint, pin)
            else:
                roam(udp, tcp, pin)
        os.chdir("..")
    if marker:
        Path(marker).touch()


if __name__ == "__main__":
    signal.signal(signal.SIGHUP, lambda *_: sys.exit(1))
    main(sys.argv[1])
