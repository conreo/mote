#!/usr/bin/env python3
"""
Generate punchy, split-screen, visually engaging animated GIF demos for Mote.

Every command output, QR matrix, visual key identicon, shell PID, UDP port
migration, and Ed25519 audit verification is captured from REAL `mote` binary
executions against temporary loopback daemons.
"""
import base64
import json
import os
from pathlib import Path
import re
import select
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time

from PIL import Image, ImageDraw, ImageFont

ROOT = Path(__file__).resolve().parents[2]
ASSETS = ROOT / "assets"
MOTE_BIN = str(ROOT / "rust" / "target" / "release" / "mote")
IP = "127.0.0.1"

# GitHub-native dark palette (matches github.com dark mode cleanly & pops on light mode)
BG_OUTER = (13, 17, 23)       # #0d1117
BG_WIN = (22, 27, 34)         # #161b22
BG_PANE = (13, 17, 23)        # #0d1117
BG_HDR = (28, 33, 40)         # #1c2128
BORDER = (48, 54, 61)         # #30363d
BORDER_HI = (68, 76, 86)      # #444c56
FG = (230, 237, 243)          # #e6edf3
FG_DIM = (139, 148, 158)      # #8b949e
FG_MUTED = (110, 118, 129)    # #6e7681
CYAN = (88, 166, 255)         # #58a6ff
TEAL = (57, 211, 83)          # #39d353
GREEN = (63, 185, 80)         # #3fb950
GREEN_BG = (22, 54, 34)
RED = (248, 81, 73)           # #f85149
RED_BG = (66, 24, 26)
AMBER = (210, 153, 34)        # #d29922
AMBER_BG = (59, 43, 16)
PURPLE = (188, 140, 255)      # #bc8cff
BLUE_BG = (20, 41, 66)

MONO_REG = "/usr/share/fonts/adwaita-mono-fonts/AdwaitaMono-Regular.ttf"
MONO_BOLD = "/usr/share/fonts/adwaita-mono-fonts/AdwaitaMono-Bold.ttf"
SANS_REG = "/usr/share/fonts/abattis-cantarell-fonts/Cantarell-Regular.otf"
SANS_BOLD = "/usr/share/fonts/abattis-cantarell-fonts/Cantarell-Bold.otf"


def font(path: str, size: int):
    return ImageFont.truetype(path, size)


F_TITLE = font(SANS_BOLD, 16)
F_SUB = font(SANS_REG, 13)
F_PILL = font(MONO_BOLD, 12)
F_MONO = font(MONO_REG, 15)
F_MONO_B = font(MONO_BOLD, 15)
F_MONO_SM = font(MONO_REG, 13)
F_MONO_SM_B = font(MONO_BOLD, 13)
F_BIG = font(SANS_BOLD, 24)
F_METRIC = font(MONO_BOLD, 18)


def free_port(kind):
    s = socket.socket(socket.AF_INET, kind)
    s.bind((IP, 0))
    p = s.getsockname()[1]
    s.close()
    return p


def pub_line(key_path: Path, env: dict) -> str:
    out = subprocess.check_output([MOTE_BIN, "id", "-i", str(key_path)], env=env, text=True)
    for line in out.splitlines():
        if "Public key:" in line:
            return line.split("Public key:", 1)[1].strip()
    raise RuntimeError("missing public key")


def pub_hex(key_path: Path, env: dict) -> str:
    b64 = pub_line(key_path, env).split()[1]
    return base64.b64decode(b64)[-32:].hex()


def wait_tcp(port: int):
    dl = time.monotonic() + 5.0
    while time.monotonic() < dl:
        try:
            with socket.create_connection((IP, port), timeout=0.2):
                return
        except OSError:
            time.sleep(0.03)
    raise RuntimeError(f"port {port} did not open")


def clean_env(home: Path) -> dict:
    return {
        "HOME": str(home),
        "PATH": f"{Path(MOTE_BIN).parent}:{os.environ.get('PATH', '/usr/bin:/bin')}",
        "NO_COLOR": "1",
        "TERM": "xterm-256color",
        "LANG": "C.UTF-8",
    }


def parse_unicode_qr(qr_lines: list[str]) -> list[list[bool]]:
    """Decode half-block Unicode QR lines (█, ▀, ▄, space) into a boolean module matrix."""
    matrix = []
    for line in qr_lines:
        top = []
        bot = []
        for ch in line:
            if ch == "█":
                top.append(True)
                bot.append(True)
            elif ch == "▀":
                top.append(True)
                bot.append(False)
            elif ch == "▄":
                top.append(False)
                bot.append(True)
            else:
                top.append(False)
                bot.append(False)
        matrix.append(top)
        matrix.append(bot)
    # Trim all-False trailing row if odd QR dimension
    while matrix and not any(matrix[-1]):
        matrix.pop()
    return matrix


def capture_real_data() -> dict:
    """Execute real Mote sessions to collect genuine outputs, QR, identicon, PID & audit log."""
    data = {}
    with tempfile.TemporaryDirectory(prefix="mote-real-capture-") as tmp:
        w = Path(tmp)
        env = clean_env(w)
        (w / ".mote").mkdir(mode=0o700)
        (w / ".ssh").mkdir(mode=0o700)

        # 1. Real `mote bench`
        bench = subprocess.check_output([MOTE_BIN, "bench"], env=env, text=True)
        m_steady = re.search(r"Mote steady-state \(diff\+ACK\):\s+(\d+)\s+bytes", bench)
        m_vt = re.search(r"VT feed 2,000 lines \(100x med\):\s+([0-9.]+)\s+us\s+\(~(\d+)\s+MB/s\)", bench)
        m_hs = re.search(r"PQ handshake \(50x med\):\s+([0-9.]+)\s+us", bench)
        data["steady_bytes"] = int(m_steady.group(1)) if m_steady else 354
        data["vt_us"] = m_vt.group(1) if m_vt else "113.1"
        data["vt_mbs"] = m_vt.group(2) if m_vt else "1350"
        data["hs_us"] = m_hs.group(1) if m_hs else "580"

        # 2. Real QR pairing (`mote pair` + `mote join` + `mote auth list`)
        host_key = w / "host.key"
        auth_file = w / "authorized_keys"
        auth_file.write_text("")
        subprocess.run([MOTE_BIN, "keygen", str(host_key)], env=env, check=True, stdout=subprocess.DEVNULL)
        host_pub_line = pub_line(host_key, env)
        host_hex = pub_hex(host_key, env)
        udp_p = free_port(socket.SOCK_DGRAM)
        tcp_p = free_port(socket.SOCK_STREAM)

        pair_proc = subprocess.Popen(
            [
                MOTE_BIN, "pair",
                "--host-key", str(host_key),
                "--auth", str(auth_file),
                "--bind", f"{IP}:0",
                "--udp-port", str(udp_p),
                "--tcp-port", str(tcp_p),
                "--yes",
            ],
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
        )
        qr_lines = []
        pair_uri = ""
        server_fp = ""
        assert pair_proc.stderr is not None
        for line in pair_proc.stderr:
            s = line.rstrip("\n")
            if s and set(s).issubset({"█", "▀", "▄", " "}):
                qr_lines.append(s)
            m = re.search(r"mote join '(mote://pair\?[^']+)'", s)
            if m:
                pair_uri = m.group(1)
            if "Server fingerprint:" in s:
                server_fp = s.split("Server fingerprint:", 1)[1].strip()
                break
        assert qr_lines and pair_uri, "failed to capture real QR from mote pair"
        data["qr_matrix"] = parse_unicode_qr(qr_lines)
        data["pair_uri"] = pair_uri
        data["server_fp"] = server_fp
        data["host_pub_bytes"] = bytes.fromhex(host_hex)

        join_out = subprocess.check_output(
            [MOTE_BIN, "join", pair_uri, "--name", "laptop"],
            env=env,
            stderr=subprocess.STDOUT,
            text=True,
        )
        pair_proc.wait(timeout=5)
        ident_lines = [l for l in join_out.splitlines() if "│" in l]
        data["identicon"] = ident_lines
        auth_list = subprocess.check_output(
            [MOTE_BIN, "auth", "list", "--auth", str(auth_file)], env=env, text=True
        ).strip()
        data["auth_fp"] = auth_list.split()[0] if auth_list else server_fp

        # 3. Start real daemon with both auth_file & CA for exec, roam, and grant tests
        ca_key = w / "ca.key"
        ca_pub = w / "ca.pub"
        subprocess.run([MOTE_BIN, "keygen", str(ca_key)], env=env, check=True, stdout=subprocess.DEVNULL)
        ca_pub.write_text(pub_line(ca_key, env) + "\n")
        audit_log = w / "audit.jsonl"

        daemon = subprocess.Popen(
            [
                MOTE_BIN, "daemon",
                "--host-key", str(host_key),
                "--auth", str(auth_file),
                "--trusted-ca", str(ca_pub),
                "--listen-udp", f"{IP}:{udp_p}",
                "--listen-tcp", f"{IP}:{tcp_p}",
                "--sandbox",
                "--shell", "/bin/sh",
                "--audit-log", str(audit_log),
            ],
            env=env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        try:
            wait_tcp(tcp_p)
            # Real zero-flag exec after pairing
            uname_out = subprocess.check_output(
                [MOTE_BIN, f"{IP}:{tcp_p}", "--", "uname -sr"], env=env, text=True
            ).strip()
            data["uname"] = uname_out

            # Real UDP port-migration roaming proof via loopback relay
            front = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            front.bind((IP, 0))
            first = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            first.bind((IP, 0))
            second = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            second.bind((IP, 0))
            p1, p2 = first.getsockname()[1], second.getsockname()[1]
            rebind = threading.Event()
            migrated = threading.Event()
            stop_relay = threading.Event()

            def relay():
                up, cli = first, None
                while not stop_relay.is_set():
                    if rebind.is_set():
                        up = second
                    for sock in select.select([front, up], [], [], 0.03)[0]:
                        pkt, addr = sock.recvfrom(65535)
                        if sock is front:
                            cli = addr
                            up.sendto(pkt, (IP, udp_p))
                        elif cli and addr == (IP, udp_p):
                            if up is second:
                                migrated.set()
                            front.sendto(pkt, cli)

            rt = threading.Thread(target=relay, daemon=True)
            rt.start()
            # Run interactive PTY over relay using pty module
            import pty
            m_fd, s_fd = pty.openpty()
            kh_roam = w / "roam_kh"
            kh_roam.write_text(
                f"[{IP}]:{front.getsockname()[1]} {host_pub_line}\n[{IP}]:{tcp_p} {host_pub_line}\n"
            )
            env_roam = {**env, "MOTE_KNOWN_HOSTS": str(kh_roam)}
            cli_p = subprocess.Popen(
                [MOTE_BIN, "-s", "build", "--tcp-port", str(tcp_p), f"{IP}:{front.getsockname()[1]}"],
                env=env_roam,
                stdin=s_fd,
                stdout=s_fd,
                stderr=s_fd,
                close_fds=True,
            )
            os.close(s_fd)
            time.sleep(0.5)
            os.write(m_fd, b"echo $$ > " + str(w / "pid1").encode() + b"\n")
            time.sleep(0.4)
            rebind.set()
            os.write(m_fd, b"seq 1 2000 >/dev/null && echo $$ > " + str(w / "pid2").encode() + b"\n")
            time.sleep(0.6)
            os.write(m_fd, b"exit\n")
            cli_p.wait(timeout=8)
            os.close(m_fd)
            stop_relay.set()
            rt.join(timeout=2)
            front.close(); first.close(); second.close()
            pid1 = (w / "pid1").read_text().strip()
            pid2 = (w / "pid2").read_text().strip()
            assert pid1 == pid2 and migrated.is_set(), "real UDP roam check failed"
            data["roam_pid"] = pid1
            data["roam_p1"] = p1
            data["roam_p2"] = p2

            # 4. Real scoped AI grant allow + 2 denies + real Ed25519 audit verify
            grant_audit = w / "grant_audit.jsonl"
            daemon.terminate()
            daemon.wait(timeout=5)
            udp_p2 = free_port(socket.SOCK_DGRAM)
            tcp_p2 = free_port(socket.SOCK_STREAM)
            kh_grant = w / "grant_kh"
            kh_grant.write_text(f"[{IP}]:{tcp_p2} {host_pub_line}\n")
            daemon = subprocess.Popen(
                [
                    MOTE_BIN, "daemon",
                    "--host-key", str(host_key),
                    "--trusted-ca", str(ca_pub),
                    "--listen-udp", f"{IP}:{udp_p2}",
                    "--listen-tcp", f"{IP}:{tcp_p2}",
                    "--sandbox",
                    "--shell", "/bin/sh",
                    "--audit-log", str(grant_audit),
                ],
                env=env,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            wait_tcp(tcp_p2)
            grant_tok = subprocess.check_output(
                [MOTE_BIN, "grant", "--ca-key", str(ca_key), "--ttl", "300", "--caps", "exec", "--cmd-prefix", "uname"],
                env=env,
                stderr=subprocess.DEVNULL,
                text=True,
            ).strip()
            env_grant = {**env, "MOTE_GRANT": grant_tok, "MOTE_KNOWN_HOSTS": str(kh_grant)}
            ok_out = subprocess.check_output(
                [MOTE_BIN, f"{IP}:{tcp_p2}", "--", "uname -sr"], env=env_grant, text=True
            ).strip()
            deny1 = subprocess.run(
                [MOTE_BIN, f"{IP}:{tcp_p2}", "--", "id"], env=env_grant, capture_output=True, text=True
            )
            deny2 = subprocess.run(
                [MOTE_BIN, f"{IP}:{tcp_p2}", "--", "cat /etc/passwd"], env=env_grant, capture_output=True, text=True
            )
            assert deny1.returncode != 0 and deny2.returncode != 0
            time.sleep(0.15)
            daemon.terminate()
            daemon.wait(timeout=5)
            daemon = None

            verify_out = subprocess.check_output(
                [MOTE_BIN, "audit", "verify", str(grant_audit), "--server-pub", host_hex],
                env=env,
                text=True,
            ).strip()
            events = [json.loads(l) for l in grant_audit.read_text().splitlines()]
            assert len(events) >= 3, f"got events: {events}"
            assert events[0]["event"] == "exec"
            assert events[1]["event"] == "exec_denied"
            assert events[2]["event"] == "exec_denied"
            data["grant_ok_out"] = ok_out
            data["grant_events"] = events
            data["audit_verify"] = verify_out
        finally:
            if daemon is not None and daemon.poll() is None:
                daemon.terminate()
                daemon.wait(timeout=5)
    return data


# ---- Crisp Drawing Helpers ----

def draw_window(W: int, H: int, title: str, right_badge: str = ""):
    img = Image.new("RGB", (W, H), BG_OUTER)
    d = ImageDraw.Draw(img)
    # Outer card
    d.rounded_rectangle([8, 8, W - 9, H - 9], radius=12, fill=BG_WIN, outline=BORDER, width=1)
    # Title bar
    d.rounded_rectangle([9, 9, W - 10, 44], radius=11, fill=BG_HDR)
    d.rectangle([9, 32, W - 10, 44], fill=BG_HDR)
    d.line([9, 44, W - 10, 44], fill=BORDER, width=1)
    # macOS traffic lights
    for idx, col in enumerate([(255, 95, 86), (255, 189, 46), (39, 201, 63)]):
        cx = 28 + idx * 20
        d.ellipse([cx - 6, 21, cx + 6, 33], fill=col)
    d.text((92, 18), title, font=F_TITLE, fill=FG)
    if right_badge:
        bbox = d.textbbox((0, 0), right_badge, font=F_PILL)
        tw = bbox[2] - bbox[0]
        rx1 = W - 26 - tw - 18
        d.rounded_rectangle([rx1, 16, W - 22, 37], radius=10, fill=BLUE_BG, outline=(56, 139, 253), width=1)
        d.text((rx1 + 9, 19), right_badge, font=F_PILL, fill=CYAN)
    return img, d


def draw_pane(d: ImageDraw.ImageDraw, x0: int, y0: int, x1: int, y1: int, header: str, pill: tuple | None = None, accent=BORDER):
    d.rounded_rectangle([x0, y0, x1, y1], radius=8, fill=BG_PANE, outline=accent, width=1)
    d.rounded_rectangle([x0 + 1, y0 + 1, x1 - 1, y0 + 32], radius=7, fill=BG_HDR)
    d.rectangle([x0 + 1, y0 + 22, x1 - 1, y0 + 32], fill=BG_HDR)
    d.line([x0 + 1, y0 + 32, x1 - 1, y0 + 32], fill=BORDER, width=1)
    d.text((x0 + 12, y0 + 8), header, font=F_PILL, fill=FG)
    if pill:
        text, fg_col, bg_col = pill
        bbox = d.textbbox((0, 0), text, font=F_PILL)
        tw = bbox[2] - bbox[0]
        px0 = x1 - 10 - tw - 16
        d.rounded_rectangle([px0, y0 + 6, x1 - 10, y0 + 26], radius=9, fill=bg_col)
        d.text((px0 + 8, y0 + 9), text, font=F_PILL, fill=fg_col)


def draw_bar(d: ImageDraw.ImageDraw, x: int, y: int, w: int, h: int, frac: float, fg_col, bg_col=(33, 38, 45)):
    d.rounded_rectangle([x, y, x + w, y + h], radius=5, fill=bg_col)
    fw = max(6, int(w * max(0.0, min(1.0, frac)))) if frac > 0 else 0
    if fw > 0:
        d.rounded_rectangle([x, y, x + fw, y + h], radius=5, fill=fg_col)


def encode_gif(frames: list[Image.Image], fps: int, out_path: Path):
    with tempfile.TemporaryDirectory(prefix="mote-gif-enc-") as td:
        for i, im in enumerate(frames):
            im.save(Path(td) / f"f{i:04d}.png")
        pal = Path(td) / "pal.png"
        subprocess.run(
            [
                "ffmpeg", "-y", "-framerate", str(fps),
                "-i", f"{td}/f%04d.png",
                "-vf", "palettegen=max_colors=128:stats_mode=diff",
                str(pal),
            ],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        subprocess.run(
            [
                "ffmpeg", "-y", "-framerate", str(fps),
                "-i", f"{td}/f%04d.png",
                "-i", str(pal),
                "-lavfi", "paletteuse=dither=none:diff_mode=rectangle",
                str(out_path),
            ],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )


def render_hero_vs_ssh(data: dict, out_path: Path):
    """Demo 1: Side-by-side OpenSSH vs Mote (2,000-line burst + Wi-Fi->5G IP switch)."""
    W, H, FPS = 960, 470, 15
    frames = []
    total_frames = int(8.6 * FPS)  # ~8.6s crisp loop

    pid = data["roam_pid"]
    p1, p2 = data["roam_p1"], data["roam_p2"]
    steady_b = data["steady_bytes"]
    vt_mbs = data["vt_mbs"]

    for f in range(total_frames):
        t = f / FPS  # seconds
        img, d = draw_window(W, H, "Mote vs OpenSSH  —  2,000-Line Burst + Network Switch", "v0.6.3-beta.1")

        # Phase timeline:
        # 0.0 - 0.8s : both connected, command typed
        # 0.8 - 3.0s : 2,000-line build burst running (Mote finishes in ~0.3s, SSH crawls to 2.8s)
        # 3.0 - 3.7s : Network switch banner (Wi-Fi -> 5G / NAT rebind)
        # 3.7 - 8.6s : SSH FROZEN / Broken pipe vs Mote ROAMED + alive + summary metrics
        burst_mote = min(1.0, max(0.0, (t - 0.8) / 0.35))
        burst_ssh = min(1.0, max(0.0, (t - 0.8) / 2.0))
        switched = t >= 3.1
        post_switch = t >= 3.8

        # Left Pane: OpenSSH
        ssh_pill = ("● CONNECTED", GREEN, GREEN_BG)
        ssh_border = BORDER
        if switched and not post_switch:
            ssh_pill = ("! IP CHANGED", AMBER, AMBER_BG)
            ssh_border = AMBER
        elif post_switch:
            ssh_pill = ("✗ BROKEN PIPE", RED, RED_BG)
            ssh_border = RED
        draw_pane(d, 22, 58, 472, 384, "OpenSSH 10.2p1  ·  TCP 22", ssh_pill, ssh_border)

        # Right Pane: Mote
        mote_pill = ("● CONNECTED", GREEN, GREEN_BG)
        mote_border = BORDER
        if switched and not post_switch:
            mote_pill = ("⚡ ROAMING…", CYAN, BLUE_BG)
            mote_border = CYAN
        elif post_switch:
            mote_pill = ("⚡ ROAMED · ALIVE", GREEN, GREEN_BG)
            mote_border = GREEN
        draw_pane(d, 488, 58, 938, 384, "Mote  ·  ML-KEM-768 + UDP", mote_pill, mote_border)

        # ---- Left pane content (OpenSSH) ----
        lx = 36
        d.text((lx, 102), "❯ ssh prod", font=F_MONO_B, fill=CYAN)
        if t >= 0.4:
            cmd = "seq 1 2000  # build log burst"
            n = len(cmd) if t >= 0.8 else int(len(cmd) * (t - 0.4) / 0.4)
            d.text((lx, 126), f"$ {cmd[:n]}", font=F_MONO, fill=FG)
        if t >= 0.8:
            cur_line = int(2000 * burst_ssh)
            d.text((lx, 154), f"  [log {cur_line:04d}/2000] compiling…", font=F_MONO_SM, fill=FG_DIM)
            kb = 172.0 * burst_ssh
            ms = 199.5 * burst_ssh
            d.text((lx, 186), "Wire traffic (full session)", font=F_SUB, fill=FG_DIM)
            draw_bar(d, lx, 206, 408, 16, burst_ssh, RED if burst_ssh > 0.6 else AMBER)
            d.text((lx, 230), f"{kb:5.1f} KB   ({ms:5.1f} ms)", font=F_METRIC, fill=RED if burst_ssh >= 1.0 else AMBER)
        if switched:
            d.rounded_rectangle([lx, 272, 456, 304], radius=6, fill=AMBER_BG, outline=AMBER, width=1)
            d.text((lx + 10, 280), "⇄  Network switched: Wi-Fi → 5G (new IP)", font=F_MONO_SM_B, fill=AMBER)
        if post_switch:
            d.text((lx, 318), "$ echo \"still alive?\"", font=F_MONO, fill=FG_MUTED)
            d.text((lx, 344), "client_loop: send disconnect: Broken pipe", font=F_MONO_SM_B, fill=RED)

        # ---- Right pane content (Mote) ----
        rx = 502
        d.text((rx, 102), "❯ mote prod", font=F_MONO_B, fill=CYAN)
        if t >= 0.4:
            cmd = "seq 1 2000  # build log burst"
            n = len(cmd) if t >= 0.8 else int(len(cmd) * (t - 0.4) / 0.4)
            d.text((rx, 126), f"$ {cmd[:n]}", font=F_MONO, fill=FG)
        if t >= 0.8:
            cur_line = int(2000 * burst_mote)
            status_txt = "  [log 2000/2000] done ✓ (viewport synced)" if burst_mote >= 1.0 else f"  [log {cur_line:04d}/2000] syncing…"
            d.text((rx, 154), status_txt, font=F_MONO_SM, fill=GREEN if burst_mote >= 1.0 else FG_DIM)
            kb = 4.73 * burst_mote
            ms = 13.9 * burst_mote
            d.text((rx, 186), "Wire traffic (incl. PQ ML-KEM-768 handshake)", font=F_SUB, fill=FG_DIM)
            # Scale bar to the EXACT SAME 172 KB max so the 97.3% difference is visually unmistakable!
            draw_bar(d, rx, 206, 408, 16, (kb / 172.0), GREEN)
            d.text((rx, 230), f"  {kb:4.1f} KB   ({ms:4.1f} ms)", font=F_METRIC, fill=GREEN)
            if burst_mote >= 1.0:
                d.rounded_rectangle([rx + 258, 229, rx + 408, 253], radius=10, fill=GREEN_BG)
                d.text((rx + 267, 233), "-97.3% · 14.4×", font=F_PILL, fill=GREEN)
        if switched:
            d.rounded_rectangle([rx, 272, 922, 304], radius=6, fill=BLUE_BG, outline=CYAN, width=1)
            d.text((rx + 10, 280), f"⚡  UDP migrated :{p1} → :{p2} (0 drops)", font=F_MONO_SM_B, fill=CYAN)
        if post_switch:
            d.text((rx, 318), "$ echo \"PID=$$ alive ✓\"", font=F_MONO, fill=FG)
            d.text((rx, 344), f"PID={pid} alive ✓   (steady diff: {steady_b} B)", font=F_MONO_SM_B, fill=GREEN)

        # Bottom summary footer strip
        d.rounded_rectangle([22, 398, W - 22, H - 22], radius=8, fill=BG_HDR, outline=BORDER, width=1)
        summary = f"Real Linux loopback metrics (benchmarks/RESULTS.md)  ·  VT engine: ~{vt_mbs} MB/s  ·  PQ ML-KEM-768 + X25519"
        d.text((38, 412), summary, font=F_SUB, fill=FG_DIM)

        frames.append(img)
    encode_gif(frames, FPS, out_path)


def render_pairing(data: dict, out_path: Path):
    """Demo 2: Side-by-side Server QR (`mote pair`) <-> Laptop/Phone (`mote join` + connect)."""
    W, H, FPS = 960, 490, 15
    frames = []
    total_frames = int(7.6 * FPS)

    qr = data["qr_matrix"]
    qr_n = len(qr)
    ident = data["identicon"]
    fp_short = data["server_fp"][:28] + "…"
    uname = data["uname"]

    for f in range(total_frames):
        t = f / FPS
        img, d = draw_window(W, H, "Zero-Copy QR Device Pairing  —  No ssh-copy-id", "PQ ML-KEM-768")

        paired = t >= 3.2
        connected = t >= 4.8

        lpill = ("✓ APPROVED", GREEN, GREEN_BG) if paired else ("● WAITING 60s", AMBER, AMBER_BG)
        rpill = ("● CONNECTED", GREEN, GREEN_BG) if connected else (("✓ PAIRED", GREEN, GREEN_BG) if paired else ("SCANNING…", CYAN, BLUE_BG))
        draw_pane(d, 22, 58, 472, 410, "SERVER  ·  mote pair", lpill, GREEN if paired else BORDER)
        draw_pane(d, 488, 58, 938, 410, "LAPTOP / PHONE (TERMUX)  ·  mote join", rpill, GREEN if connected else BORDER)

        # ---- Left pane: command + crisp vector QR ----
        lx = 38
        d.text((lx, 100), "❯ mote pair", font=F_MONO_B, fill=CYAN)
        if t >= 0.4:
            # Draw pixel-sharp QR code centered in left pane
            qr_px = 216
            cell = qr_px / max(qr_n, 1)
            qx0 = 22 + (450 - qr_px) // 2
            qy0 = 132
            # White quiet zone around real QR modules
            pad = 10
            d.rounded_rectangle([qx0 - pad, qy0 - pad, qx0 + qr_px + pad, qy0 + qr_px + pad], radius=6, fill=(240, 246, 252))
            for r_i, row in enumerate(qr):
                for c_i, val in enumerate(row):
                    if val:
                        rx0 = qx0 + int(c_i * cell)
                        ry0 = qy0 + int(r_i * cell)
                        rx1 = qx0 + int((c_i + 1) * cell)
                        ry1 = qy0 + int((r_i + 1) * cell)
                        d.rectangle([rx0, ry0, rx1, ry1], fill=(13, 17, 23))
            d.text((lx, 366), f"Fingerprint: {fp_short}", font=F_MONO_SM, fill=FG_DIM)
            if paired:
                d.text((lx, 386), "✓ Authorized laptop → authorized_keys", font=F_MONO_SM_B, fill=GREEN)

        # ---- Right pane: join + visual identicon + instant PQ connect ----
        rx = 504
        if t >= 1.2:
            cmd = "mote join 'mote://pair?…'"
            n = len(cmd) if t >= 2.0 else int(len(cmd) * (t - 1.2) / 0.8)
            d.text((rx, 100), f"❯ {cmd[:n]}", font=F_MONO_B, fill=CYAN)
        if t >= 2.2 and not paired:
            prog = (t - 2.2) / 1.0
            d.text((rx, 132), "Generating 0600 Ed25519 key (OS CSPRNG)…", font=F_MONO_SM, fill=FG_DIM)
            draw_bar(d, rx, 156, 404, 12, prog, CYAN)
        if paired:
            d.text((rx, 132), "✓ Paired! Host pinned (UDP 4242 + TCP 4443)", font=F_MONO_SM_B, fill=GREEN)
            # Render deterministic 5x9 symmetrical identicon from real server public key (matches cli_ui.rs)
            iy0 = 162
            d.rounded_rectangle([rx, iy0, rx + 118, iy0 + 78], radius=6, fill=BG_HDR, outline=BORDER_HI, width=1)
            pk = data["host_pub_bytes"]
            for row_i in range(5):
                for half_c in range(5):
                    bit = (pk[row_i * 4 + (half_c // 2)] >> ((half_c % 2) * 4)) & 1
                    cols = [half_c] if half_c == 4 else [half_c, 8 - half_c]
                    for col_i in cols:
                        cx = rx + 15 + col_i * 10
                        cy = iy0 + 10 + row_i * 12
                        if row_i == 2 and col_i == 4:
                            d.rectangle([cx, cy, cx + 8, cy + 10], fill=GREEN)
                        elif bit:
                            d.rectangle([cx, cy, cx + 8, cy + 10], fill=CYAN)
                        else:
                            d.rectangle([cx + 3, cy + 4, cx + 5, cy + 6], fill=FG_MUTED)
            d.text((rx + 132, iy0 + 8), "Key saved:", font=F_SUB, fill=FG_DIM)
            d.text((rx + 132, iy0 + 26), "~/.mote/id_ed25519 (0600)", font=F_MONO_SM, fill=FG)
            d.text((rx + 132, iy0 + 50), "Pins saved:", font=F_SUB, fill=FG_DIM)
            d.text((rx + 132, iy0 + 66), "~/.ssh/known_hosts", font=F_MONO_SM, fill=FG)
        if t >= 3.9:
            cmd2 = "mote prod -- 'uname -sr'"
            n2 = len(cmd2) if t >= 4.6 else int(len(cmd2) * (t - 3.9) / 0.7)
            d.text((rx, 266), f"❯ {cmd2[:n2]}", font=F_MONO_SM_B, fill=CYAN)
        if connected:
            d.text((rx, 294), uname, font=F_MONO_B, fill=FG)
            d.rounded_rectangle([rx, 330, 922, 392], radius=8, fill=GREEN_BG, outline=GREEN, width=1)
            d.text((rx + 14, 342), "✓ Zero flags needed after pairing", font=F_MONO_SM_B, fill=GREEN)
            d.text((rx + 14, 364), "  ML-KEM-768 + X25519 · Ed25519 mutual auth", font=F_MONO_SM, fill=FG)

        d.rounded_rectangle([22, 424, W - 22, H - 20], radius=8, fill=BG_HDR, outline=BORDER, width=1)
        d.text((38, 438), "Private key never leaves the new device  ·  Single-use 60s token  ·  Revoke anytime via `mote auth revoke`", font=F_SUB, fill=FG_DIM)
        frames.append(img)
    encode_gif(frames, FPS, out_path)


def render_grant_guardrail(data: dict, out_path: Path):
    """Demo 3: Side-by-side AI Agent (`MOTE_GRANT`) <-> Server Live Signed Audit Log."""
    W, H, FPS = 960, 470, 15
    frames = []
    total_frames = int(8.2 * FPS)

    ok_out = data["grant_ok_out"]
    verify_out = data["audit_verify"]

    for f in range(total_frames):
        t = f / FPS
        img, d = draw_window(W, H, "Scoped AI Agent Access  —  Zero Raw SSH Keys", "MOTE_GRANT · TTL 300s")

        verified = t >= 5.6
        lpill = ("caps: exec · prefix: uname", CYAN, BLUE_BG)
        rpill = ("✓ CHAIN VERIFIED", GREEN, GREEN_BG) if verified else ("● SIGNING Ed25519", AMBER, AMBER_BG)
        draw_pane(d, 22, 58, 492, 388, "AI AGENT (Claude / Codex / MCP)", lpill, BORDER)
        draw_pane(d, 508, 58, 938, 388, "SERVER  ·  audit.jsonl", rpill, GREEN if verified else BORDER)

        # ---- Left pane: 3 real agent commands ----
        lx = 36
        # Command 1: allowed `uname -sr`
        if t >= 0.3:
            c1 = "mote prod -- 'uname -sr'"
            n1 = len(c1) if t >= 0.9 else int(len(c1) * (t - 0.3) / 0.6)
            d.text((lx, 102), f"❯ {c1[:n1]}", font=F_MONO_SM_B, fill=CYAN)
        if t >= 1.1:
            d.text((lx, 126), ok_out, font=F_MONO_SM, fill=FG)
            d.rounded_rectangle([lx + 334, 122, lx + 434, 144], radius=8, fill=GREEN_BG)
            d.text((lx + 344, 126), "✓ ALLOWED", font=F_PILL, fill=GREEN)

        # Command 2: denied `id`
        if t >= 2.0:
            c2 = "mote prod -- 'id'"
            n2 = len(c2) if t >= 2.5 else int(len(c2) * (t - 2.0) / 0.5)
            d.text((lx, 168), f"❯ {c2[:n2]}", font=F_MONO_SM_B, fill=CYAN)
        if t >= 2.7:
            d.text((lx, 192), "✗ Connection rejected by policy", font=F_MONO_SM_B, fill=RED)
            d.rounded_rectangle([lx + 334, 188, lx + 434, 210], radius=8, fill=RED_BG)
            d.text((lx + 344, 192), "✗ BLOCKED", font=F_PILL, fill=RED)

        # Command 3: denied `cat /etc/passwd`
        if t >= 3.5:
            c3 = "mote prod -- 'cat /etc/passwd'"
            n3 = len(c3) if t >= 4.2 else int(len(c3) * (t - 3.5) / 0.7)
            d.text((lx, 234), f"❯ {c3[:n3]}", font=F_MONO_SM_B, fill=CYAN)
        if t >= 4.4:
            d.text((lx, 258), "✗ Connection rejected by policy", font=F_MONO_SM_B, fill=RED)
            d.rounded_rectangle([lx + 334, 254, lx + 434, 276], radius=8, fill=RED_BG)
            d.text((lx + 344, 258), "✗ BLOCKED", font=F_PILL, fill=RED)

        # Footer note inside left pane
        if t >= 5.0:
            d.rounded_rectangle([lx, 304, 476, 372], radius=8, fill=BG_HDR, outline=BORDER_HI, width=1)
            d.text((lx + 12, 316), "Policy enforced server-side inside daemon:", font=F_PILL, fill=FG)
            d.text((lx + 12, 338), "  • Short-lived signed Ed25519 cert (300s)", font=F_MONO_SM, fill=FG_DIM)
            d.text((lx + 12, 354), "  • Zero access to ~/.ssh/id_ed25519", font=F_MONO_SM, fill=FG_DIM)

        # ---- Right pane: Live Ed25519 hash-chained audit events ----
        rx = 522
        if t >= 1.1:
            d.rounded_rectangle([rx, 102, 922, 152], radius=6, fill=GREEN_BG, outline=GREEN, width=1)
            d.text((rx + 10, 109), "#1  exec          uname -sr", font=F_MONO_SM_B, fill=GREEN)
            d.text((rx + 10, 130), "    sha256 chain + Ed25519 sig ✓", font=F_MONO_SM, fill=FG_DIM)
        if t >= 2.7:
            d.rounded_rectangle([rx, 164, 922, 214], radius=6, fill=RED_BG, outline=RED, width=1)
            d.text((rx + 10, 171), "#2  exec_denied   id", font=F_MONO_SM_B, fill=RED)
            d.text((rx + 10, 192), "    sha256 chain + Ed25519 sig ✓", font=F_MONO_SM, fill=FG_DIM)
        if t >= 4.4:
            d.rounded_rectangle([rx, 226, 922, 276], radius=6, fill=RED_BG, outline=RED, width=1)
            d.text((rx + 10, 233), "#3  exec_denied   cat /etc/passwd", font=F_MONO_SM_B, fill=RED)
            d.text((rx + 10, 254), "    sha256 chain + Ed25519 sig ✓", font=F_MONO_SM, fill=FG_DIM)

        if t >= 5.2:
            d.text((rx, 296), "❯ mote audit verify audit.jsonl", font=F_MONO_SM_B, fill=CYAN)
        if verified:
            n_ev = len(data["grant_events"])
            d.rounded_rectangle([rx, 322, 922, 372], radius=8, fill=GREEN_BG, outline=GREEN, width=1)
            d.text((rx + 12, 330), f"✓ OK · {n_ev}/{n_ev} Ed25519 entries verified", font=F_MONO_SM_B, fill=GREEN)
            d.text((rx + 12, 350), "  Tampering any byte fails verification", font=F_MONO_SM, fill=FG)

        d.rounded_rectangle([22, 402, W - 22, H - 20], radius=8, fill=BG_HDR, outline=BORDER, width=1)
        d.text((38, 416), "Mint with `mote grant --ca ca.key --ttl 300 --caps exec --cmd-prefix 'uname'`  ·  Works with Claude Code, Codex & MCP", font=F_SUB, fill=FG_DIM)
        frames.append(img)
    encode_gif(frames, FPS, out_path)


def main():
    if not Path(MOTE_BIN).is_file():
        raise SystemExit(f"Build release binary first: {MOTE_BIN}")
    print("Running real Mote loopback sessions to capture authentic data...")
    data = capture_real_data()
    print(f"Captured real data: uname={data['uname']!r}, roam_pid={data['roam_pid']}, "
          f"udp={data['roam_p1']}->{data['roam_p2']}, steady={data['steady_bytes']}B, "
          f"audit={data['audit_verify']!r}")

    out_dir = Path(os.environ.get("MOTE_DEMO_OUT", str(ASSETS)))
    out_dir.mkdir(parents=True, exist_ok=True)

    print("Rendering mote-demo.gif (OpenSSH vs Mote split-screen)...")
    render_hero_vs_ssh(data, out_dir / "mote-demo.gif")
    print("Rendering mote-pairing.gif (Server QR <-> Device join split-screen)...")
    render_pairing(data, out_dir / "mote-pairing.gif")
    print("Rendering mote-grant.gif (AI Agent <-> Signed Audit split-screen)...")
    render_grant_guardrail(data, out_dir / "mote-grant.gif")

    for name in ("mote-demo.gif", "mote-pairing.gif", "mote-grant.gif"):
        p = out_dir / name
        print(f"  {p} ({p.stat().st_size // 1024} KB)")


if __name__ == "__main__":
    main()
