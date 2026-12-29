<p align="center">
  <img src="assets/mote-banner.svg" alt="Mote — Post-quantum, OpenSSH-compatible, roaming state-sync shell" width="880" />
</p>

<p align="center">
  <a href="https://github.com/conreo/mote/releases"><strong>Releases</strong></a> ·
  <a href="docs/humans/getting-started.md"><strong>Get Started</strong></a> ·
  <a href="docs/humans/concepts.md"><strong>How It Works</strong></a> ·
  <a href="benchmarks/RESULTS.md"><strong>Benchmarks</strong></a> ·
  <a href="SECURITY.md"><strong>Security</strong></a> ·
  <a href="llms.txt"><code>llms.txt</code></a>
</p>

---

**Mote** is a post-quantum, ultra-low-bandwidth remote shell built for modern networks — mobile tethering, trains, hotel Wi-Fi, high-latency links, and servers shared by humans and AI agents.

> [!WARNING]
> **Early Beta / Experimental Software:** Mote has **not** undergone an independent third-party cryptographic or security audit. Do **not** rely on it as your sole remote access path on production servers — run it alongside OpenSSH (`sshd` on `TCP/22`) and review [`SECURITY.md`](SECURITY.md) before exposing it to untrusted networks.

Traditional SSH pushes every raw terminal byte over a single fragile TCP connection. Mote runs a fast virtual terminal on the server, synchronizes only the visible screen as tiny dictionary-compressed diffs over roaming UDP (with automatic TCP/443 fallback), and secures every connection — interactive shells, piped `exec`, `-L`/`-R` port forwarding, and `mote cp` — with **ML-KEM-768 + X25519 + Ed25519 + ChaCha20-Poly1305** inside a single **898 KiB** dependency-free binary.

---

## Why Mote

- **Tiny wire footprint:** A 2,000-line build log (`160 KB` raw) settles in **321 bytes** steady-state (**-99.8%** vs raw SSH, **-95.1%** vs zstd). Scrollback stays on the server and loads lazily only when you scroll up.
- **Zero-drop roaming + automatic TCP fallback:** Interactive sessions run over authenticated UDP with Connection IDs (`cid`) and persistent named sessions (`-s work`). If a corporate/hotel firewall blocks UDP, Mote automatically falls back to encrypted TCP.
- **Post-quantum everywhere:** One unified handshake (`ML-KEM-768` + `X25519` + `Ed25519`) across interactive shells, binary `exec` (with `stdin` piping), `-L`/`-R` port forwarding, and SHA-256 verified `mote cp`, protected by a 34-byte stateless anti-DoS retry cookie and automatic in-session epoch rekeying.
- **Cohabits with OpenSSH:** Runs side-by-side with `sshd` (`UDP/4242` + `TCP/4443`) and reads your existing `~/.ssh/config`, `id_ed25519` keys, `ssh-agent` (`SSH_AUTH_SOCK`), `authorized_keys`, and `known_hosts` — while permanently dropping legacy weak algorithms (RSA-SHA1, DSA, CBC, RC4, SHA-1 MACs).
- **Verified core:** Core state-machine invariants are formally checked by **29 Lean 4 theorems** (zero `sorry`) and stress-tested against **120,000+** fuzz inputs and simulated 15% packet-loss roaming networks.

---

## Benchmarks vs OpenSSH 10.2p1

Measured live over loopback sockets through transparent byte-counting proxies against **`OpenSSH 10.2p1`** (`mlkem768x25519-sha256` PQ KEX). Reproduce with [`benchmarks/bench_vs_ssh.py`](benchmarks/bench_vs_ssh.py) or read the full report in [`benchmarks/RESULTS.md`](benchmarks/RESULTS.md).

| Workload | **Mote (`v0.2.0-beta.1`)** | **OpenSSH `10.2p1` (PQ)** | Result |
| :--- | ---: | ---: | :--- |
| **2,000-line burst (steady-state diff + ACK)** | **`321 B`** | `160,660 B` raw / `6,495 B` zstd | **`-99.8%` wire** (`-95.1%` vs zstd) |
| **2,000-line live PTY session (incl. PQ handshake)** | **`4,702 B`** (`14.7 ms`) | `173,200 B` (`200.7 ms`) · `-C`: `18,800 B` | **`-97.3%` wire**, **13.6× faster** |
| **2,000-line live PTY at 5% loss / 150 ms RTT** | **`4,981 B`** (`579.8 ms`) | TCP stalls / retransmits | **`-97.1%` wire** |
| **Short PQ `exec` (`printf ok`, 5-run median)** | **`2,934 B`** (**`45.8 ms`**) | `7,528 B` (`173.3 ms`) | **`-61.0%` wire**, **3.8× faster** |
| **1 MiB random binary PQ `exec` (`stdout`+`stderr`)** | **`1,054,646 B`** (**`55.1 ms`**) | `1,057,512 B` (`150.2 ms`) | **Smaller wire (`0.58%` vs `0.85%`) & 2.7× faster** |

**In-process microbenchmarks (`mote bench`):** `483 us` PQ handshake median · `~1.35 GB/s` server VT throughput · `13.2 us` incremental sync RTT · `919,304 B` (898 KiB) stripped Linux binary.

---

## Comparison

| Feature | **Mote (`v0.2.0-beta.1`)** | **OpenSSH (10.x)** | **Mosh** | **Eternal Terminal** | **Tailscale SSH** |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Post-quantum KEX everywhere** | **Yes** (`ML-KEM-768 + X25519`) | Yes (`mlkem768x25519`) | No | No | No |
| **Bandwidth on 2,000-line burst** | **`321 B` steady / `4.7 KB` cold** | `173 KB` raw / `18.8 KB` `-C` | Viewport diff | Raw stream | Raw stream |
| **Survives IP / Wi-Fi roaming** | **Yes** (UDP `cid` + persistent `-s`) | No | Yes (UDP) | Yes (TCP) | Partial |
| **Automatic TCP/443 fallback** | **Yes** | Yes (TCP) | No | Yes (TCP) | Yes (DERP) |
| **Port forwarding (`-L`/`-R`) & file copy** | **Yes** (`-L`/`-R`, SHA-256 `mote cp`) | Yes (`-L`/`-R`/`-D`, `scp`/`sftp`) | No | Yes (`-t`) | Via Tailscale |
| **OpenSSH config, keys, `ssh-agent`** | **Yes** (Ed25519 only; legacy dropped) | Yes | Via `ssh` | Via `ssh` | Tailscale IdP |
| **Binary-clean `exec` + `stdin` piping** | **Yes** (`stdout`+`stderr`+`stdin`) | Yes | No (PTY only) | Yes | Yes |
| **Scrollback** | **Lazy server-side** (password redaction) | Client local | Limited | Client local | Client local |
| **Formal machine-checked proofs** | **29 Lean 4 theorems** | None | None | None | None |
| **Single binary size** | **898 KiB** | ~1.5–4 MB + OpenSSL | ~500 KB + deps | ~2–5 MB + deps | ~25–40 MB |

---

## Quick Start

Download a prebuilt binary from **[Releases](https://github.com/conreo/mote/releases)** (Linux, macOS, Windows), or build from source with Rust 1.85+:

```bash
git clone https://github.com/conreo/mote.git
cd mote/rust
cargo build --release
./target/release/mote bench
```

### 1. Start the Multi-Session Daemon (`UDP/4242` + `TCP/4443`)

```bash
# Generate server & client Ed25519 keys (or use your existing ~/.ssh/id_ed25519 & ssh-ed25519 authorized_keys)
mote keygen ~/.mote/server.key > ~/.mote/server.pub
mote keygen ~/.mote/client.key > ~/.mote/client.pub
cut -d= -f2 ~/.mote/client.pub > ~/.mote/authorized_keys

# One daemon serves concurrent UDP roaming shells, TCP fallback shells, exec, -L/-R, and mote cp
mote daemon --key ~/.mote/server.key --auth ~/.mote/authorized_keys --udp 0.0.0.0:4242 --tcp 0.0.0.0:4443
```

### 2. Connect, Pipe Commands, Forward Ports, or Copy Files

```bash
# SSH-style interactive roaming shell (reads ~/.ssh/config, known_hosts, SSH_AUTH_SOCK; auto UDP -> TCP fallback)
mote myserver
mote -s work myserver                         # Persistent named session (survives disconnect)
mote --tcp myserver                           # Force TCP mode through UDP-blocking firewalls

# Binary-clean remote exec with live stdin piping
tar cf - ./src | mote myserver -- "tar xf - -C /tmp/dst"

# Encrypted local (-L) and remote (-R) port forwarding
mote -L 8080:127.0.0.1:80 myserver
mote -R 9000:127.0.0.1:3000 myserver

# Encrypted, SHA-256 verified file transfer (up to 256 MiB)
mote cp ./archive.tar.zst myserver:/tmp/archive.tar.zst
mote cp myserver:/var/log/app.log ./app.log
```

*(Pass `--server-pub <64-hex>` and `-i <key_file|agent>` directly if the host is not yet in `~/.ssh/known_hosts`.)*

See **[Getting Started](docs/humans/getting-started.md)** for Windows/macOS usage and side-by-side cohabitation with `sshd`.

---

## Terminal Support

- **Works everywhere:** Ghostty, Alacritty, WezTerm, Kitty, iTerm2, Foot, Windows Terminal, xterm, and tmux. Full VT100/CSI, 256-color, 24-bit Truecolor, UTF-8, CJK wide characters, and alternate-screen TUIs (`vim`, `nvim`, `htop`, `btop`, `ratatui`).
- **Frame coalescing:** Rapid terminal bursts are coalesced to the current screen state to stay responsive and minimal over WAN links.
- **Not yet supported:** Inline pixel graphics (Kitty Graphics, Sixel, iTerm2 images), OSC 52 clipboard, OSC 8 hyperlinks, and mouse reporting. Untrusted terminal escapes are filtered by default for safety; capability-gated image/clipboard passthrough and an opt-in raw stream mode are planned for `v0.3`.

---

## Beta Status & Roadmap

- **Shipped (`v0.2.0-beta.1`):** Multi-session `mote daemon` (UDP + TCP), persistent owner-isolated named sessions (`-s`), automatic UDP → TCP interactive fallback, `mote user@host` `~/.ssh/config` + `known_hosts` + `ssh-agent` UX, binary-clean `exec` with `stdin` piping (16 KiB TCP records), `-L`/`-R` port forwarding, SHA-256 verified `mote cp`, 29 Lean 4 theorems, 31 Rust release & security regression tests.
- **Next (`v0.3.0` → `v1.0`):** OS privilege separation (`setuid`/PAM/`seccomp`/Seatbelt), `ProxyJump (-J)` & SOCKS5 (`-D`), passphrase-encrypted OpenSSH keys + FIDO2/hardware keys, CLI commands for capability certificates & Human ↔ AI Agent handoff, `systemd`/`launchd` packaging, and an independent third-party cryptographic audit.

---

## Documentation

- **Humans:** [Getting Started](docs/humans/getting-started.md) · [How It Works](docs/humans/concepts.md) · [Benchmarks](benchmarks/RESULTS.md) · [Security](SECURITY.md)
- **Engineering & LLMs:** [`llms.txt`](llms.txt) · [`LLMS.md`](LLMS.md) · [Wire Protocol](docs/llm/protocol.md) · [Architecture](docs/llm/architecture.md) · [Lean 4 Proofs](proofs/MoteProtocol.lean)

---

## License

Dual-licensed under **[MIT OR Apache-2.0](LICENSE)**.
