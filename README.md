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
> **Early Alpha / Experimental Software:** Mote has **not** undergone an independent third-party cryptographic or security audit. Do **not** rely on it as your sole remote access path on production servers — run it alongside OpenSSH (`sshd` on `TCP/22`) and review [`SECURITY.md`](SECURITY.md) before exposing it to untrusted networks.

Traditional SSH pushes every raw terminal byte over a single fragile TCP connection. Mote runs a fast virtual terminal on the server, synchronizes only the visible screen as tiny dictionary-compressed diffs over roaming UDP, and secures every connection with **ML-KEM-768 + X25519 + Ed25519 + ChaCha20-Poly1305** inside a single **~844 KB** dependency-free binary.

---

## Why Mote

- **Tiny wire footprint:** A 2,000-line build log (`160 KB` raw) settles in **321 bytes** steady-state (**-99.8%** vs raw SSH, **-95.1%** vs zstd). Scrollback stays on the server and loads lazily only when you scroll up.
- **Zero-drop roaming:** Interactive sessions run over authenticated UDP with Connection IDs (`cid`). Switch from office Wi-Fi to 5G or wake your laptop from sleep without losing your shell.
- **Post-quantum everywhere:** One unified handshake (`ML-KEM-768` + `X25519` + `Ed25519`) across interactive shells and binary `exec`, protected by a 34-byte stateless anti-DoS retry cookie and automatic in-session epoch rekeying.
- **Cohabits with OpenSSH:** Runs side-by-side with `sshd` (`UDP/4242` or `TCP/4443`) and reads your existing OpenSSH `id_ed25519` keys, `ssh-agent` (`SSH_AUTH_SOCK`), `authorized_keys`, and `known_hosts` — while permanently dropping legacy weak algorithms (RSA-SHA1, DSA, CBC, RC4, SHA-1 MACs).
- **Verified core:** Core state-machine invariants are formally checked by **26 Lean 4 theorems** (zero `sorry`) and stress-tested against **120,000+** fuzz inputs and simulated 15% packet-loss roaming networks.

---

## Benchmarks vs OpenSSH 10.2p1

Measured live over loopback sockets through transparent byte-counting proxies against **`OpenSSH 10.2p1`** (`mlkem768x25519-sha256` PQ KEX). Reproduce with [`benchmarks/bench_vs_ssh.py`](benchmarks/bench_vs_ssh.py) or read the full report in [`benchmarks/RESULTS.md`](benchmarks/RESULTS.md).

| Workload | **Mote (`v0.1.0-alpha.1`)** | **OpenSSH `10.2p1` (PQ)** | Result |
| :--- | ---: | ---: | :--- |
| **2,000-line burst (steady-state diff + ACK)** | **`321 B`** | `160,660 B` raw / `6,495 B` zstd | **`-99.8%` wire** (`-95.1%` vs zstd) |
| **2,000-line live PTY session (incl. PQ handshake)** | **`4,707 B`** (`14.3 ms`) | `172,012 B` (`184.9 ms`) · `-C`: `17,612 B` | **`-97.3%` wire**, **12× faster** |
| **2,000-line live PTY at 15% loss / 400 ms RTT** | **`9,612 B`** (`1.43 s`, 6 drops) | TCP stalls / retransmits | **`-94.4%` wire**, smaller than LAN `ssh -C` |
| **Short PQ `exec` (`printf ok`, 5-run median)** | **`2,889 B`** (**`45.5 ms`**) | `7,528 B` (`169.4 ms`) | **`-61.6%` wire**, **3.7× faster** |
| **1 MiB random binary PQ `exec` (`stdout`+`stderr`)** | `1,098,669 B` (**`73.6 ms`**) | **`1,057,548 B`** (`143.5 ms`) | **1.9× faster** *(4.8% framing overhead vs SSH's 0.9%; larger TCP frames planned in v0.2)* |

**In-process microbenchmarks (`mote bench`):** `456 us` PQ handshake median · `~1.33 GB/s` server VT throughput · `11.9 us` incremental sync RTT · `843,704 B` stripped Linux binary.

---

## Comparison

| Feature | **Mote** | **OpenSSH (10.x)** | **Mosh** | **Eternal Terminal** | **Tailscale SSH** |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Post-quantum KEX everywhere** | **Yes** (`ML-KEM-768 + X25519`) | Yes (`mlkem768x25519`) | No | No | No |
| **Bandwidth on 2,000-line burst** | **`321 B` steady / `4.7 KB` cold** | `172 KB` raw / `17.6 KB` `-C` | Viewport diff | Raw stream | Raw stream |
| **Survives IP / Wi-Fi roaming** | **Yes** (UDP `cid`) | No | Yes (UDP) | Yes (TCP) | Partial |
| **Stateless anti-DoS UDP cookie** | **Yes (`34 B`)** | N/A | No | N/A | Yes |
| **OpenSSH Ed25519 keys & `ssh-agent`** | **Yes** (legacy algos dropped) | Yes | Via `ssh` | Via `ssh` | Tailscale IdP |
| **Binary-clean `exec` (`stdout`/`stderr`)** | **Yes** | Yes | No (PTY only) | Yes | Yes |
| **Scrollback** | **Lazy server-side** (password redaction) | Client local | Limited | Client local | Client local |
| **Formal machine-checked proofs** | **26 Lean 4 theorems** | None | None | None | None |
| **Single binary size** | **~844 KB** | ~1.5–4 MB + OpenSSL | ~500 KB + deps | ~2–5 MB + deps | ~25–40 MB |

---

## Quick Start

Download a prebuilt binary from **[Releases](https://github.com/conreo/mote/releases)** (Linux, macOS, Windows), or build from source with Rust 1.85+:

```bash
git clone https://github.com/conreo/mote.git
cd mote/rust
cargo build --release
./target/release/mote bench
```

### Interactive Roaming Shell (UDP)

All commands accept native Mote keys, OpenSSH `id_ed25519` keys, `ssh-ed25519` `authorized_keys`, or `agent` (`SSH_AUTH_SOCK`):

```bash
# Generate server & client Ed25519 keys (0600, never overwrites existing files)
mote keygen /tmp/srv.key > /tmp/srv.pub
mote keygen /tmp/cli.key > /tmp/cli.pub

SRV_PUB=$(cut -d= -f2 /tmp/srv.pub)
cut -d= -f2 /tmp/cli.pub > /tmp/authorized_keys

# Server
mote serve 127.0.0.1:4242 /tmp/srv.key /tmp/authorized_keys

# Client (supports hostnames, ~/.ssh/id_ed25519, or `agent`)
mote connect 127.0.0.1:4242 /tmp/cli.key "$SRV_PUB"
```

### Binary-Clean Remote Command (TCP)

```bash
# Server
mote exec-serve 127.0.0.1:4443 /tmp/srv.key /tmp/authorized_keys

# Client (or pass `agent` for SSH_AUTH_SOCK)
mote exec 127.0.0.1:4443 /tmp/cli.key "$SRV_PUB" "uname -a"
```

To enforce OpenSSH `known_hosts` (including `@revoked` and `|1|` hashed hosts), set `MOTE_KNOWN_HOSTS=~/.ssh/known_hosts`. See **[Getting Started](docs/humans/getting-started.md)** for Windows/macOS usage and running alongside `sshd`.

---

## Terminal Support

- **Works everywhere:** Ghostty, Alacritty, WezTerm, Kitty, iTerm2, Foot, Windows Terminal, xterm, and tmux. Full VT100/CSI, 256-color, 24-bit Truecolor, UTF-8, CJK wide characters, and alternate-screen TUIs (`vim`, `nvim`, `htop`, `btop`, `ratatui`).
- **Frame coalescing:** Rapid terminal bursts are coalesced to the current screen state to stay responsive and minimal over WAN links.
- **Not yet supported:** Inline pixel graphics (Kitty Graphics, Sixel, iTerm2 images), OSC 52 clipboard, OSC 8 hyperlinks, and mouse reporting. Untrusted terminal escapes are filtered by default for safety; capability-gated image/clipboard passthrough and an opt-in raw stream mode are planned for `v0.2`.

---

## Alpha Status & Roadmap

Mote `v0.1.0-alpha.1` is an early alpha. It has **not** yet undergone an independent third-party security audit — keep OpenSSH (`sshd`) running on `TCP/22` and run Mote side-by-side.

- **Shipped today (`v0.1.0-alpha.1`):** Unified post-quantum `serve` / `connect` (roaming UDP PTY) and `exec-serve` / `exec` (binary-clean TCP), OpenSSH Ed25519 / `ssh-agent` / `known_hosts`, 26 Lean 4 proofs, cross-platform builds.
- **Next (`v0.2.0-beta`):** Long-running multi-user daemon (`mote daemon`), automatic TCP/443 fallback for interactive shells, `mote user@host` `~/.ssh/config` UX, port forwarding (`-L`/`-R`/`-D`), file transfer (`mote cp`), and CLI commands for capability certificates & Human ↔ AI Agent session handoff.

---

## Documentation

- **Humans:** [Getting Started](docs/humans/getting-started.md) · [How It Works](docs/humans/concepts.md) · [Benchmarks](benchmarks/RESULTS.md) · [Security](SECURITY.md)
- **Engineering & LLMs:** [`llms.txt`](llms.txt) · [`LLMS.md`](LLMS.md) · [Wire Protocol](docs/llm/protocol.md) · [Architecture](docs/llm/architecture.md) · [Lean 4 Proofs](proofs/MoteProtocol.lean)

---

## License

Dual-licensed under **[MIT OR Apache-2.0](LICENSE)**.
