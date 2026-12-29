<p align="center">
  <img src="assets/mote-banner.svg" alt="Mote — Post-quantum, ultra-low-bandwidth roaming remote shell" width="880" />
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

**Mote** is a post-quantum, ultra-low-bandwidth remote shell built for modern networks — mobile tethering, trains, hotel Wi-Fi, high-latency links, and servers shared by humans and AI agents. It uses **its own wire protocol** (requiring `mote` on both client and server — not wire-compatible with `sshd`), while reading your existing `~/.ssh` Ed25519 keys, config, and `ssh-agent`.

> [!WARNING]
> **Early Beta / Experimental Software:** Mote has **not** undergone an independent third-party cryptographic or security audit. Do **not** rely on it as your sole remote access path on production servers — run it alongside OpenSSH (`sshd` on `TCP/22`) and review [`SECURITY.md`](SECURITY.md) before exposing it to untrusted networks.

Traditional SSH pushes every raw terminal byte over a single fragile TCP connection. Mote runs a fast virtual terminal on the server, synchronizes only the visible screen as tiny dictionary-compressed diffs over roaming UDP (with automatic TCP/443 fallback), and secures every connection — interactive shells, `--raw` passthrough shells, piped `exec`, `-L`/`-R`/`-D` forwarding, `-J` ProxyJump, and `mote cp -r` — with **ML-KEM-768 + X25519 + Ed25519 + ChaCha20-Poly1305** inside a single **1.01 MB** binary.

---

## Why Mote

- **Tiny wire footprint:** A 2,000-line build log (`160 KB` raw) settles in **321 bytes** steady-state (**-99.8%** vs raw SSH, **-95.1%** vs zstd). Scrollback stays on the server and loads lazily only when you scroll up.
- **Zero-drop roaming + automatic TCP fallback:** Interactive sessions run over authenticated UDP with Connection IDs (`cid`) and persistent owner-isolated named sessions (`-s work`). If a corporate/hotel firewall blocks UDP, Mote automatically falls back to encrypted TCP.
- **Post-quantum everywhere:** One unified handshake (`ML-KEM-768` + `X25519` + `Ed25519`) across interactive shells, `--raw` PTY passthrough, binary `exec` (with `stdin` piping), TCP/Unix/SOCKS5 forwarding (`-L`, `-R`, `-D`), end-to-end encrypted `ProxyJump` (`-J`), and SHA-256 verified file & directory copy (`mote cp -r`), protected by a 34-byte stateless anti-DoS retry cookie and automatic in-session epoch rekeying.
- **Cohabits with OpenSSH:** Runs side-by-side with `sshd` (`UDP/4242` + `TCP/4443`) and reads your existing `~/.ssh/config`, plaintext or **passphrase-encrypted `id_ed25519` (`aes256-ctr` + `bcrypt`)**, `ssh-agent` (`SSH_AUTH_SOCK`), `authorized_keys`, and `known_hosts` (with optional interactive `--tofu` fingerprint pinning) — while permanently dropping legacy weak algorithms (RSA-SHA1, DSA, CBC, RC4, SHA-1 MACs, password auth).
- **Scoped access & tamper-evident audit trails:** Issue short-lived Ed25519 capability certificates (`mote cert issue`) restricting humans or AI agents to specific commands (`--cmd-prefix`, executed directly without `/bin/sh -c`), reload `authorized_keys` live on `SIGHUP`, drop privileges with `--run-as` / `--sandbox`, and verify signed hash-chained JSONL audit logs offline (`mote audit verify`).
- **Verified core:** Core state-machine, archive-path, and auth-reload invariants are formally checked by **31 Lean 4 theorems** (zero `sorry`) and validated by **43 Rust release tests** plus `cargo-fuzz` parser targets.

---

## Benchmarks vs OpenSSH 10.2p1

Measured live over loopback sockets through transparent byte-counting proxies against **`OpenSSH 10.2p1`** (`mlkem768x25519-sha256` PQ KEX). Reproduce with [`benchmarks/bench_vs_ssh.py`](benchmarks/bench_vs_ssh.py) or read [`benchmarks/RESULTS.md`](benchmarks/RESULTS.md).

| Workload | **Mote (`v0.3.0-beta.1`)** | **OpenSSH `10.2p1` (PQ)** | Result |
| :--- | ---: | ---: | :--- |
| **2,000-line burst (steady-state diff + ACK)** | **`321 B`** | `160,660 B` raw / `6,495 B` zstd | **`-99.8%` wire** (`-95.1%` vs zstd) |
| **2,000-line live PTY session (incl. PQ handshake)** | **`5,009 B`** (`54.7 ms`) | `172,224 B` (`435.3 ms`) · `-C`: `19,160 B` | **`-97.1%` wire**, **8.0× faster** |
| **2,000-line live PTY at 5% loss / 150 ms RTT** | **`5,016 B`** (`598.2 ms`) | TCP stalls / retransmits | **`-97.1%` wire** |
| **Short PQ `exec` (`printf ok`, 5-run median)** | **`2,934 B`** (**`56.6 ms`**) | `7,528 B` (`227.3 ms`) | **`-61.0%` wire**, **4.0× faster** |
| **1 MiB random binary PQ `exec` (`stdout`+`stderr`)** | **`1,054,646 B`** (**`53.6 ms`**) | `1,057,512 B` (`187.7 ms`) | **Smaller wire (`0.58%` vs `0.85%`) & 3.5× faster** |

**In-process microbenchmarks (`mote bench`):** `321 B` steady-state diff · `17.3 us` incremental sync RTT · `~800 MB/s` server VT throughput · `1,036,832 B` (`1.01 MB`) stripped Linux binary.

---

## Comparison

| Feature | **Mote (`v0.3.0-beta.1`)** | **OpenSSH (10.x)** | **Mosh** | **Eternal Terminal** | **Tailscale SSH** |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Post-quantum KEX everywhere** | **Yes** (`ML-KEM-768 + X25519`) | Yes (`mlkem768x25519`) | No | No | No |
| **Bandwidth on 2,000-line burst** | **`321 B` steady / `5.0 KB` cold** | `172 KB` raw / `19.2 KB` `-C` | Viewport diff | Raw stream | Raw stream |
| **Survives IP / Wi-Fi roaming** | **Yes** (UDP `cid` + persistent `-s`) | No | Yes (UDP) | Yes (TCP) | Partial |
| **Automatic TCP/443 fallback** | **Yes** | Yes (TCP) | No | Yes (TCP) | Yes (DERP) |
| **Forwarding (`-L`/`-R`/`-D`/Unix/`-J`)** | **Yes** (TCP, Unix, SOCKS5, ProxyJump) | Yes | No | Partial (`-t`) | Via Tailscale |
| **File & directory copy** | **Yes** (SHA-256 `mote cp` & `cp -r`) | Yes (`scp`/`sftp`) | No | No | Taildrop |
| **OpenSSH keys, passphrases, `ssh-agent`** | **Yes** (Ed25519 + `bcrypt`/`aes256-ctr`) | Yes | Via `ssh` | Via `ssh` | Tailscale IdP |
| **Scoped certs & signed JSONL audit log** | **Yes** (`mote cert`, `mote audit`) | Partial (`ssh-keygen -s`) | No | No | Via control plane |
| **Formal machine-checked proofs** | **31 Lean 4 theorems** | None | None | None | None |
| **Single binary size** | **1.01 MB** | ~1.5–4 MB + OpenSSL | ~500 KB + deps | ~2–5 MB + deps | ~25–40 MB |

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
# Generate server Ed25519 host key (or reuse existing ssh-ed25519 keys)
mote keygen ~/.mote/server.key > ~/.mote/server.pub

# Start daemon (SIGHUP reloads --auth / --ca live without dropping active sessions)
mote daemon \
  --key ~/.mote/server.key \
  --auth ~/.mote/authorized_keys \
  --audit-log ~/.mote/audit.jsonl \
  --udp 0.0.0.0:4242 --tcp 0.0.0.0:4443 --sandbox
```

*(Service units for `systemd`, macOS `launchd`, Windows Service, and a Homebrew formula are in [`packaging/`](packaging/).)*

### 2. Connect, Forward, Jump, Copy, or Scope Access

```bash
# Interactive roaming shell (reads ~/.ssh/config, encrypted id_ed25519, ssh-agent, known_hosts)
mote --tofu myserver                           # First connect: verify SHA256 fingerprint & save to known_hosts
mote -s work myserver                          # Persistent named session (survives disconnect)
mote --raw myserver                            # Opt-in raw encrypted PTY (Kitty/Sixel, OSC 52, mouse)

# Binary-clean remote exec with live stdin piping (and optional ProxyJump -J)
tar cf - ./src | mote -J bastion myserver -- "tar xf - -C /tmp/dst"

# TCP, Unix socket, and SOCKS5 dynamic forwarding
mote -L 8080:127.0.0.1:80 myserver
mote -L /tmp/remote-docker.sock:/var/run/docker.sock myserver
mote -R 9000:127.0.0.1:3000 myserver
mote -D 1080 myserver                          # RFC 1928 SOCKS5 proxy

# Encrypted, SHA-256 verified file & recursive directory copy
mote cp ./archive.tar.zst myserver:/tmp/archive.tar.zst
mote cp -r ./deploy-dir myserver:/srv/app

# Short-lived capability-scoped certificates & offline audit verification
mote cert issue --ca ~/.mote/ca.key --subject ~/.mote/agent.pub --ttl 900 \
  --caps exec --cmd-prefix "git status" -o /tmp/agent.cert
mote --cert /tmp/agent.cert -i ~/.mote/agent.key myserver -- "git status -sb"
mote audit verify ~/.mote/audit.jsonl --server-pub <64-hex-server-pub>
```

See **[Getting Started](docs/humans/getting-started.md)** for Windows/macOS usage and side-by-side cohabitation with `sshd`.

---

## Terminal Support

- **Default roaming state-sync mode (works everywhere):** Ghostty, Alacritty, WezTerm, Kitty, iTerm2, Foot, Windows Terminal, xterm, and tmux. Full VT100/CSI, 256-color, 24-bit Truecolor, UTF-8, CJK wide characters, and alternate-screen TUIs (`vim`, `nvim`, `htop`, `btop`, `ratatui`), while stripping untrusted terminal escape sequences by default.
- **Opt-in `--raw` mode:** Passes raw PTY bytes directly over encrypted 16 KiB TCP records for native Kitty Graphics, Sixel, OSC 52 clipboard, OSC 8 hyperlinks, and mouse reporting (with the same local-terminal trust model as OpenSSH).

---

## Beta Status & Roadmap

- **Shipped (`v0.3.0-beta.1`):** Multi-session `mote daemon` (UDP + TCP), persistent owner-isolated named sessions (`-s`), automatic UDP → TCP fallback, `--raw` passthrough PTY, passphrase-encrypted OpenSSH `id_ed25519` (`aes256-ctr` + `bcrypt`), `--tofu` fingerprint pinning, `-L`/`-R`/`-D` (SOCKS5)/Unix socket forwarding, end-to-end encrypted `ProxyJump` (`-J`), SHA-256 verified `mote cp` & recursive `mote cp -r`, `mote cert issue`/`inspect`, `mote audit verify`, `--run-as`/`--sandbox`/`SIGHUP` live auth reload, `systemd`/`launchd`/Windows Service/Homebrew packaging, `cargo-fuzz` targets, 31 Lean 4 theorems, 43 Rust release tests.
- **Path to `v1.0`:** Multi-process privilege separation (`privsep` + `seccomp-bpf`/Seatbelt per session), pure-Rust compression option (removing the post-auth C `libzstd` boundary), FIDO2/YubiKey (`sk-ssh-ed25519`) support, continuous OSS-Fuzz, and an independent third-party cryptographic audit.

---

## Documentation

- **Humans:** [Getting Started](docs/humans/getting-started.md) · [How It Works](docs/humans/concepts.md) · [Benchmarks](benchmarks/RESULTS.md) · [Security](SECURITY.md)
- **Engineering & LLMs:** [`llms.txt`](llms.txt) · [`LLMS.md`](LLMS.md) · [Wire Protocol](docs/llm/protocol.md) · [Architecture](docs/llm/architecture.md) · [Lean 4 Proofs](proofs/MoteProtocol.lean)

---

## License

Dual-licensed under **[MIT OR Apache-2.0](LICENSE)**.
