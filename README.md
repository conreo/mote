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

Traditional SSH pushes every raw terminal byte over a single fragile TCP connection. Mote runs a fast virtual terminal on the server, synchronizes only the visible screen as tiny compressed diffs over roaming UDP (with automatic TCP/443 fallback), and secures every connection — interactive shells, `--raw` passthrough shells, piped `exec`, `-L`/`-R`/`-D` forwarding, `-J` ProxyJump, `mote cp -r`, and live Human ↔ AI Agent co-pilot sessions — with **ML-KEM-768 + X25519 + Ed25519 + ChaCha20-Poly1305** inside a single **988 KB** pure-Rust binary with **zero C dependencies**.

---

## Why Mote

- **Tiny wire footprint:** A 2,000-line build log (`160 KB` raw) settles in **354 bytes** steady-state (**-99.8%** vs raw SSH, **-96.2%** vs DEFLATE `-C`). Scrollback stays on the server and loads lazily only when you scroll up.
- **Zero-drop roaming + automatic TCP fallback:** Interactive sessions run over authenticated UDP with Connection IDs (`cid`) and persistent owner-isolated named sessions (`-s work`). If a corporate/hotel firewall blocks UDP, Mote automatically falls back to encrypted TCP.
- **Zero C dependencies + OS-level sandboxing:** 100% pure Rust (pure-Rust `miniz_oxide` DEFLATE with a hard 1 MiB zip-bomb ceiling — no OpenSSL, no C `libzstd`), TCP-only `--tofu` probing (0× UDP amplification), and multi-process `--privsep` isolating the network worker under Linux `seccomp-bpf`, macOS Seatbelt (`sandbox_init`), or Windows Job Objects (`ActiveProcessLimit=1`).
- **Modern QR device pairing & ephemeral LLM delegation:** Pair a Termux phone, laptop, or server in 3 seconds with **`mote pair`** (pure-Rust terminal Unicode QR code carrying a 60s single-use token + pinned server public key over `ML-KEM-768 + X25519` — private keys never leave the device) and delegate temporary least-privilege access to AI agents with **`mote grant`** (RAM-only ephemeral key + short-lived `MoteCert`, `MOTE_GRANT=...`).
- **Live Human ↔ AI Agent Co-Pilot:** Let an AI agent or teammate observe a live terminal as clean structured JSONL (`mote attach -s work --read-only --json`), explicitly hand off or reclaim write control with cryptographic owner enforcement (`mote handoff -s work --to agent|human|shared`), and fetch large command outputs lazily by SHA-256 range (`mote blob fetch`) instead of blowing up context windows.
- **Cohabits with OpenSSH + FIDO2 / YubiKey hardware keys:** Runs side-by-side with `sshd` (`UDP/4242` + `TCP/4443`) and reads your existing `~/.ssh/config`, plaintext or **passphrase-encrypted `id_ed25519` (`aes256-ctr` + `bcrypt`)**, **FIDO2 / YubiKey hardware keys (`sk-ssh-ed25519@openssh.com` via `ssh-agent` or `id_ed25519_sk` key handles, enforcing physical touch `UP`, optional PIN/biometric `verify-required`, and strict hardware/software key separation)**, `authorized_keys`, and `known_hosts` (with optional TCP-only `--tofu` fingerprint pinning) — while permanently dropping legacy weak algorithms (RSA-SHA1, DSA, ECDSA, `sk-ecdsa-*`, CBC, RC4, SHA-1 MACs, password auth).
- **Scoped access & tamper-evident audit trails:** Issue short-lived Ed25519 capability certificates (`mote cert issue`, including for FIDO2 hardware subject keys) restricting humans or AI agents to specific commands (`--cmd-prefix`, executed directly without `/bin/sh -c`), reload `authorized_keys` live on `SIGHUP`, drop privileges with `--run-as` / `--sandbox` / `--privsep`, and verify signed hash-chained JSONL audit logs offline (`mote audit verify`).
- **Verified core:** Core state-machine, archive-path, auth-reload, handoff-isolation, decompression-cap, FIDO2 `UP`/`UV`/cross-suite-isolation, single-use QR pairing, and ephemeral grant scope invariants are formally checked by **37 Lean 4 theorems** (zero `sorry`) and validated by **54 Rust release tests** plus `cargo-fuzz` parser targets.

---

## Benchmarks vs OpenSSH 10.2p1

Measured live over loopback sockets through transparent byte-counting proxies against **`OpenSSH 10.2p1`** (`mlkem768x25519-sha256` PQ KEX). Reproduce with [`benchmarks/bench_vs_ssh.py`](benchmarks/bench_vs_ssh.py) or read [`benchmarks/RESULTS.md`](benchmarks/RESULTS.md).

| Workload | **Mote (`v0.4.0-beta.1`)** | **OpenSSH `10.2p1` (PQ)** | Result |
| :--- | ---: | ---: | :--- |
| **2,000-line burst (steady-state diff + ACK)** | **`354 B`** | `160,660 B` raw / `9,301 B` DEFLATE | **`-99.8%` wire** (`-96.2%` vs `-C`) |
| **2,000-line live PTY session (incl. PQ handshake)** | **`4,734 B`** (`13.9 ms`) | `172,028 B` (`199.5 ms`) · `-C`: `17,812 B` | **`-97.25%` wire**, **14.4× faster** |
| **2,000-line live PTY at 5% loss / 150 ms RTT** | **`4,742 B`** (`577.8 ms`) | TCP stalls / retransmits | **`-97.24%` wire** |
| **Short PQ `exec` (`printf ok`, 5-run median)** | **`2,934 B`** (**`46.1 ms`**) | `7,528 B` (`171.5 ms`) | **`-61.0%` wire**, **3.7× faster** |
| **1 MiB random binary PQ `exec` (`stdout`+`stderr`)** | **`1,054,646 B`** (**`73.4 ms`**) | `1,057,584 B` (`139.1 ms`) | **Smaller wire (`0.58%` vs `0.86%`) & 1.9× faster** |

**In-process microbenchmarks (`mote bench`):** `354 B` steady-state diff · `40.6 us` incremental sync RTT (`154 B/sync avg`) · `~1,388 MB/s` server VT throughput · `1,012,128 B` (`988 KB`) stripped pure-Rust Linux binary.

---

## Comparison

| Feature | **Mote (`v0.6.0-beta.1`)** | **OpenSSH (10.x)** | **Mosh** | **Eternal Terminal** | **Tailscale SSH** |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Post-quantum KEX everywhere** | **Yes** (`ML-KEM-768 + X25519`) | Yes (`mlkem768x25519`) | No | No | No |
| **FIDO2 / YubiKey hardware keys** | **Yes** (`sk-ssh-ed25519`, `UP`/`verify-required`) | Yes | Via `ssh` | Via `ssh` | Via IdP |
| **QR device pairing & ephemeral LLM grants** | **Yes** (`mote pair`/`join`, `mote grant`) | No | No | No | Via web IdP |
| **Bandwidth on 2,000-line burst** | **`354 B` steady / `4.7 KB` cold** | `172 KB` raw / `17.8 KB` `-C` | Viewport diff | Raw stream | Raw stream |
| **Survives IP / Wi-Fi roaming** | **Yes** (UDP `cid` + persistent `-s`) | No | Yes (UDP) | Yes (TCP) | Partial |
| **Automatic TCP/443 fallback** | **Yes** | Yes (TCP) | No | Yes (TCP) | Yes (DERP) |
| **Live Human ↔ AI co-pilot (`attach`/`handoff`/`blob`)** | **Yes** (owner-gated + JSONL + SHA-256 blobs) | No | No | No | No |
| **Forwarding (`-L`/`-R`/`-D`/Unix/`-J`)** | **Yes** (TCP, Unix, SOCKS5, ProxyJump) | Yes | No | Partial (`-t`) | Via Tailscale |
| **File & directory copy** | **Yes** (SHA-256 `mote cp` & `cp -r`) | Yes (`scp`/`sftp`) | No | No | Taildrop |
| **Privilege separation & syscall sandbox** | **Yes** (`--privsep`, `seccomp-bpf`/Seatbelt/JobObj) | Yes (`privsep`) | No | No | OS dependent |
| **Zero C dependencies** | **Yes** (100% pure Rust) | No (C + OpenSSL) | No (C++) | No (C++) | Go + cgo |
| **Scoped certs & signed JSONL audit log** | **Yes** (`mote cert`, `mote audit`) | Partial (`ssh-keygen -s`) | No | No | Via control plane |
| **Formal machine-checked proofs** | **37 Lean 4 theorems** | None | None | None | None |
| **Single binary size** | **~1.0 MB** (`840 KB` Android / `817 KB` macOS) | ~1.5–4 MB + OpenSSL | ~500 KB + deps | ~2–5 MB + deps | ~25–40 MB |

---

## Quick Start

### Install

**Debian / Ubuntu (`amd64` & `arm64`, universal static binary + systemd service + man page):**
```bash
curl -fsSLO https://github.com/conreo/mote/releases/download/v0.6.1-beta.1/mote_0.6.1-beta.1_amd64.deb
sudo apt install ./mote_0.6.1-beta.1_amd64.deb
```

**RHEL / Fedora / Rocky / Alma (`x86_64` & `aarch64`):**
```bash
sudo dnf install https://github.com/conreo/mote/releases/download/v0.6.1-beta.1/mote-0.6.1-beta.1-1.x86_64.rpm
```

**Arch Linux (AUR-ready `PKGBUILD`):**
```bash
cd packaging/arch && makepkg -si
```

**Android (Termux — native bionic ARM64 with Android DNS, `$PREFIX/bin/sh`, & `seccomp-bpf`):**
```bash
curl -fsSL https://raw.githubusercontent.com/conreo/mote/main/packaging/install.sh | bash
```

**Linux / macOS (checksum-verified installer, auto-detects `x86_64` / `arm64` / Termux):**
```bash
curl -fsSL https://raw.githubusercontent.com/conreo/mote/main/packaging/install.sh | bash
```

**Homebrew / Windows / Build from source (Rust 1.85+, zero C dependencies):**
Download prebuilt binaries (`linux-x86_64`, `linux-aarch64`, `android-aarch64`, `macos-arm64`, `macos-x86_64`, `windows-x86_64.exe`, `.deb`, `.rpm`, `SHA256SUMS.txt`) from **[Releases](https://github.com/conreo/mote/releases)**, use [`packaging/mote.rb`](packaging/mote.rb), or build from source:

```bash
git clone https://github.com/conreo/mote.git
cd mote/rust
cargo build --release
./target/release/mote bench
```

### 1. Start the Hardened Multi-Session Daemon (`UDP/4242` + `TCP/4443`)

```bash
# Generate server Ed25519 host key (or reuse existing ssh-ed25519 keys)
mote keygen ~/.mote/server.key > ~/.mote/server.pub

# Start daemon with multi-process --privsep + OS syscall sandbox (SIGHUP reloads --auth / --ca live)
mote daemon \
  --key ~/.mote/server.key \
  --auth ~/.mote/authorized_keys \
  --audit-log ~/.mote/audit.jsonl \
  --udp 0.0.0.0:4242 --tcp 0.0.0.0:4443 --privsep
```

*(Service units for `systemd`, macOS `launchd`, Windows Service, and a Homebrew formula are in [`packaging/`](packaging/).)*

### 2. Connect, Co-Pilot with AI, Forward, Jump, Copy, or Scope Access

```bash
# Interactive roaming shell (reads ~/.ssh/config, encrypted id_ed25519, ssh-agent, known_hosts)
mote --tofu myserver                           # First connect: verify SHA256 fingerprint over TCP & save
mote -s work myserver                          # Persistent named session (survives disconnect)
mote --raw myserver                            # Opt-in raw encrypted PTY (Kitty/Sixel, OSC 52, mouse)

# Live Human <-> AI Agent co-pilot & lazy output blobs
mote attach -s work --read-only --json myserver # Stream structured screen + exit JSONL (cannot write)
mote handoff -s work --to agent myserver        # Explicitly grant write control to an AI agent (audited)
mote handoff -s work --to human myserver        # Reclaim control immediately (agents cannot override)
mote blob fetch <sha256> --offset 0 --len 4096 myserver # Lazy range-fetch large command outputs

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

# Pair a new laptop or Termux phone via terminal QR code (60s single-use token, private key stays on device)
mote pair --key /etc/mote/host_ed25519 --auth /etc/mote/authorized_keys
# On the new device / phone:
mote join 'mote://pair?h=...&p=...&c=...&e=...' --name pixel-termux

# Delegate 15-minute least-privilege access to an LLM / AI Agent (RAM-only ephemeral key, zero disk files)
export MOTE_GRANT=$(mote grant --ca ~/.mote/ca.key --ttl 900 --caps exec --cmd-prefix "git status")
mote myserver -- "git status -sb"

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

- **Shipped (`v0.6.0-beta.1`):** Pure-Rust ISO/IEC 18004 Unicode QR device pairing (`mote pair` / `mote join` over `ML-KEM-768 + X25519` with 60s single-use token, Proof-of-Possession & human approval), 1-command ephemeral LLM delegation (`mote grant` / `MOTE_GRANT`, RAM-only key + short-lived `MoteCert`), native Android/Termux ARM64 (`mote-android-aarch64`), FIDO2 / YubiKey hardware keys (`sk-ssh-ed25519@openssh.com` via `ssh-agent` & `id_ed25519_sk` key handles with `UP`/`verify-required` enforcement & strict hardware/software separation), native Linux distro packages (`.deb` for Debian/Ubuntu `amd64`/`arm64`, `.rpm` for RHEL/Fedora/Rocky `x86_64`/`aarch64`, Arch `PKGBUILD`, `man 1 mote`, `sysusers.d`/`tmpfiles.d`, checksum-verified `install.sh`), native Linux ARM64 (`aarch64`) builds & tests, 100% pure-Rust build (zero C dependencies, `miniz_oxide` DEFLATE with hard 1 MiB zip-bomb cap), TCP-only `--tofu` (zero UDP amplification), multi-process `--privsep` with Linux/Android `seccomp-bpf` / macOS Seatbelt / Windows Job Object sandboxing, live Human ↔ AI Agent co-pilot (`mote attach --read-only --json`, owner-gated `mote handoff`, SHA-256 `mote blob fetch`), multi-session `mote daemon` (UDP + TCP), persistent owner-isolated named sessions (`-s`), automatic UDP → TCP fallback, `--raw` passthrough PTY, passphrase-encrypted OpenSSH `id_ed25519` (`aes256-ctr` + `bcrypt`), `-L`/`-R`/`-D` (SOCKS5)/Unix socket forwarding, end-to-end encrypted `ProxyJump` (`-J`), SHA-256 verified `mote cp` & recursive `mote cp -r`, `mote cert issue`/`inspect`, `mote audit verify`, `--run-as`/`--sandbox`/`SIGHUP` live auth reload, 37 Lean 4 theorems, 54 Rust release tests.
- **Path to `v1.0`:** Signed APT/RPM/AUR repositories, continuous OSS-Fuzz, and an independent third-party cryptographic audit.

---

## Documentation

- **Humans:** [Getting Started](docs/humans/getting-started.md) · [How It Works](docs/humans/concepts.md) · [Benchmarks](benchmarks/RESULTS.md) · [Security](SECURITY.md)
- **Engineering & LLMs:** [`llms.txt`](llms.txt) · [`LLMS.md`](LLMS.md) · [Wire Protocol](docs/llm/protocol.md) · [Architecture](docs/llm/architecture.md) · [Lean 4 Proofs](proofs/MoteProtocol.lean)

---

## License

Dual-licensed under **[MIT OR Apache-2.0](LICENSE)**.
