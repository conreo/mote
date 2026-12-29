<p align="center">
  <img src="assets/mote-banner.svg" alt="Mote — Post-quantum, OpenSSH-compatible, roaming state-sync shell" width="880" />
</p>

<p align="center">
  <a href="docs/humans/getting-started.md"><strong>Get Started</strong></a> ·
  <a href="docs/humans/concepts.md"><strong>How It Works</strong></a> ·
  <a href="benchmarks/RESULTS.md"><strong>Live Benchmarks</strong></a> ·
  <a href="SECURITY.md"><strong>Security</strong></a> ·
  <a href="LLMS.md"><strong>LLM / Engineering Reference</strong></a> ·
  <a href="llms.txt"><code>llms.txt</code></a>
</p>

---

**Mote** (`v0.1.0-alpha.1`) is a single-protocol, post-quantum, ultra-low-bandwidth remote shell built for 2026 networks: flaky hotel Wi-Fi, trains, satellite links, corporate firewalls, and workflows where humans and AI agents share remote machines.

Every single Mote connection — interactive roaming shell **or** binary `exec` — runs on **one unified post-quantum cryptographic engine** (`ML-KEM-768` + `X25519` + `Ed25519` + `ChaCha20-Poly1305`), with stateless anti-DoS retry cookies, automatic epoch rekeying, OpenSSH key/`ssh-agent`/`known_hosts` compatibility, **26 machine-checked Lean 4 protocol proofs**, and a single **~844 KB** stripped Rust binary.

> **Looking for the exhaustive technical spec, wire format, or LLM context?**
> Read [`LLMS.md`](LLMS.md), [`llms.txt`](llms.txt), [`docs/llm/protocol.md`](docs/llm/protocol.md), and [`docs/llm/architecture.md`](docs/llm/architecture.md).

---

## Highlighted Metrics (Live Measured, `v0.1.0-alpha.1`)

All network figures below were measured live on loopback sockets through transparent byte-counting proxies against real **`OpenSSH 10.2p1`** (with default PQ `mlkem768x25519-sha256` KEX). Full reproduction script: [`benchmarks/bench_vs_ssh.py`](benchmarks/bench_vs_ssh.py) · Full report: [`benchmarks/RESULTS.md`](benchmarks/RESULTS.md).

| Metric | **Mote (`v0.1.0-alpha.1`)** | **OpenSSH `10.2p1` (PQ)** | Notes (Honest Scope) |
| :--- | ---: | ---: | :--- |
| **Steady-state 2,000-line burst (`160,660 B` raw)** | **`321 B`** (`-99.8%` vs raw, `-95.1%` vs zstd) | `160,660 B` raw / `6,495 B` zstd | Viewport diff + ACK after session is open |
| **Full live session: 2,000-line PTY burst (LAN)** | **`4,707 B`** (`14.3 ms`) | `172,012 B` (`184.9 ms`) · `-C`: `17,612 B` (`175.3 ms`) | Includes full ML-KEM-768 PQ handshake + 34 B DoS cookie (**-97.3%** wire, **12× faster**) |
| **Full live session: 15% loss / 400 ms RTT** | **`9,612 B`** (`1.43 s`, 6 drops recovered) | TCP stalls / head-of-line blocks | Still almost 2× smaller than `ssh -C` on a zero-loss LAN |
| **Short PQ `exec` (`printf ok`, 5-run median)** | **`2,889 B`** (**`45.5 ms`**) | `7,528 B` (`169.4 ms`) | **-61.6% wire**, **3.7× faster** end-to-end |
| **1 MiB random binary PQ `exec` (`stdout`+`stderr`)** | `1,098,669 B` (**`73.6 ms`**) | **`1,057,548 B`** (`143.5 ms`) | **1.9× faster**, SHA-256 & exit `29` exact. *Honest tradeoff: `+4.78%` framing overhead vs SSH's `+0.86%` because Mote currently uses 1,200 B MTU frames on TCP too (16 KiB TCP records planned in v0.2).* |
| **Warmed VT engine throughput** | **`~1.33 GB/s`** (`115 us` / 2,000 lines) | N/A (client parses raw stream) | Contiguous ring-buffer + SWAR ASCII scanner |
| **Warmed PQ handshake / sync RTT** | **`456 us`** handshake · **`11.9 us`** sync | — | 50× / 1,000× in-process median (`mote bench`) |
| **Stripped single binary size** | **`843,704 B` (~824 KiB)** | ~1.5–4 MB + OpenSSL | Zero external runtime deps |
| **Verification** | **`26` Lean 4 theorems (0 `sorry`)** · `21` Rust tests · `120k+` fuzz inputs | Battle-tested 25+ years | See Honest Assessment below |

---

## How Mote Compares

| Feature | **Mote (`v0.1.0-alpha.1`)** | **OpenSSH (10.x)** | **Mosh** | **Eternal Terminal** | **Tailscale SSH** |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Single PQ protocol everywhere** | **Yes** (`ML-KEM-768 + X25519`) | Yes (`mlkem768x25519`) | No (AES-128-OCB) | No | No (classical WG) |
| **Bandwidth on 2,000-line burst** | **`321 B` steady / `4.7 KB` cold** | `172 KB` raw / `17.6 KB` `-C` | Viewport state-sync | Raw byte stream | Raw byte stream |
| **Survives Wi-Fi / 5G IP roaming** | **Yes** (UDP `cid` + monotonic migration) | No (TCP drops) | Yes (UDP) | Yes (TCP reconnect) | Partial (WireGuard) |
| **Stateless anti-DoS UDP cookie** | **Yes (`34 B`)** | N/A (TCP SYN) | No | N/A | Yes (WireGuard) |
| **OpenSSH keys, `ssh-agent`, `known_hosts`** | **Yes** (Ed25519 only; legacy dropped) | Yes (plus legacy algos) | Bootstrap via `ssh` | Bootstrap via `ssh` | Tailscale IdP |
| **Binary-clean non-interactive `exec`** | **Yes** (`stdout` + `stderr` + exit code) | Yes | No (PTY only) | Yes | Yes |
| **Scrollback** | **Lazy server-side** (redacts passwords) | Client local buffer | Terminal-limited | Client local buffer | Client local buffer |
| **Formal machine-checked proofs** | **26 Lean 4 theorems** (0 `sorry`) | None | None | None | None |
| **Single binary size** | **~844 KB** | ~1.5–4 MB + OpenSSL | ~500 KB + protobuf/ssh | ~2–5 MB + deps | ~25–40 MB |

---

## Terminal Compatibility & Advanced Rendering (Honest Support Matrix)

Mote's client renders standard ANSI/VT sequences, so it runs inside **every** modern terminal emulator (Ghostty, Alacritty, WezTerm, Kitty, iTerm2, Foot, Windows Terminal, xterm, tmux). Here is what works today vs what does **not** yet:

| Terminal Capability | Status in `v0.1.0-alpha.1` | Why & Roadmap |
| :--- | :---: | :--- |
| **Standard TUIs (`vim`, `nvim`, `htop`, `btop`, `ratatui`, `tmux`)** | **Works** | Full VT100/CSI, 256-color, 24-bit Truecolor, UTF-8, CJK double-width, alt-screen. |
| **Unicode / Truecolor 3D & art (`chafa --format=symbols`, Braille/half-block 3D)** | **Works** | Standard cell grid + 24-bit RGB syncs cleanly. |
| **1,000 FPS local/GPU apps** | **Coalesced (~60 Hz LAN / RTT-paced WAN)** | Intentional in state-sync mode to prevent WAN bufferbloat and save 99.5% wire. An opt-in `--raw` encrypted passthrough mode is planned for `v0.2` when you want unparsed high-FPS LAN streaming. |
| **Pixel images (Kitty Graphics `APC G`, Sixel `DCS`, iTerm2 `OSC 1337`)** | **Not yet** | Server VT currently drops untrusted APC/DCS/OSC escapes to prevent escape-injection attacks (R12). Planned via safe SHA-256 deduplicated `BlobStore` media frames (`--allow-images`) — faster than SSH because identical images are never re-sent. |
| **OSC 52 clipboard / OSC 8 hyperlinks / Mouse reporting** | **Not yet** | Intentionally disabled by default for security; opt-in capability-gated support planned in `v0.2`. |

---

## 30-Second Quick Start

### 1. Build from source (Rust 1.85+)

```bash
git clone https://github.com/conreo/mote.git
cd mote/rust
cargo build --release
./target/release/mote bench   # Unified PQ handshake + 2,000-line burst + VT throughput
```

### 2. Roaming Interactive Shell (Post-Quantum UDP)

Every command (`serve`, `connect`, `exec-serve`, `exec`) accepts **both** native Mote keys and standard OpenSSH Ed25519 keys (`~/.ssh/id_ed25519`, `ssh-ed25519` `authorized_keys`, or `agent` via `SSH_AUTH_SOCK`):

```bash
# Generate server & client Ed25519 keys (0600, refuses overwrite)
./target/release/mote keygen /tmp/srv.key > /tmp/srv.pub
./target/release/mote keygen /tmp/cli.key > /tmp/cli.pub

SRV_PUB=$(cut -d= -f2 /tmp/srv.pub)
cut -d= -f2 /tmp/cli.pub > /tmp/authorized_keys

# Terminal 1 — Start the PQ UDP shell server
./target/release/mote serve 127.0.0.1:4242 /tmp/srv.key /tmp/authorized_keys

# Terminal 2 — Connect interactively (supports hostnames, OpenSSH keys, or `agent`)
./target/release/mote connect 127.0.0.1:4242 /tmp/cli.key "$SRV_PUB"
```

### 3. Binary-Clean Remote Command (Post-Quantum TCP)

```bash
# Terminal 1 — Start the PQ TCP exec server
./target/release/mote exec-serve 127.0.0.1:4443 /tmp/srv.key /tmp/authorized_keys

# Terminal 2 — Run a command (or replace key path with `agent` for SSH_AUTH_SOCK)
./target/release/mote exec 127.0.0.1:4443 /tmp/cli.key "$SRV_PUB" "uname -a"
```

Optional OpenSSH `known_hosts` enforcement (`@revoked`, `|1|` hashed hosts, `[host]:port`) works on both `connect` and `exec`:

```bash
MOTE_KNOWN_HOSTS=~/.ssh/known_hosts ./target/release/mote connect myhost:4242 agent "$SRV_PUB"
```

See **[Getting Started](docs/humans/getting-started.md)** for Windows/macOS builds and safe side-by-side cohabitation with `sshd`.

---

## Honest Assessment (`v0.1.0-alpha.1`)

We believe in stating exactly what is real today and what is **not** ready yet:

- **What is solid & verified today:**
  - Single unified Post-Quantum protocol (`ML-KEM-768 + X25519 + Ed25519 + ChaCha20-Poly1305`) for both interactive roaming UDP (`serve`/`connect`) and binary-clean TCP `exec` (`exec-serve`/`exec`).
  - `26/26` Lean 4.35.0 protocol state-machine theorems (zero `sorry`), `21/21` Rust release tests (including `120,000+` parser fuzz inputs, 3-profile WAN chaos/roaming, and live OS UDP socket roaming), `16/16` Blood reference prototype tests (`75,776/75,776 B` ML-KEM-768 FIPS 203 differential parity).
  - Live verified side-by-side against `OpenSSH 10.2p1`.
- **What is NOT ready for production replacement of `sshd` yet (`v0.2.0-beta` roadmap):**
  - **Single-session servers:** `serve` and `exec-serve` currently handle one confirmed session and exit. Multi-user persistent daemon (`mote daemon` + `setuid`/PAM) is next (`Mote2DaemonHub` core is built & tested, CLI/OS daemon wiring is next).
  - **Interactive TCP/443 fallback:** `exec` runs over TCP today, while interactive `serve`/`connect` currently runs over UDP only. Automatic TCP/443 fallback for interactive sessions is next.
  - **SSH-style ergonomics & forwarding:** `mote user@host` automatic `~/.ssh/config` lookup, `ProxyJump (-J)`, port forwarding (`-L`/`-R`/`-D`), file transfer (`mote cp`), and interactive Human ↔ AI Agent handoff CLI commands are next (their core protocol primitives are already tested in `rust/src/mote2_features.rs`).
  - **No third-party cryptographic audit yet:** Do not expose `v0.1.0-alpha.1` as your sole access path on critical production servers — cohabit it alongside OpenSSH (`UDP/4242` or `TCP/4443`) while keeping `sshd` on `TCP/22`.

---

## Documentation

| Audience | Document | Contents |
| :--- | :--- | :--- |
| **Humans** | [`docs/humans/getting-started.md`](docs/humans/getting-started.md) | Build, keys, roaming shell, PQ `exec`, and OpenSSH cohabitation |
| **Humans** | [`docs/humans/concepts.md`](docs/humans/concepts.md) | Plain-English guide to state-sync, roaming, PQ crypto, AI handoff, and Lean 4 proofs |
| **Benchmarks** | [`benchmarks/RESULTS.md`](benchmarks/RESULTS.md) · [`benchmarks/bench_vs_ssh.py`](benchmarks/bench_vs_ssh.py) | Live head-to-head wire & latency benchmark vs `OpenSSH 10.2p1` |
| **Security** | [`SECURITY.md`](SECURITY.md) | Crypto suite, dropped legacy OpenSSH algorithms, zeroization, and threat model |
| **LLMs & Engineers** | [`llms.txt`](llms.txt) · [`LLMS.md`](LLMS.md) | Machine-oriented index, 39-row comparison matrix, CLI flags, and verification commands |
| **Protocol / Arch** | [`docs/llm/protocol.md`](docs/llm/protocol.md) · [`docs/llm/architecture.md`](docs/llm/architecture.md) | Wire spec, KDF labels, and 1:1 module map across Rust, Blood prototype, and Lean 4 |

---

## License

Dual-licensed under **[MIT OR Apache-2.0](LICENSE)**.
