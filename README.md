<p align="center">
  <img src="assets/mote-banner.svg" alt="Mote — Ultra-low-bandwidth, post-quantum, roaming remote shell" width="880" />
</p>

<p align="center">
  <a href="docs/humans/getting-started.md"><strong>Get Started</strong></a> ·
  <a href="docs/humans/concepts.md"><strong>How It Works</strong></a> ·
  <a href="SECURITY.md"><strong>Security</strong></a> ·
  <a href="LLMS.md"><strong>LLM / Engineering Reference</strong></a> ·
  <a href="llms.txt"><code>llms.txt</code></a>
</p>

---

**Mote** is a modern remote shell designed for 2026 networks: flaky hotel Wi-Fi, trains, satellite links, corporate TCP/443 firewalls, post-quantum threats, and workflows where humans and AI agents share the same remote session.

Instead of pushing every raw byte of terminal output over a fragile TCP stream like 1995-era SSH, Mote synchronizes only the **visible terminal screen** as tiny, dictionary-compressed diffs — cutting bandwidth by **99.8%** during log bursts, surviving IP changes without dropping your session, and fitting into a single **840 KB** zero-dependency binary.

> **Looking for the exhaustive technical spec, wire format, or agent context?**
> Read [`LLMS.md`](LLMS.md), [`llms.txt`](llms.txt), [`docs/llm/protocol.md`](docs/llm/protocol.md), and [`docs/llm/architecture.md`](docs/llm/architecture.md).

---

## Why Mote?

- **99.8% less bandwidth on bursty output** — A 2,000-line build log (`160,660 B` over raw SSH, `6,495 B` with zstd) settles in **313 bytes** on the wire. Scrollback stays on the server and is fetched lazily only when you scroll up.
- **Survives Wi-Fi switches, sleep, and mobile roaming** — Interactive sessions (`MOTE/1`) run over authenticated UDP with Connection IDs (`cid`). Switch from office Wi-Fi to 5G and keep typing without reconnecting.
- **Post-quantum security by default (`MOTE/2`)** — Hybrid `ML-KEM-768` (FIPS 203) + `X25519` + `Ed25519` + `ChaCha20-Poly1305`, with stateless anti-DoS retry cookies (`34 B`) and periodic epoch rekeying.
- **Cohabits safely with OpenSSH** — Runs side-by-side with `sshd` on its own port (`UDP/4242` or `TCP/443`) while reading your existing OpenSSH `id_ed25519` keys, `ssh-agent` (`SSH_AUTH_SOCK`), `authorized_keys`, `known_hosts`, and `~/.ssh/config` — with legacy vulnerable algorithms (RSA-SHA1, DSA, CBC, RC4, SHA-1 MACs) permanently dropped.
- **Formally verified & tiny** — Prototyped in [Blood](https://blood-lang.org), **26 protocol safety theorems proved in Lean 4** (zero `sorry`), and compiled to an **840 KB** stripped Rust binary for Linux, macOS, and Windows.

---

## How Mote Compares

| Feature | **Mote (`v0.2.0-alpha.1`)** | **OpenSSH (10.x)** | **Mosh** | **Eternal Terminal** | **Tailscale SSH** |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Bandwidth on 2,000-line burst** | **313 B** (`-99.8%`) | 160,660 B (raw) / ~6.5 KB (`-C`) | Viewport state-sync | Raw byte stream | Raw byte stream |
| **Survives IP / Wi-Fi roaming** | **Yes** (UDP `cid` migration) | No (TCP drops) | Yes (UDP) | Yes (TCP reconnect) | Partial (WireGuard) |
| **Firewall-friendly TCP/443 mode** | **Yes** (`MOTE/2` `exec`) | Yes (TCP) | No (UDP 60000–61000) | Yes (TCP) | Yes (DERP / HTTPS) |
| **Post-Quantum KEX** | **Yes** (`ML-KEM-768 + X25519`) | Yes (`mlkem768x25519`) | No (AES-128-OCB) | No | No (classical WG) |
| **OpenSSH keys & `ssh-agent`** | **Yes** (Ed25519 only; legacy dropped) | Yes (plus legacy algos) | Bootstrap via `ssh` | Bootstrap via `ssh` | Tailscale IdP |
| **Non-interactive binary `exec`** | **Yes** (`stdout` + `stderr` + exit code) | Yes | No (PTY only) | Yes | Yes |
| **Scrollback** | **Lazy server-side** (redacts passwords) | Client local buffer | Terminal-limited | Client local buffer | Client local buffer |
| **Formal machine-checked proofs** | **26 Lean 4 theorems** (0 `sorry`) | None | None | None | None |
| **Binary size** | **840 KB** (single static-friendly binary) | ~1.5–4 MB + OpenSSL | ~500 KB + protobuf/ssh | ~2–5 MB + deps | ~25–40 MB (`tailscaled`) |
| **AI Agent handoff & capability certs** | **Built into `MOTE/2` core** *(CLI in v0.3)* | No | No | No | No |

*Need the full 39-row engineering breakdown or live head-to-head wire benchmarks against `OpenSSH 10.2p1`? See [`LLMS.md`](LLMS.md) and [`benchmarks/RESULTS.md`](benchmarks/RESULTS.md).*

### Live Measured Head-to-Head vs OpenSSH 10.2p1

Measured end-to-end over real loopback sockets with transparent byte-counting proxies ([`benchmarks/bench_vs_ssh.py`](benchmarks/bench_vs_ssh.py)):

| Workload | **OpenSSH 10.2p1 (PQ KEX)** | **Mote (`v0.2.0-alpha.1`)** | Difference |
| :--- | ---: | ---: | :--- |
| **2,000-line PTY burst (LAN)** | `172,828 B` (`182.7 ms`) · `-C`: `18,080 B` | **`869 B`** (`15.3 ms`) | **`-99.5%` wire** (`-95.2%` vs `-C`), **12× faster** |
| **2,000-line PTY burst (15% loss / 400 ms)** | TCP stalls/retransmits | **`1,497 B`** (`1.03 s`) | **`-99.1%` wire** under 15% UDP loss |
| **Short PQ `exec` (`printf ok`, median)** | `7,528 B` (`168.2 ms`) | **`2,889 B`** (`45.7 ms`) | **`-61.6%` wire**, **3.7× faster** |
| **1 MiB random binary PQ `exec`** | `1,057,512 B` (`140.1 ms`) | `1,098,669 B` (**`82.7 ms`**) | **1.7× faster**, exact SHA-256 + `stderr` + exit `29` |

---

## 30-Second Quick Start

### 1. Build from source (requires Rust 1.85+)

```bash
git clone https://github.com/conreo/mote.git
cd mote/rust
cargo build --release
./target/release/mote bench       # MOTE/1 low-bandwidth & VT throughput benchmark
./target/release/mote bench-v2    # MOTE/2 post-quantum ML-KEM-768 benchmark
```

### 2. Run a live roaming interactive shell (`MOTE/1` over UDP)

```bash
# Generate server & client Ed25519 keys (created 0600; prints public=<64-hex>)
./target/release/mote keygen /tmp/srv.key > /tmp/srv.pub
./target/release/mote keygen /tmp/cli.key > /tmp/cli.pub

SRV_PUB=$(cut -d= -f2 /tmp/srv.pub)
cut -d= -f2 /tmp/cli.pub > /tmp/authorized_keys

# Terminal 1 — Start the MOTE/1 UDP shell server
./target/release/mote serve 127.0.0.1:4242 /tmp/srv.key /tmp/authorized_keys

# Terminal 2 — Connect interactively
./target/release/mote connect 127.0.0.1:4242 /tmp/cli.key "$SRV_PUB"
```

### 3. Run a post-quantum remote command (`MOTE/2` over TCP)

`exec-serve` and `exec` accept **both** native Mote keys and your existing OpenSSH Ed25519 keys (`~/.ssh/id_ed25519`, `ssh-ed25519` `authorized_keys`, or `agent` via `SSH_AUTH_SOCK`):

```bash
# Terminal 1 — Start the MOTE/2 PQ exec server
./target/release/mote exec-serve 127.0.0.1:4443 /tmp/srv.key /tmp/authorized_keys

# Terminal 2 — Run a command (binary-clean stdout + stderr + real exit code)
./target/release/mote exec 127.0.0.1:4443 /tmp/cli.key "$SRV_PUB" "uname -a"
# Or authenticate using your existing ssh-agent:
./target/release/mote exec 127.0.0.1:4443 agent "$SRV_PUB" "uname -a"
```

For full setup instructions (macOS, Windows, `MOTE_KNOWN_HOSTS`, and running alongside `sshd`), see **[Getting Started](docs/humans/getting-started.md)**.

---

## Cohabiting with OpenSSH

You do **not** need to replace or disable OpenSSH to use Mote:

- **Zero port conflicts:** Keep `sshd` on `TCP/22`; run Mote on `UDP/4242` (interactive roaming) or `TCP/443` / `TCP/4443` (PQ `exec`).
- **Share your Ed25519 identity:** Mote reads standard OpenSSH `id_ed25519` files, talks to your existing `ssh-agent`, and checks `MOTE_KNOWN_HOSTS` (including `@revoked` and `|1|` hashed entries) without modifying any `~/.ssh/*` file.
- **One deliberate safety rule:** Mote refuses legacy `ssh-rsa` / `ssh-dss` / `ecdsa-*` entries fail-closed. If your `~/.ssh/authorized_keys` contains older RSA keys, copy only your `ssh-ed25519` lines into `~/.mote/authorized_keys`.

---

## What's Shipped in `v0.2.0-alpha.1` vs Coming in `v0.3.0-beta`

| Status | Capabilities |
| :--- | :--- |
| **Shipped & live-tested (`v0.2.0-alpha.1`)** | Interactive `MOTE/1` UDP roaming shell (`serve` / `connect`), `MOTE/2` PQ `ML-KEM-768 + X25519` TCP `exec-serve` / `exec`, OpenSSH Ed25519 keys / `SSH_AUTH_SOCK` / `known_hosts` / `ssh_config`, `MoteCert` short-lived capability certs, hash-chained `AuditLog`, cross-platform Linux / macOS / Windows builds, 26 Lean 4 proofs, 120k-input parser fuzzing & WAN roaming tests, bidirectional Blood ↔ Rust wire interop. |
| **Core library verified, CLI wiring next (`v0.3.0-beta`)** | Unified PQ interactive + TCP/443 fallback, multi-session persistent daemon (`Mote2DaemonHub`), `mote user@host` config/DNS CLI, multiplayer attach/RBAC, multiplexed port forwarding & file copy (`-L`/`-R`/`-D`/`mote cp`), content-addressed `BlobStore`, and interactive Human ↔ AI Agent handoff CLI commands. |

---

## Documentation

| Audience | Document | What's inside |
| :--- | :--- | :--- |
| **Humans** | [`docs/humans/getting-started.md`](docs/humans/getting-started.md) | Install, keys, interactive roaming shell, PQ `exec`, and OpenSSH cohabitation |
| **Humans** | [`docs/humans/concepts.md`](docs/humans/concepts.md) | Plain-English guide to viewport sync, UDP roaming, PQ crypto, AI handoff, and Lean 4 proofs |
| **Benchmarks** | [`benchmarks/RESULTS.md`](benchmarks/RESULTS.md) · [`benchmarks/bench_vs_ssh.py`](benchmarks/bench_vs_ssh.py) | Live head-to-head wire & latency benchmark against `OpenSSH 10.2p1` |
| **Security** | [`SECURITY.md`](SECURITY.md) | Crypto primitives, dropped legacy algorithms, memory zeroization, and disclosure policy |
| **LLMs & Engineers** | [`llms.txt`](llms.txt) · [`LLMS.md`](LLMS.md) | Complete machine-friendly index, 39-row comparison matrix, exact benchmarks, and CLI spec |
| **Protocol Devs** | [`docs/llm/protocol.md`](docs/llm/protocol.md) | Exact byte layouts, packet tags (`0x01`–`0x2B`), KDF labels, and state invariants |
| **Contributors** | [`docs/llm/architecture.md`](docs/llm/architecture.md) | 1:1 module map across Blood (`src/`), Rust (`rust/src/`), and Lean 4 (`proofs/`) |

---

## License

Dual-licensed under **[MIT OR Apache-2.0](LICENSE)**.
