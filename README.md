<p align="center">
  <img src="assets/mote-banner.svg" alt="Mote — Low-bandwidth post-quantum roaming remote shell" width="880" />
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

**Mote** is a low-bandwidth remote shell for unreliable networks. It synchronizes the visible terminal over roaming UDP (`4242`), supports encrypted TCP fallback (`4443`), secures every connection with a hybrid post-quantum handshake (**ML-KEM-768 + X25519 + Ed25519 + ChaCha20-Poly1305**), and reuses Ed25519 identities from OpenSSH. It uses **its own wire protocol** (`mote` is required on both client and server — not wire-compatible with `sshd`) and runs cleanly alongside OpenSSH.

> [!WARNING]
> **Early Beta / Experimental Software:** Mote has **not** undergone an independent third-party cryptographic or security audit. Do **not** rely on it as your sole remote access path on production hosts — run it alongside OpenSSH (`sshd` on `TCP/22`) and review [`SECURITY.md`](SECURITY.md) before exposing it to untrusted networks.

---

## Why Mote

- **Tiny steady-state wire footprint:** On a 2,000-line build log (`160,660 B` raw), Mote's server virtual terminal coalesces intermediate output and settles in **`354 B`** steady-state (`-99.8%` vs raw SSH, `-96.2%` vs DEFLATE `-C`). Scrollback stays on the server and loads lazily (`Ctrl+]`, `PgUp`/`PgDn`, `Esc`).
- **Roaming shells + automatic TCP fallback:** Interactive sessions run over authenticated UDP (`4242`) with Connection IDs (`cid`) and optional in-memory detached named sessions (`-s work`, retained up to 1 hour until daemon restart). If UDP is blocked on initial connect, Mote automatically falls back to encrypted TCP (`4443`) after 1.5s.
- **No OpenSSL or C compression libraries:** Pure-Rust crypto (`ml-kem`, `x25519-dalek`, `ed25519-dalek`, `chacha20poly1305`) and pure-Rust `miniz_oxide` DEFLATE (with a hard 1 MiB decompression ceiling). Static musl packages have zero runtime shared-library dependencies; dynamic GNU builds link only system `libc`/`libgcc`.
- **Single-use PQ QR pairing (`pair` / `join`):** Authorize a phone (Termux) or laptop in seconds over `ML-KEM-768 + X25519` — private keys never leave the device, and both UDP (`4242`) and TCP (`4443`) host pins are written to `known_hosts`.
- **Cohabits with OpenSSH + FIDO2 / YubiKey hardware keys:** Runs side-by-side with `sshd` (`UDP/4242` + `TCP/4443`) and reads `~/.ssh/config` (`HostName`, `IdentityFile`, `Port`), plaintext or passphrase-encrypted `id_ed25519`, FIDO2 `sk-ssh-ed25519@openssh.com` (`SSH_AUTH_SOCK` / `id_ed25519_sk`), and `known_hosts` (honoring `@revoked`), while permanently dropping RSA-SHA1, DSA, ECDSA, CBC, RC4, SHA-1 MACs, and password auth.
- **Daily remote ops in one binary:** Bounded binary-clean `exec` (`<=16 MiB` buffered stdin/stdout/stderr), encrypted SHA-256 verified `mote cp` / `mote cp -r` (`<=256 MiB`), `-L`/`-R`/`-D` SOCKS5/Unix forwarding, `-J` ProxyJump, opt-in `--raw` TCP PTY passthrough, short-lived capability certs (`mote cert`), ephemeral bearer grants (`mote grant`), and signed JSONL event logs (`mote audit verify`).
- **Live session observation & experimental collaboration:** Stream read-only live screen updates as structured JSONL (`mote attach -s work --read-only --json`). Control handoff (`mote handoff`) and lazy output blob retrieval (`mote blob fetch`) are shipped as experimental primitives.

---

## Benchmarks vs OpenSSH 10.2p1

Historical head-to-head loopback measurements from [`benchmarks/RESULTS.md`](benchmarks/RESULTS.md) (`v0.4.0-beta.1` vs `OpenSSH 10.2p1` with `mlkem768x25519-sha256` on LAN loopback; reproduce with [`benchmarks/bench_vs_ssh.py`](benchmarks/bench_vs_ssh.py)):

| Workload | **Mote (`v0.4.0-beta.1`)** | **OpenSSH `10.2p1` (LAN loopback)** | Result |
| :--- | ---: | ---: | :--- |
| **2,000-line burst (steady-state diff + ACK)** | **`354 B`** | `160,660 B` raw / `9,301 B` DEFLATE | **`-99.8%` wire** (`-96.2%` vs `-C`) |
| **2,000-line live PTY session (incl. PQ handshake)** | **`4,734 B`** (`13.9 ms`) | `172,028 B` (`199.5 ms`) · `-C`: `17,812 B` | **`-97.25%` wire**, **14.4× faster** |
| **2,000-line live PTY (15% loss / 400 ms RTT)** | **`16,587 B`** (`2,164.2 ms`, 8 drops) | *(not run under loss; LAN baseline above)* | **`-90.36%` wire vs OpenSSH LAN raw** |
| **Short PQ `exec` (`printf ok`, 5-run median)** | **`2,934 B`** (**`46.1 ms`**) | `7,528 B` (`171.5 ms`) | **`-61.0%` wire**, **3.7× faster** |
| **1 MiB random binary PQ `exec` (`stdout`+`stderr`)** | **`1,054,646 B`** (**`73.4 ms`**) | `1,057,584 B` (`139.1 ms`) | **`+0.58%` vs `+0.86%` overhead**, **1.9× faster** |

Current `v0.6.2-beta.1` `mote bench` confirms the same **`354 B`** steady-state diff (`302 B` diff + `52 B` ACK) and **`2,737 B`** core PQ handshake; stripped release binary size varies by target (~`1.09 MiB` Linux GNU, ~`1.20 MiB` Linux static musl, ~`914 KiB` macOS arm64, ~`939 KiB` Android arm64, ~`955 KiB` Windows x86_64 — see exact per-asset sizes on [Releases](https://github.com/conreo/mote/releases)).

---

## Quick Start

### 1. Install

**Debian / Ubuntu (`amd64` & `arm64`, static musl binary + `moted.service` + `man 1 mote`):**
```bash
curl -fsSLO https://github.com/conreo/mote/releases/download/v0.6.2-beta.1/mote_0.6.2-beta.1_amd64.deb
sudo apt install ./mote_0.6.2-beta.1_amd64.deb
```

**Fedora / RHEL / Rocky / Alma (`x86_64` & `aarch64`):**
```bash
sudo dnf install https://github.com/conreo/mote/releases/download/v0.6.2-beta.1/mote-0.6.2-beta.1-1.x86_64.rpm
```

**Arch Linux (builds from source; generate `/etc/mote/host_ed25519` manually before starting `moted`):**
```bash
cd packaging/arch && makepkg -si
```

**Linux / macOS / Android Termux (checksum-verified binary installer):**
```bash
curl -fsSL https://raw.githubusercontent.com/conreo/mote/main/packaging/install.sh | bash
```

**Windows / Homebrew / Build from source (Rust 1.89+):**
Download prebuilt binaries and `SHA256SUMS.txt` from **[Releases](https://github.com/conreo/mote/releases)**, use [`packaging/mote.rb`](packaging/mote.rb), or build from source:

```bash
git clone https://github.com/conreo/mote.git
cd mote/rust
cargo build --release
./target/release/mote --version
```

### 2. Enroll Your First Device & Start `moted`

On a fresh Debian/RPM install, `/etc/mote/host_ed25519` is generated automatically and `moted.service` runs as unprivileged user `mote` with **`--sandbox`** (required for interactive shells). The daemon fails closed until at least one client key or CA is authorized.

**On the server** — print a single-use 60s PQ QR code + join command:
```bash
sudo mote pair \
  --key /etc/mote/host_ed25519 \
  --auth /etc/mote/authorized_keys
```

**On the client** (laptop, desktop, or Termux phone) — scan the QR or paste the printed command:
```bash
mote join 'mote://pair?h=...&p=...&c=...&e=...' --name laptop
mote id
```

**Back on the server** — enable & start `moted` (or reload if already running):
```bash
sudo systemctl enable --now moted
# For subsequent devices after pairing:
sudo systemctl reload moted
```

*(Prefer manual execution without systemd? See [Getting Started](docs/humans/getting-started.md#3-manual-daemon-setup-without-systemd) for `--sandbox` vs non-PTY `--privsep`.)*

### 3. Connect, Execute, Copy, & Forward

`mote` connects as the OS account running `moted` (e.g., `mote` under systemd) and automatically selects `~/.mote/id_ed25519` (created by `mote join`) before `~/.ssh/id_ed25519` or `ssh-agent`:

```bash
# Interactive roaming shell & persistent named session (1h in-memory detach TTL)
mote SERVER
mote -s work SERVER
mote --raw SERVER                                # Raw TCP PTY passthrough (Kitty/Sixel, OSC 52, mouse)

# Alternative first-connect trust without QR pairing (probes TCP 4443, pins both 4242 & 4443)
mote --tofu SERVER

# Non-interactive bounded binary exec (<=16 MiB stdin/stdout/stderr) + optional ProxyJump (-J)
printf 'hello world\n' | mote SERVER -- 'wc -c'
mote -J bastion SERVER -- 'uname -a'

# Encrypted SHA-256 verified file & recursive directory copy (<=256 MiB)
# Note: packaged systemd moted uses ProtectSystem=strict + ReadWritePaths=/var/lib/mote
mote cp ./example.txt SERVER:/var/lib/mote/example.txt
mote cp -r ./dist SERVER:/var/lib/mote/dist

# TCP, Unix socket, and SOCKS5 forwarding
mote -L 8080:127.0.0.1:80 SERVER
mote -L /tmp/remote-docker.sock:/var/run/docker.sock SERVER
mote -R 9000:127.0.0.1:3000 SERVER               # Single-connection reverse forward (120s accept timeout)
mote -D 1080 SERVER                              # RFC 1928 SOCKS5 proxy
```

### 4. Scoped Delegation, Observation, & Audit

To use ephemeral grants (`mote grant`) or certificates (`mote cert`), start the daemon with `--ca <ca_pub_file>` (alias `--trusted-ca`). Treat `MOTE_GRANT` as a **bearer secret** (it embeds the ephemeral private seed) and pass it command-scoped rather than exporting it globally:

```bash
# Mint a 15-minute least-privilege grant restricted to `git status`
grant=$(mote grant --ca ~/.mote/ca.key --ttl 900 --caps exec --cmd-prefix 'git status') || exit 1
MOTE_GRANT="$grant" mote SERVER -- 'git status -sb'
unset grant

# Live read-only session observation as structured JSONL
mote attach -s work --read-only --json SERVER

# Verify an append-only Ed25519 hash-chained event log offline (<=16 MiB per file)
mote audit verify /var/log/mote/audit.jsonl --server-pub <64-hex-server-pub>
```

---

## Terminal Support

- **Default roaming state-sync mode:** Works in Ghostty, Alacritty, WezTerm, Kitty, iTerm2, Foot, Windows Terminal, xterm, and tmux. Supports VT100/CSI, 256-color, 24-bit Truecolor, UTF-8, CJK wide characters, alternate-screen TUIs (`vim`, `nvim`, `htop`, `btop`), and lazy server-side scrollback (`Ctrl+]`, `PgUp`/`PgDn`, `Esc`), while stripping untrusted terminal escape reports by default.
- **Opt-in `--raw` mode:** Streams raw PTY bytes over encrypted TCP (`16 KiB` frames) for Kitty Graphics, Sixel, OSC 52 clipboard, OSC 8 hyperlinks, and mouse reporting (with the same local-terminal trust model as OpenSSH).

---

## Maturity & Roadmap

- **Current release:** Early beta (`v0.6.2-beta.1`). Core protocol invariants are checked by **37 axiom-audited Lean 4.35.0 theorems** (`0 sorryAx`) in [`proofs/MoteProtocol.lean`](proofs/MoteProtocol.lean), and the Rust workspace passes its full release test suite natively on Linux (`x86_64`, `aarch64`), macOS (`arm64`), and Windows (`x86_64`) in CI (Android `aarch64` is cross-compiled with Android NDK).
- **Known limits & path to `v1.0`:** No multi-user PAM/setuid login switching yet; `mote handoff` and `mote blob fetch` remain experimental; signed APT/RPM/AUR repositories, continuous fuzzing, and an independent third-party cryptographic audit are required before `v1.0`.

---

## Documentation

- **Humans:** [Getting Started](docs/humans/getting-started.md) · [How It Works](docs/humans/concepts.md) · [Benchmarks](benchmarks/RESULTS.md) · [Security](SECURITY.md)
- **Engineering & LLMs:** [`llms.txt`](llms.txt) · [`LLMS.md`](LLMS.md) · [Wire Protocol](docs/llm/protocol.md) · [Architecture](docs/llm/architecture.md) · [Lean 4 Proofs](proofs/MoteProtocol.lean)

---

## License

Dual-licensed under **[MIT OR Apache-2.0](LICENSE)**.
