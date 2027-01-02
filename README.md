<p align="center">
  <img src="assets/mote-logo.svg" alt="" width="84" />
</p>
<h1 align="center">Mote</h1>
<p align="center"><strong>Switch networks mid-build. Keep the same shell.</strong></p>

<p align="center">
  <a href="#try-it-in-under-a-minute"><strong>Try it</strong></a> ·
  <a href="docs/demos/README.md"><strong>Watch demos</strong></a> ·
  <a href="https://github.com/conreo/mote/releases"><strong>Releases</strong></a> ·
  <a href="docs/humans/getting-started.md"><strong>Get Started</strong></a> ·
  <a href="docs/humans/concepts.md"><strong>How It Works</strong></a> ·
  <a href="benchmarks/RESULTS.md"><strong>Benchmarks</strong></a> ·
  <a href="SECURITY.md"><strong>Security</strong></a>
</p>

---

**Mote is a roaming remote shell written in Rust.** When a build prints thousands of lines, Mote runs the terminal on the server and sends changes to the visible screen. Older lines stay on the server until you scroll back. The shell can follow you onto another network over UDP, with encrypted TCP fallback at connection time.

**Install Mote on both ends.** It uses its own wire protocol and cannot connect to `sshd`. It can reuse your OpenSSH Ed25519 keys, `~/.ssh/known_hosts`, `~/.ssh/config` and `ssh-agent`.

> [!WARNING]
> **Early beta / experimental software.** Mote has **not** undergone an independent third-party cryptographic or security audit. Do **not** rely on it as your sole production access path. Keep OpenSSH running on TCP 22 and read [SECURITY.md](SECURITY.md) before exposing Mote to untrusted networks.

<p align="center">
  <img src="assets/mote-demo.gif" alt="Real terminal session: mote prod interactive roaming shell and mote cp verified upload" width="860" />
</p>

<p align="center">
  <em>Interactive roaming shell (<code>mote prod</code>) and SHA-256 verified file copy (<code>mote cp</code>) · real terminal capture (<a href="docs/demos/README.md">reproduce</a>)</em>
</p>

## Try it in under a minute

On Linux, macOS or ARM64 Termux, download the pinned installer, review it and run the local benchmark. No server, keys or root privileges required.

```sh
curl -fsSL https://raw.githubusercontent.com/conreo/mote/v0.7.0-beta.1/packaging/install.sh -o install-mote.sh
bash install-mote.sh --version v0.7.0-beta.1 --dir "$HOME/.local/bin"
export PATH="$HOME/.local/bin:$PATH"
mote --version
mote bench
```

Look for **All 24 viewport rows exact?** The included 2,000-line burst produces 160,660 raw bytes. The last screen takes **354 bytes** to update and acknowledge on an established connection. That 99.8% reduction excludes the handshake and any scrollback you request. [See full-session measurements](#benchmarks-vs-openssh-102p1).

## Quick start

### 1. Choose an install

The [v0.7.0-beta.1 release](https://github.com/conreo/mote/releases/tag/v0.7.0-beta.1) includes binaries, `SHA256SUMS.txt`, and SLSA build provenance attestations. The installer checks the binary against that manifest. Use a native Linux package on the server if you want the service configured for you.

| Platform | How to install | Included |
| --- | --- | --- |
| Linux or macOS · x86_64 / ARM64 | [Installer above](#try-it-in-under-a-minute) | Binary only |
| Debian / Ubuntu · amd64 / arm64 | [Install the .deb](docs/humans/getting-started.md#1-install-or-build) | Binary, manpage, systemd service and host key |
| Fedora / RHEL family · x86_64 / aarch64 | [Install the .rpm](docs/humans/getting-started.md#1-install-or-build) | Same service setup |
| Arch / CachyOS / Omarchy | From a checkout, `(cd packaging/aur-bin && makepkg -si)` for [mote-bin](packaging/aur-bin/PKGBUILD), or [build from source](packaging/arch/PKGBUILD) | [Manual host key setup](docs/humans/getting-started.md#1-install-or-build). The AUR recipe is staged here. |
| Homebrew · macOS / Linux, Intel / ARM64 | [Formula for the tap](packaging/homebrew/mote.rb). Once published, `brew install conreo/tap/mote`. Use the installer today. | Binary and manpage |
| Android · ARM64 | [Termux install and QR pairing](docs/guides/termux-android.md) | Native Android binary |
| Windows · x86_64 | Download [mote-windows-x86_64.exe](https://github.com/conreo/mote/releases/download/v0.7.0-beta.1/mote-windows-x86_64.exe) and verify its [checksum](https://github.com/conreo/mote/releases/download/v0.7.0-beta.1/SHA256SUMS.txt) | Rename to `mote.exe` |
| Current source · Rust 1.89+ | From the repo root, `(cd rust && cargo build --release --locked)` | `rust/target/release/mote` |

`v0.7.0-beta.1` adds **full-duplex unlimited streaming `exec`** (`MPS2` + direct), **full `--privsep` PTY support** (`MPP1`), **unattended CLI flags** (`--batch`, `--connect-timeout`, `-n`, `-N`, `-q`, `-o ...`), **immediate active `SIGHUP` session revocation**, **per-key `user=` OS account isolation**, **multi-connection `-R` + tunnel keepalives**, **unlimited streaming `mote cp` / `cp -r` with `--resume`** (plus optional `--max-cp-bytes` daemon quota), and **atomic upgrade/rollback** (`packaging/mote-upgrade.sh`).

### 2. Pair your first device

<p align="center">
  <img src="assets/mote-pairing.gif" alt="Real terminal session: mote pair QR code, mote join enrollment with visual identicon, and immediate remote exec" width="860" />
</p>

On a fresh Debian or RPM server, the package creates a host key and installs a sandboxed service. The daemon needs at least one client key or trusted CA to start.

**On the server**, open a temporary pairing listener. For a private route use the [Tailscale guide](docs/guides/tailscale.md).

```sh
sudo mote pair --key /etc/mote/host_ed25519 --auth /etc/mote/authorized_keys
```

**On the client**, scan the QR as text or copy the exact `mote join '…'` command it prints. Check the server address and run it within 60 seconds. Keep the invitation private. Confirm the device on the server. Pairing saves the host pins for UDP 4242 and TCP 4443.

**Back on the server**, start the service. For later changes to a running service, use `sudo systemctl reload moted`.

```sh
sudo systemctl enable --now moted
```

[No systemd? Run the daemon manually.](docs/humans/getting-started.md#3-manual-daemon-setup-without-systemd)

### 3. Open a shell

Replace `SERVER` with the address from the invitation. Commands run as the daemon's OS account, usually `mote` under systemd. A `user@` prefix does not change accounts.

```sh
mote id
mote SERVER -- 'uname -s'
mote -s work SERVER
```

Press **Ctrl+]** to browse server scrollback, **PgUp** or **PgDn** to move, then **Esc** to return. After a disconnect, repeat `mote -s work SERVER` with the same key. Detached named sessions stay in memory for up to an hour and are lost on daemon restart.

| Next task | Where to go |
| --- | --- |
| Copy a file, forward a port or use a bastion | [Daily commands and limits](docs/humans/getting-started.md#5-daily-commands--limits) |
| Use graphics, mouse events or the clipboard | [Ghostty, Kitty, WezTerm and Alacritty](docs/guides/modern-terminals.md) |
| Add a laptop or remove a lost phone | [Manage authorized keys](docs/humans/getting-started.md#manage-authorized-keys) |
| Let a coding agent run one kind of command | [Agent skill](integrations/agent-skill/SKILL.md) · [MCP server](integrations/mote-mcp/README.md) |
| Inspect a running shell or verify the event log | [Delegation and audit](docs/humans/getting-started.md#delegation) |

## Scoped AI Agent Access (No Raw SSH Keys)

Instead of giving a coding agent or CI job a permanent `~/.ssh/id_ed25519`, mint a short-lived capability- and command-scoped grant (`mote grant`) and verify every allowed or denied action in the daemon's Ed25519 hash-chained audit log:

<p align="center">
  <img src="assets/mote-grant.gif" alt="Real terminal session: scoped MOTE_GRANT allowing uname, blocking id, and verifying the Ed25519 hash-chained audit log" width="860" />
</p>

Use the ready-made [Agent Skill (`SKILL.md`)](integrations/agent-skill/SKILL.md) or zero-dependency [stdio MCP server](integrations/mote-mcp/README.md) with Claude Code, Codex, OpenCode, Cursor, or Antigravity.

## What ships in the binary

- **Transport.** Roaming UDP on 4242, with encrypted TCP on 4443 if the initial UDP handshake gets no response after 1.5 seconds. Hybrid ML-KEM-768 + X25519 key establishment, Ed25519 authentication and ChaCha20-Poly1305 encryption.
- **Identity.** Plain or passphrase-encrypted Ed25519 keys, FIDO2 SK keys via `ssh-agent`, single-use QR pairing, and `known_hosts` revocation checks. The OpenSSH config reader supports `HostName`, `IdentityFile` and `Port`.
- **Remote operations.** Full-duplex unlimited streaming `exec` (live concurrent `stdin`/`stdout`/`stderr` for pipelines, `rsync`, and large streams, on both `--sandbox` and `--privsep`). Unattended CLI flags (`--batch`, `--connect-timeout`, `-n`, `-N`, `-q`, `-o BatchMode/ConnectTimeout/StrictHostKeyChecking/IdentityFile/Port`). `mote cp` and `mote cp -r` stream files and directory trees of unlimited size in O(1) RAM with `--resume` prefix SHA-256 verification (and optional `--max-cp-bytes` daemon quota). Multi-connection `-R` and `-L`/`-D`/Unix forwarding with TCP + encrypted keepalives, active `SIGHUP` session revocation, per-key `user=` OS account isolation, and atomic upgrades/rollback (`packaging/mote-upgrade.sh`).
- **Delegation.** Short-lived grants carry an ephemeral private seed. Treat them as bearer secrets. Command prefixes allow extra arguments. Live JSON observation and signed audit logs are available. Control handoff and blob retrieval remain experimental.
- **Build.** Pure-Rust crypto and DEFLATE, without OpenSSL or C compression libraries. Static Linux musl builds have no runtime shared-library dependencies.

## Benchmarks vs OpenSSH 10.2p1

These [historical loopback measurements](benchmarks/RESULTS.md) compare Mote `v0.4.0-beta.1` with OpenSSH 10.2p1 using `mlkem768x25519-sha256`. [Run the harness](benchmarks/bench_vs_ssh.py) to compare on your machine. The steady-state example above comes from `mote bench` and excludes setup.

| Workload | **Mote (`v0.4.0-beta.1`)** | **OpenSSH `10.2p1` (LAN loopback)** | Result |
| :--- | ---: | ---: | :--- |
| **2,000-line live PTY session (incl. PQ handshake)** | **`4,734 B`** (`13.9 ms`) | `172,028 B` (`199.5 ms`) · `-C`: `17,812 B` | **`-97.25%` wire**, **14.4× faster** |
| **2,000-line live PTY (15% loss / 400 ms RTT)** | **`16,587 B`** (`2,164.2 ms`, 8 drops) | *(not run under loss; LAN baseline above)* | **`-90.36%` wire vs OpenSSH LAN raw** |
| **Short PQ `exec` (`printf ok`, 5-run median)** | **`2,934 B`** (**`46.1 ms`**) | `7,528 B` (`171.5 ms`) | **`-61.0%` wire**, **3.7× faster** |
| **1 MiB random binary PQ `exec` (`stdout`+`stderr`)** | **`1,054,646 B`** (**`73.4 ms`**) | `1,057,584 B` (`139.1 ms`) | **`+0.58%` vs `+0.86%` overhead**, **1.9× faster** |

The pinned Linux x86_64 binaries are 1,109,328 bytes (GNU) and 1,254,280 bytes (static musl). These sizes vary by target and build. The release's local `mote bench` reports a 2,737-byte core handshake and a 354-byte steady-state update (302-byte diff plus 52-byte ACK).

## Terminal Support

- **Default roaming state-sync mode:** Works in Ghostty, Alacritty, WezTerm, Kitty, iTerm2, Foot, Windows Terminal, xterm, and tmux. Supports VT100/CSI, 256-color, 24-bit Truecolor, UTF-8, CJK wide characters, alternate-screen TUIs (`vim`, `nvim`, `htop`, `btop`), and lazy server-side scrollback (`Ctrl+]`, `PgUp`/`PgDn`, `Esc`), while stripping untrusted terminal escape reports by default.
- **Opt-in `--raw` mode:** Streams raw PTY bytes over encrypted TCP (`16 KiB` frames) for Kitty Graphics, Sixel, OSC 52 clipboard, OSC 8 hyperlinks, and mouse reporting (with the same local-terminal trust model as OpenSSH).

---

## Maturity & Roadmap

- **Current release:** Early beta (`v0.7.0-beta.1`). The [protocol model](docs/launch/lean4-deep-dive.md) has **37 axiom-audited Lean 4.35.0 theorems** (`0 sorryAx`). This covers the model only. CI runs the Rust release suite natively on Linux (`x86_64`, `aarch64`), macOS (`arm64`), and Windows (`x86_64`), plus nightly libFuzzer + ASan smoke checks, RustSec advisory audits, independent KAT checks, and a live `--privsep` soak/chaos suite. Android `aarch64` is cross-compiled with Android NDK.
- **Known limits & path to `v1.0`:** `mote handoff` and `mote blob fetch` remain experimental; signed APT/RPM/AUR repositories, longer continuous fuzzing, and an **independent third-party cryptographic & systems audit** are required before `v1.0`.

---

## Documentation

- **Demos and launch materials** · [Record the demos](docs/demos/README.md) · [Show HN draft and FAQ](docs/launch/show-hn.md) · [Lean walkthrough](docs/launch/lean4-deep-dive.md)
- **Humans:** [Getting Started](docs/humans/getting-started.md) · [How It Works](docs/humans/concepts.md) · [Benchmarks](benchmarks/RESULTS.md) · [Security](SECURITY.md)
- **Engineering & LLMs:** [`llms.txt`](llms.txt) · [`LLMS.md`](LLMS.md) · [Wire Protocol](docs/llm/protocol.md) · [Architecture](docs/llm/architecture.md) · [Lean 4 Proofs](proofs/MoteProtocol.lean)

---

## License

Dual-licensed under **[MIT OR Apache-2.0](LICENSE)**.
