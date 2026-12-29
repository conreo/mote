# Getting Started with Mote

<p align="left">
  <img src="../../assets/icon.svg" alt="Mote icon" width="48" />
</p>

This guide walks you through installing `mote`, configuring keys, running the multi-session daemon alongside OpenSSH, and using roaming shells, Human ↔ AI co-pilot sessions, forwarding, recursive copy, scoped certificates, and audit verification.

---

## 1. Install or Build

### Native Linux Distro Packages (Universal Static Binary + `moted.service` + `man 1 mote`)

- **Debian / Ubuntu (`amd64` / `arm64`):**
  ```bash
  curl -fsSLO https://github.com/conreo/mote/releases/download/v0.6.2-beta.1/mote_0.6.2-beta.1_amd64.deb
  sudo apt install ./mote_0.6.2-beta.1_amd64.deb
  ```
- **RHEL / Fedora / Rocky / Alma (`x86_64` / `aarch64`):**
  ```bash
  sudo dnf install https://github.com/conreo/mote/releases/download/v0.6.2-beta.1/mote-0.6.2-beta.1-1.x86_64.rpm
  ```
- **Arch Linux:**
  ```bash
  cd packaging/arch && makepkg -si
  ```
  All Linux packages automatically create the unprivileged `mote` system user, generate `/etc/mote/host_ed25519` (`0600`) on first install, preserve `/etc/mote/authorized_keys` across upgrades, and install `moted.service` running with `--privsep` (never starting as root). Enable with `sudo systemctl enable --now moted`.

### Checksum-Verified Script / Homebrew / Windows / Source

- **Linux, macOS & Android Termux (`x86_64` / `arm64` / Termux bionic `aarch64`):** `curl -fsSL https://raw.githubusercontent.com/conreo/mote/main/packaging/install.sh | bash` (auto-detects Termux, verifies `SHA256SUMS.txt` fail-closed, and installs into `$PREFIX/bin/mote` on Termux or `/usr/local/bin/mote` on Linux/macOS)
- **Homebrew:** [`packaging/mote.rb`](../../packaging/mote.rb)
- **Windows:** Download `mote-windows-x86_64.exe` from **[GitHub Releases](https://github.com/conreo/mote/releases)**
- **From source (Rust 1.85+, zero C dependencies):**

```bash
git clone https://github.com/conreo/mote.git
cd mote/rust
cargo build --release
./target/release/mote bench
```

The stripped release binary is **`961 KB`** (`984 KB` CI glibc / `801 KB` macOS ARM64 / `839 KB` Windows), 100% pure Rust with **zero C dependencies**.

---

## 2. Keys & Existing SSH Config Reuse

Mote uses **its own wire protocol** (requiring `mote` on both ends) and **Ed25519** exclusively (dropping RSA-SHA1, DSA, ECDSA, and password auth), while reusing your existing `~/.ssh` files:

- **Generate fresh keys:** `mote keygen ~/.mote/server.key` creates a `0600` private key exclusively (`O_EXCL | O_NOFOLLOW`) and prints its 64-hex public key.
- **Reuse existing OpenSSH & FIDO2 / YubiKey keys:** Mote reads `~/.ssh/id_ed25519` — both plaintext and **passphrase-encrypted (`aes256-ctr` + `bcrypt`)** — and supports **FIDO2 / YubiKey hardware keys (`sk-ssh-ed25519@openssh.com`)** via **`ssh-agent` (`SSH_AUTH_SOCK`)** or `-i ~/.ssh/id_ed25519_sk` key-handle files (enforcing physical touch `UP` by default, optional `verify-required` PIN/biometric, and `no-touch-required`).
- **Filter `authorized_keys` to Ed25519 & FIDO2 Ed25519:**
  ```bash
  grep -E '^(restrict,?|no-touch-required,?|verify-required,?)*(ssh-ed25519|sk-ssh-ed25519@openssh\.com) ' ~/.ssh/authorized_keys > ~/.mote/authorized_keys
  chmod 600 ~/.mote/authorized_keys
  ```

---

## 3. Run the Hardened Multi-Session Daemon (`mote daemon`)

One daemon serves concurrent UDP roaming shells (`UDP/4242`) and TCP fallback shells, `exec`, `-L`/`-R`/`-D`/Unix forwarding, `mote cp`, and Human ↔ AI co-pilot attach/handoff/blob streams (`TCP/4443`):

```bash
mote daemon \
  --key ~/.mote/server.key \
  --auth ~/.mote/authorized_keys \
  --audit-log ~/.mote/audit.jsonl \
  --udp 0.0.0.0:4242 \
  --tcp 0.0.0.0:4443 \
  --privsep
```

Production ops options:
- `--privsep`: spawns a privileged exec broker monitor + a strictly sandboxed network worker (Linux `seccomp-bpf` blocking `execve`/`fork`/`vfork`/non-thread `clone`/`memfd`, macOS Seatbelt `sandbox_init`, Windows Job Object `ActiveProcessLimit=1`) bootstrapped via an authenticated stdin pipe (`MPB1`).
- `--sandbox`: applies OS syscall hardening in single-process daemon mode.
- `--run-as <user>`: bind ports first, then drop privileges (`initgroups` + `setresgid`/`setresuid`) on Unix.
- `--ca <ca_pub_file>`: trust an Ed25519 certificate authority for short-lived scoped `MoteCert` grants.
- **Zero-downtime reload:** Send `kill -HUP <pid>` to reload `--auth` and `--ca` live without dropping active sessions.
- **Service templates:** See [`packaging/moted.service`](../../packaging/moted.service) (`systemd`), [`packaging/com.mote.daemon.plist`](../../packaging/com.mote.daemon.plist) (`launchd`), and [`packaging/install-windows-service.ps1`](../../packaging/install-windows-service.ps1) (Windows Service).

---

## 4. Daily Commands

```bash
# First connect with interactive TCP-only TOFU (verifies SHA256 fingerprint & saves to known_hosts)
mote --tofu prod

# Roaming shell with persistent named session (survives Wi-Fi / IP switch & disconnect)
mote -s work prod

# Opt-in raw encrypted PTY passthrough (Kitty/Sixel images, OSC 52 clipboard, mouse)
mote --raw prod

# Non-interactive binary-clean exec with stdin piping + ProxyJump (-J)
tar cf - ./build | mote -J bastion prod -- "tar xf - -C /srv/releases"

# Port forwarding: local TCP (-L), Unix socket (-L), remote TCP (-R), SOCKS5 (-D)
mote -L 8080:127.0.0.1:80 prod
mote -L /tmp/docker.sock:/var/run/docker.sock prod
mote -R 9000:127.0.0.1:3000 prod
mote -D 1080 prod

# Encrypted SHA-256 verified file & recursive directory copy
mote cp ./app.tar.zst prod:/tmp/app.tar.zst
mote cp -r ./config-dir prod:/etc/myapp
```

---

## 5. Live Human ↔ AI Agent Co-Pilot & Lazy Blobs

```bash
# 1. Human opens a persistent session
mote -s deploy prod

# 2. AI agent attaches read-only and receives clean structured JSONL screen + exit snapshots
mote attach -s deploy --read-only --json prod

# 3. Human explicitly grants write control to the AI agent (recorded in signed audit log)
mote handoff -s deploy --to agent prod

# 4. Human reclaims control at any time (agents cannot override a human-owned session)
mote handoff -s deploy --to human prod

# 5. Fetch large (>= 4 KiB) command outputs lazily by SHA-256 byte range
mote blob fetch <64-hex-sha256> --offset 0 --len 4096 prod
```

---

## 6. QR Device Pairing (`pair`/`join`), Ephemeral LLM Grants (`grant`), & Audit Logs

```bash
# Pair a Termux phone or new laptop in 3 seconds (prints Unicode QR; private key stays on device)
sudo mote pair --key /etc/mote/host_ed25519 --auth /etc/mote/authorized_keys
# On the phone / laptop:
mote join 'mote://pair?h=...&p=...&c=...&e=...' --name termux-phone

# Delegate temporary least-privilege access to an LLM agent (RAM-only key, auto-expires in 15m)
export MOTE_GRANT=$(mote grant --ca ~/.mote/ca.key --ttl 900 --caps exec --cmd-prefix "git status")
mote grant inspect
mote prod -- "git status -sb"

# Issue a 15-minute certificate file for an existing Ed25519 or FIDO2 key
mote cert issue \
  --ca ~/.mote/ca.key \
  --subject ~/.mote/agent.pub \
  --ttl 900 \
  --caps exec \
  --cmd-prefix "git status" \
  -o /tmp/agent.cert

mote cert inspect /tmp/agent.cert
mote --cert /tmp/agent.cert -i ~/.mote/agent.key prod -- "git status -sb"

# Verify the daemon's append-only Ed25519 hash-chained JSONL audit log offline
mote audit verify ~/.mote/audit.jsonl --server-pub <64-hex-server-pub>
```

---

## 7. Cohabiting Safely with OpenSSH

| Layer | OpenSSH (`sshd`) | Mote (`mote daemon`) | Conflict? |
| :--- | :--- | :--- | :--- |
| **Ports** | `TCP/22` | `UDP/4242` + `TCP/4443` | None |
| **Keys & Agent** | `~/.ssh/id_ed25519`, `SSH_AUTH_SOCK` | Read-only reuse (incl. passphrases) | None |
| **Config & Hosts** | `~/.ssh/config`, `~/.ssh/known_hosts` | Reads config & honors `@revoked` / pins | None |
| **Binary Name** | `ssh` | `mote` (keep separate — never alias `ssh=mote`) | None |
