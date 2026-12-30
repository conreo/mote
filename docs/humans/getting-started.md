# Getting Started with Mote

<p align="left">
  <img src="../../assets/icon.svg" alt="Mote icon" width="48" />
</p>

This guide walks through installing `mote`, enrolling your first client via QR pairing (or `--tofu`), running the multi-session daemon alongside OpenSSH, and using daily shell, `exec`, `cp`, forwarding, CA delegation, and audit commands.

---

## 1. Install or Build

### Native Linux Distro Packages (`mote` + `moted.service` + `man 1 mote`)

- **Debian / Ubuntu (`amd64` / `arm64`, static musl binary):**
  ```bash
  curl -fsSLO https://github.com/conreo/mote/releases/download/v0.6.2-beta.1/mote_0.6.2-beta.1_amd64.deb
  sudo apt install ./mote_0.6.2-beta.1_amd64.deb
  ```
- **Fedora / RHEL / Rocky / Alma (`x86_64` / `aarch64`, static musl binary):**
  ```bash
  sudo dnf install https://github.com/conreo/mote/releases/download/v0.6.2-beta.1/mote-0.6.2-beta.1-1.x86_64.rpm
  ```
  Debian and RPM packages create the unprivileged `mote` system user, generate `/etc/mote/host_ed25519` (`0600 mote:mote`) on first install, preserve `/etc/mote/authorized_keys` across upgrades, and install `moted.service` running with **`--sandbox`** (`ProtectSystem=strict`, `PrivateTmp=yes`, `ReadWritePaths=/var/log/mote /var/lib/mote`).
- **Arch Linux (`PKGBUILD` — builds from source):**
  ```bash
  cd packaging/arch && makepkg -si
  sudo mote keygen /etc/mote/host_ed25519
  sudo chown mote:mote /etc/mote/host_ed25519 && sudo chmod 600 /etc/mote/host_ed25519
  sudo chgrp mote /etc/mote/authorized_keys && sudo chmod 640 /etc/mote/authorized_keys
  ```
  *(Note: The Arch `PKGBUILD` installs `moted.service` and config templates without generating `/etc/mote/host_ed25519` automatically.)*

### Checksum-Verified Binary Installer / Homebrew / Windows / Source

- **Linux, macOS & Android Termux:**
  ```bash
  curl -fsSL https://raw.githubusercontent.com/conreo/mote/main/packaging/install.sh | bash
  ```
  Verifies `SHA256SUMS.txt` fail-closed and installs the `mote` binary only (no server config or systemd unit) into `/usr/local/bin` (falling back to `~/.local/bin` if not writable, or `$PREFIX/bin` on Termux). Supports `--dir`, `--version`, and `--static`.
- **Homebrew:** [`packaging/mote.rb`](../../packaging/mote.rb)
- **Windows:** Download `mote-windows-x86_64.exe` from **[GitHub Releases](https://github.com/conreo/mote/releases)**.
- **From source (Rust 1.89+, pure-Rust crypto & compression — no OpenSSL or C `libzstd`):**
  ```bash
  git clone https://github.com/conreo/mote.git
  cd mote/rust
  cargo build --release
  ./target/release/mote --version
  ```

---

## 2. Recommended First-Run Setup (Debian / RPM Service + QR Pairing)

`moted` refuses to start until at least one client key or trusted CA is configured. Enroll your first device first:

**Server:**
```bash
sudo mote pair \
  --key /etc/mote/host_ed25519 \
  --auth /etc/mote/authorized_keys
```
*(Ensure the temporary pairing port printed in the URI is reachable, or pass `--bind 0.0.0.0:4449 --host <server-ip>:4449`. Confirm the joining device's fingerprint when prompted.)*

**Client** (laptop, desktop, or Android Termux):
```bash
mote join 'mote://pair?h=...&p=...&c=...&e=...' --name laptop
mote id
```
`mote join` generates `~/.mote/id_ed25519` (`0600`) if you don't have one yet (private key never leaves your device) and pins **both** UDP `4242` and TCP `4443` server host keys in `~/.ssh/known_hosts`.

**Server — enable and start `moted`:**
```bash
sudo systemctl enable --now moted
# Whenever you pair additional devices later:
sudo systemctl reload moted
```

**Client — verify shell, exec, and copy:**
```bash
mote -s work SERVER
mote SERVER -- 'uname -a'
mote cp ./example.txt SERVER:/var/lib/mote/example.txt
```

> **Note on accounts:** Mote connects as the OS user running `moted` (e.g., `mote` under systemd). Any `user@` prefix is parsed for compatibility but does not switch remote OS accounts.

---

## 3. Manual Daemon Setup (Without systemd) & Daemon Modes

```bash
# On the CLIENT (if you don't already have an Ed25519 key):
mote keygen
mote id | awk '/Public key:/ { sub(/^.*Public key:[[:space:]]*/, ""); print }'
# Copy the printed `ssh-ed25519 ...` line to the server!

# On the SERVER:
mkdir -p ~/.mote && chmod 700 ~/.mote
mote keygen ~/.mote/host_ed25519
printf '%s\n' '<paste-client-ssh-ed25519-public-key-line>' >> ~/.mote/authorized_keys
chmod 600 ~/.mote/authorized_keys

# Start the interactive daemon (--sandbox allows interactive PTYs)
mote daemon \
  --key ~/.mote/host_ed25519 \
  --auth ~/.mote/authorized_keys \
  --audit-log ~/.mote/audit.jsonl \
  --udp 0.0.0.0:4242 \
  --tcp 0.0.0.0:4443 \
  --sandbox
```

### Daemon Modes Matrix

| Mode | Interactive PTY / `--raw` | `exec`, `cp`, `forward`, `attach` | Process Isolation |
| :--- | :--- | :--- | :--- |
| **`--sandbox`** *(recommended default for shells)* | **Allowed** | **Allowed** | Single-process hardening + Linux/Android `seccomp-bpf` denylist |
| **`--privsep`** *(restricted non-PTY server)* | **Denied** (`privsep_pty_denied`) | **Allowed** (`exec` brokered by monitor) | Multi-process: Monitor broker + locked worker (Linux `seccomp-bpf` no-exec/no-fork, macOS Seatbelt, Windows Job Object). Cannot combine with `--run-as` (run monitor as target user instead). |
| *(none)* | Allowed | Allowed | Basic `RLIMIT_CORE=0` / `PR_SET_DUMPABLE=0` hardening only |

- **Live reload:** Send `kill -HUP <pid>` (or `sudo systemctl reload moted`) to reload `--auth` and `--trusted-ca` live without dropping active sessions. If the reloaded file contains zero keys and no CA is configured, reload fails closed and preserves the previous authorization set (logged to daemon stderr).
- **Service templates:** [`packaging/moted.service`](../../packaging/moted.service) (`systemd`), [`packaging/com.mote.daemon.plist`](../../packaging/com.mote.daemon.plist) (`launchd`), and [`packaging/install-windows-service.ps1`](../../packaging/install-windows-service.ps1) (all default to `--sandbox`).

---

## 4. Keys, Identity Precedence, & FIDO2 Hardware Keys

Mote uses Ed25519 exclusively (permanently dropping RSA-SHA1, DSA, ECDSA, and password auth). Default client identity resolution order:

1. `MOTE_GRANT` environment variable (when neither `-i` nor `--cert` is passed)
2. Explicit `-i <key|agent>`
3. Matching `IdentityFile` in `~/.ssh/config`
4. `~/.mote/id_ed25519` *(created by `mote join` or `mote keygen`)*
5. `~/.ssh/id_ed25519` *(plaintext or passphrase-encrypted `aes256-ctr` + `bcrypt`)*
6. `~/.ssh/id_ed25519_sk` *(FIDO2 / YubiKey hardware key handle delegated to `SSH_AUTH_SOCK`)*
7. `SSH_AUTH_SOCK` (`ssh-agent`, supporting `ssh-ed25519` and `sk-ssh-ed25519@openssh.com`)
8. Interactive TTY first-run prompt to generate `~/.mote/id_ed25519` (`0600`)

Run `mote id [host]` at any time to verify which identity Mote will present.

> **Important when reusing OpenSSH `authorized_keys`:** Only copy public keys you intentionally authorize for Mote. OpenSSH option flags like `restrict` or `command="..."` are **not** translated into Mote capability policies (use `mote cert` or `mote grant` for scoped command restrictions). For FIDO2 keys, Mote enforces `UP` touch by default, optional `verify-required`, and `no-touch-required`.

---

## 5. Daily Commands & Limits

```bash
# First connect without QR pairing (TCP-only TOFU; verifies fingerprint & saves to known_hosts)
mote --tofu SERVER

# Roaming shell + named detached session (retained in daemon RAM for 1h; lost on daemon restart)
# Scrollback inside roaming shell: Ctrl+] enters overlay, PgUp/PgDn pages, Esc exits
mote -s work SERVER

# Raw TCP PTY passthrough (Kitty/Sixel graphics, OSC 52 clipboard, mouse reporting)
mote --raw SERVER

# Bounded binary-clean exec (<=16 MiB buffered stdin, <=16 MiB stdout & stderr) + ProxyJump
printf 'hello\n' | mote -J bastion SERVER -- 'wc -c'

# Port forwarding: local TCP (-L), Unix socket (-L), single-connection remote TCP (-R), SOCKS5 (-D)
mote -L 8080:127.0.0.1:80 SERVER
mote -L /tmp/docker.sock:/var/run/docker.sock SERVER
mote -R 9000:127.0.0.1:3000 SERVER      # Accepts 1 inbound connection (120s accept timeout)
mote -D 1080 SERVER

# Encrypted SHA-256 verified file & recursive directory copy (<=256 MiB; explicit filename required)
# Under systemd moted (ProtectSystem=strict + PrivateTmp=yes), write to /var/lib/mote/
mote cp ./app.tar.zst SERVER:/var/lib/mote/app.tar.zst
mote cp SERVER:/var/lib/mote/app.tar.zst ./downloaded.tar.zst
mote cp -r ./dist SERVER:/var/lib/mote/dist
mote cp -r SERVER:/var/lib/mote/dist ./dist-back
```

---

## 6. Scoped CA Delegation (`grant` / `cert`), Observation, & Audit

To accept `mote grant` or `mote cert` credentials, configure the daemon with `--ca <ca_pub_file>` (canonical alias `--trusted-ca` in newer builds):

```bash
# Create a CA keypair and extract its public key
mote keygen ~/.mote/ca.key
mote id -i ~/.mote/ca.key | awk '/Public key:/ { sub(/^.*Public key:[[:space:]]*/, ""); print }' > ~/.mote/ca.pub

# Restart daemon with --ca ~/.mote/ca.pub (can be used with or without --auth)
```

**Ephemeral bearer grants (`mote grant`):**
```bash
# Treat grant tokens as bearer secrets (they embed the ephemeral private seed)
grant=$(mote grant --ca ~/.mote/ca.key --ttl 900 --caps exec --cmd-prefix 'git status') || exit 1
MOTE_GRANT="$grant" mote grant inspect
MOTE_GRANT="$grant" mote SERVER -- 'git status -sb'
unset grant
```

**Certificate files (`mote cert`):**
```bash
mote cert issue \
  --ca ~/.mote/ca.key \
  --subject ~/.mote/agent.pub \
  --ttl 900 \
  --caps exec \
  --cmd-prefix 'git status' \
  -o /tmp/agent.cert
mote cert inspect /tmp/agent.cert
mote --cert /tmp/agent.cert -i ~/.mote/agent.key SERVER -- 'git status -sb'
```

**Live read-only observation & experimental collaboration:**
```bash
# Live structured JSONL screen + exit_code stream (read-only CLI observer)
mote attach -s work --read-only --json SERVER

# Experimental protocol controls (two-client CLI write-attach is not yet exposed):
mote handoff -s work --to agent SERVER
mote blob fetch <64-hex-sha256> --offset 0 --len 65536 SERVER
```

**Offline signed event log verification:**
```bash
mote audit verify /var/log/mote/audit.jsonl --server-pub <64-hex-server-pub>
```

---

## 7. Cohabiting Safely with OpenSSH

| Layer | OpenSSH (`sshd`) | Mote (`mote daemon`) | Conflict? |
| :--- | :--- | :--- | :--- |
| **Ports** | `TCP/22` | `UDP/4242` + `TCP/4443` | None |
| **Keys & Agent** | `~/.ssh/id_ed25519`, `SSH_AUTH_SOCK` | Read-only reuse (Mote defaults to `~/.mote/id_ed25519` first) | None |
| **Config & Hosts** | `~/.ssh/config`, `~/.ssh/known_hosts` | Reads `HostName`/`IdentityFile`/`Port`; honors `@revoked` | None |
| **Binary Name** | `ssh` | `mote` (keep separate — never alias `ssh=mote`) | None |
