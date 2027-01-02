# Getting Started with Mote

<p align="left">
  <img src="../../assets/icon.svg" alt="Mote icon" width="48" />
</p>

**First time here?** [Run a local benchmark](../../README.md#try-it-in-under-a-minute), [pair a phone](../guides/termux-android.md) or [watch a real session roam](../demos/README.md). If you already have a server, jump to [key management](#manage-authorized-keys) or [agent grants](#delegation).

> **Early beta.** Mote has had no independent third-party security or cryptographic audit. Keep OpenSSH available for recovery. Mote uses its own protocol, so install it on both ends. You can reuse OpenSSH Ed25519 keys, `known_hosts`, `config` and `ssh-agent`.

## 1. Install or Build

### Native Linux Distro Packages (`mote` + `moted.service` + `man 1 mote`)

- **Debian / Ubuntu (`amd64` / `arm64`, static musl binary):**
  ```bash
  curl -fsSLO https://github.com/conreo/mote/releases/download/v0.7.0-beta.1/mote_0.7.0-beta.1_amd64.deb
  sudo apt install ./mote_0.7.0-beta.1_amd64.deb
  ```
- **Fedora / RHEL / Rocky / Alma (`x86_64` / `aarch64`, static musl binary):**
  ```bash
  sudo dnf install https://github.com/conreo/mote/releases/download/v0.7.0-beta.1/mote-0.7.0-beta.1-1.x86_64.rpm
  ```
  Debian and RPM packages create the unprivileged `mote` system user, generate `/etc/mote/host_ed25519` (`0600 mote:mote`) on first install, preserve `/etc/mote/authorized_keys` across upgrades, and install `moted.service` running with **`--sandbox`** (`ProtectSystem=strict`, `PrivateTmp=yes`, `ReadWritePaths=/var/log/mote /var/lib/mote`).
- **Arch, CachyOS and Omarchy.** From a checkout, choose [prebuilt mote-bin](../../packaging/aur-bin/PKGBUILD) or the [source package](../../packaging/arch/PKGBUILD). Both need a one-time host key setup on a fresh server.
  ```bash
  (cd packaging/aur-bin && makepkg -si)
  # For a source build instead, use (cd packaging/arch && makepkg -si)
  sudo mote keygen /etc/mote/host_ed25519
  sudo chown mote:mote /etc/mote/host_ed25519 && sudo chmod 600 /etc/mote/host_ed25519
  sudo chgrp mote /etc/mote/authorized_keys && sudo chmod 640 /etc/mote/authorized_keys
  ```
  *(Note: The Arch `PKGBUILD` installs `moted.service` and config templates without generating `/etc/mote/host_ed25519` automatically.)*

### Checksum-Verified Binary Installer / Homebrew / Windows / Source

- **Linux, macOS & Android Termux:**
  ```bash
  curl -fsSL https://raw.githubusercontent.com/conreo/mote/v0.7.0-beta.1/packaging/install.sh -o install-mote.sh
  bash install-mote.sh --version v0.7.0-beta.1
  ```
  Verifies `SHA256SUMS.txt` fail-closed and installs the `mote` binary only (no server config or systemd unit) into `/usr/local/bin` (falling back to `~/.local/bin` if not writable, or `$PREFIX/bin` on Termux). Supports `--dir`, `--version`, and `--static`.
- **Homebrew** — [tap formula](../../packaging/homebrew/mote.rb) for macOS and Linux on Intel and ARM64. Use `brew install conreo/tap/mote` once the tap publishes it. The pinned installer works independently.
- **Windows:** Download `mote-windows-x86_64.exe` from **[GitHub Releases](https://github.com/conreo/mote/releases)**.
- **From source (Rust 1.89+, pure-Rust crypto & compression — no OpenSSL or C `libzstd`):**
  ```bash
  git clone https://github.com/conreo/mote.git
  cd mote/rust
  cargo build --release --locked
  ./target/release/mote --version
  ```

---

## 2. Pair your first device on a Debian or RPM server

`moted` needs at least one client key or trusted CA to start. The pairing command opens its own temporary listener, so you can enroll a device before starting the service.

**On the server**, run

```bash
sudo mote pair \
  --key /etc/mote/host_ed25519 \
  --auth /etc/mote/authorized_keys
```

Allow the client to reach the temporary TCP port shown in the invitation. To choose a fixed port, append `--bind 0.0.0.0:4449 --host SERVER_IP:4449`. Replace `SERVER_IP` with an address the client can reach.

**On your laptop, desktop or phone**, read the entire printed `mote join` command and check the server address. Run that command within 60 seconds. You can append `--name laptop` to label the device. For the default client identity, use `mote id` in a second terminal to check its fingerprint.

`mote join` can reuse an existing Ed25519 key. Otherwise it generates `~/.mote/id_ed25519` (`0600`). The private key stays on the device. Pairing pins **both** UDP `4242` and TCP `4443` server host keys in `~/.ssh/known_hosts`.

**Back on the server**, approve the device only if the fingerprint matches. Once pairing succeeds, close the temporary pairing port and start the service.

```bash
sudo systemctl enable --now moted
```

After pairing additional devices, run `sudo systemctl reload moted`.

**On the client**, replace `SERVER` with the address from the invitation. Test a command and a file transfer, then open a named shell.

```bash
mote SERVER -- 'uname -a'
printf 'Hello from Mote\n' >example.txt
mote cp ./example.txt SERVER:/var/lib/mote/example.txt
mote -s work SERVER
```

> **Note on accounts:** Mote connects as the OS user running `moted` (e.g., `mote` under systemd). Any `user@` prefix is parsed for compatibility but does not switch remote OS accounts.

---

## 3. Manual Daemon Setup (Without systemd)

```bash
# On the CLIENT (if you don't already have an Ed25519 key):
mote keygen
mote id | awk '/Public key:/ { sub(/^.*Public key:[[:space:]]*/, ""); print }' > laptop.pub
# Transfer only laptop.pub to the server via your existing trusted channel.

# On the SERVER:
mkdir -p ~/.mote && chmod 700 ~/.mote
mote keygen ~/.mote/host_ed25519
# Check laptop.pub before adding it, then enroll atomically with mote auth add:
cat ./laptop.pub
mote auth add ./laptop.pub --auth ~/.mote/authorized_keys

# Start the interactive daemon (--sandbox allows interactive PTYs)
mote daemon \
  --key ~/.mote/host_ed25519 \
  --auth ~/.mote/authorized_keys \
  --audit-log ~/.mote/audit.jsonl \
  --udp 0.0.0.0:4242 \
  --tcp 0.0.0.0:4443 \
  --sandbox
```

### Manage authorized keys

`mote auth` (`v0.6.3-beta.1+`) manages `authorized_keys` atomically with deduplication, symlink preservation, and lockout protection. Check `mote help auth` to verify all three subcommands (`list`, `add`, `revoke`).

**Add a device.** Transfer only the client's public `.pub` file to the server. Check the fingerprint with the device owner. From the server, run

```sh
sudo mote auth add ./laptop.pub --comment "Travel laptop" --auth /etc/mote/authorized_keys
sudo mote auth list --auth /etc/mote/authorized_keys
sudo systemctl reload moted
```

For a manual daemon using the default file, omit `--auth` and `sudo`. The CLI uses `--auth` first, then `MOTE_AUTH_KEYS`, then `~/.mote/authorized_keys`. Start the daemon with the **same path** via `--auth`. A new file is mode `0600` on Unix. When creating a file for a different service user, check that the user can read it.

A quoted public line also works, for example `mote auth add "$(cat laptop.pub)"`. Supply one OpenSSH Ed25519 or FIDO2 SK Ed25519 line. Adding the same key again keeps its original label and options. List shows the SHA-256 fingerprint, key type, SK application, options and comment when present. Changes are locked and atomic. Existing Unix ownership and mode are preserved. Symlinks must resolve to regular files up to 1 MiB.

**Remove a device.** Copy its fingerprint from the list and replace the placeholder below. You can also use a unique `SHA256:` prefix or a quoted public key. The raw base64 field from the public line also works. A missing or ambiguous match leaves the file untouched.

```sh
sudo mote auth revoke 'SHA256:REPLACE_WITH_FINGERPRINT' --auth /etc/mote/authorized_keys
sudo systemctl reload moted
```

**Keep a recovery path.** Test another key in a second session before removing your last working key. Only `--force` permits an empty key file. If there is no trusted CA, an empty reload **keeps the previous keys active**. Stop the service to cut access or add a replacement key and reload. Existing sessions survive a reload. Review the daemon logs for the result.

### Daemon Modes Matrix

| Mode | Interactive PTY / `--raw` | `exec`, `cp`, `forward`, `attach` | Process Isolation |
| :--- | :--- | :--- | :--- |
| **`--privsep`** *(strongest isolation)* | **Allowed** (PTYs brokered by Monitor via `MPP1`) | **Allowed** (`exec` brokered by Monitor via `MPS1`) | Multi-process: Monitor broker (pinned `--shell`) + locked network/crypto/VT worker (Linux `seccomp-bpf` no-exec/no-fork, macOS Seatbelt, Windows Job Object). Cannot combine with `--run-as` (run monitor as target user instead). |
| **`--sandbox`** *(default in service units)* | **Allowed** | **Allowed** | Single-process hardening + Linux/Android `seccomp-bpf` denylist |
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

Run `mote id` to check the default identity. Current source builds also support `mote id HOST` for host-specific settings.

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

# Encrypted SHA-256 verified streaming file & recursive directory copy (unlimited size; explicit filename required)
# Under systemd moted (ProtectSystem=strict + PrivateTmp=yes), write to /var/lib/mote/
mote cp ./app.tar.zst SERVER:/var/lib/mote/app.tar.zst
mote cp SERVER:/var/lib/mote/app.tar.zst ./downloaded.tar.zst
mote cp -r ./dist SERVER:/var/lib/mote/dist
mote cp -r SERVER:/var/lib/mote/dist ./dist-back
```

---

<a id="delegation"></a>

## 6. Scoped CA Delegation (`grant` / `cert`), Observation, & Audit

To accept `mote grant` or `mote cert` credentials, configure the daemon with `--ca <ca_pub_file>` (canonical alias `--trusted-ca` in newer builds):

```bash
# Create a CA keypair and extract its public key
mote keygen ~/.mote/ca.key
mote id -i ~/.mote/ca.key | awk '/Public key:/ { sub(/^.*Public key:[[:space:]]*/, ""); print }' > ~/.mote/ca.pub

# Restart daemon with --ca ~/.mote/ca.pub (can be used with or without --auth)
```

**Ephemeral bearer grants (`mote grant`)**

Keep the CA key on the operator's machine. Install only the public file on the server. A command prefix permits extra arguments. Choose a command safe for that scope. [Agent instructions](../../integrations/agent-skill/SKILL.md) and the [MCP server](../../integrations/mote-mcp/README.md) show how to keep long-lived keys outside the agent's environment.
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
# Current source build only, one agent JSON snapshot
mote attach -s work --agent --json --once SERVER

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
