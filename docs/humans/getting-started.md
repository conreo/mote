# Getting Started with Mote

<p align="left">
  <img src="../../assets/icon.svg" alt="Mote icon" width="48" />
</p>

This guide walks you through building `mote`, setting up keys, launching your first roaming shell or post-quantum remote command, and running Mote peacefully alongside OpenSSH.

---

## 1. Prerequisites & Building

Mote's production binary is written in Rust (`v0.1.0-alpha.1`) and compiles to a single **~844 KB** executable on Linux, macOS, and Windows with no external runtime dependencies (no OpenSSL, no `libzstd.so` needed).

### Linux & macOS

```bash
git clone https://github.com/conreo/mote.git
cd mote/rust
cargo build --release
```

Your binary is at `rust/target/release/mote`. Optional: install it on your `PATH`:

```bash
cp target/release/mote ~/.local/bin/mote
```

### Windows (PowerShell)

```powershell
git clone https://github.com/conreo/mote.git
cd mote\rust
cargo build --release
.\target\release\mote.exe bench
```

### Verify Your Build

Run the built-in unified Post-Quantum benchmark to confirm everything works locally:

```bash
mote bench   # Unified PQ ML-KEM-768+X25519 handshake + 2,000-line burst + VT throughput
```

---

## 2. Keys & Trust Model

Mote uses **Ed25519** for all host and client identities — no passwords, no RSA-SHA1, no TOFU surprises.

### Option A: Generate Fresh Mote Keys (works for both `MOTE/1` and `MOTE/2`)

```bash
mkdir -p ~/.mote && chmod 700 ~/.mote

# On the server:
mote keygen ~/.mote/server.key
# Prints: public=<64-hex-server-pubkey>   (save this value!)

# On the client:
mote keygen ~/.mote/client.key
# Prints: public=<64-hex-client-pubkey>
```

`mote keygen` creates private keys exclusively with mode `0600` and refuses to overwrite an existing file.

On the server, put the client's 64-character hex public key (one per line) into `~/.mote/authorized_keys`.

### Option B: Reuse Existing OpenSSH Ed25519 Keys (works for BOTH `serve`/`connect` and `exec-serve`/`exec`)

Every Mote command directly reads standard OpenSSH files:

- Private key: `~/.ssh/id_ed25519` (unencrypted OpenSSH Ed25519 PEM) **or** pass `agent` to sign via your running `ssh-agent` (`SSH_AUTH_SOCK`).
- Authorized keys: any file containing standard `ssh-ed25519 AAAA... comment` lines (or 64-char hex keys).

> **Why did Mote reject my `~/.ssh/authorized_keys`?**
> Mote fails closed on legacy key types (`ssh-rsa`, `ssh-dss`, `ecdsa-*`) and unsupported authorized-key options. If your `~/.ssh/authorized_keys` contains older keys, extract only your Ed25519 keys for Mote:
>
> ```bash
> grep '^ssh-ed25519 ' ~/.ssh/authorized_keys > ~/.mote/authorized_keys
> chmod 600 ~/.mote/authorized_keys
> ```

---

## 3. Running an Interactive Roaming Shell (Post-Quantum UDP)

Mote's interactive shell runs over **Post-Quantum UDP (`ML-KEM-768 + X25519` + 34-byte stateless DoS cookie + epoch rekeying)** and survives network switches and laptop sleep.

**On the server** (open UDP port `4242` in your firewall):

```bash
mote serve 0.0.0.0:4242 ~/.mote/server.key ~/.mote/authorized_keys
```

You can optionally pass a custom shell as a 4th argument (e.g., `/bin/zsh` or `pwsh.exe`).

**On the client (with a key file or `agent` via `SSH_AUTH_SOCK`):**

```bash
mote connect my-server.example.com:4242 ~/.ssh/id_ed25519 <64-hex-server-pubkey>
# Or authenticate via your existing ssh-agent:
mote connect my-server.example.com:4242 agent <64-hex-server-pubkey>
```

What happens automatically while you work:
- Massive output bursts (`cat` of a huge file, `cargo build`, `tail -f`) are absorbed by the server-side VT and coalesced into a single tiny diff of the visible rows.
- If your laptop changes Wi-Fi or hops to mobile tethering, the next authenticated packet seamlessly migrates the session to your new IP/port.
- When you exit the shell, Mote flushes the final screen state and returns the real remote exit code.

---

## 4. Running Post-Quantum Remote Commands (TCP `exec`)

Mote's `exec` mode runs over standard TCP (works cleanly through corporate/hotel firewalls on port `443` or `4443`) using the exact same hybrid **`ML-KEM-768 + X25519`** key exchange. It keeps `stdout` and `stderr` strictly separated and binary-clean (no PTY corruption).

**On the server:**

```bash
mote exec-serve 0.0.0.0:4443 ~/.mote/server.key ~/.mote/authorized_keys
```

**On the client (with a key file):**

```bash
mote exec my-server.example.com:4443 ~/.ssh/id_ed25519 <64-hex-server-pubkey> "uname -a && ls -la"
```

**On the client (with `ssh-agent` — private key never leaves the agent):**

```bash
export SSH_AUTH_SOCK="${SSH_AUTH_SOCK}"
mote exec my-server.example.com:4443 agent <64-hex-server-pubkey> "df -h"
```

**Optional OpenSSH `known_hosts` enforcement:**

Set `MOTE_KNOWN_HOSTS` to cross-check the remote server key against your OpenSSH `known_hosts` file (supporting `[host]:port`, `|1|` HMAC-SHA1 hashed hosts, wildcards, and `@revoked` precedence):

```bash
MOTE_KNOWN_HOSTS=~/.ssh/known_hosts \
  mote exec my-server.example.com:4443 agent <64-hex-server-pubkey> "uptime"
```

If the host key is marked `@revoked` or conflicts with an existing pinned entry, `mote` aborts before completing the connection.

---

## 5. Cohabiting Safely with OpenSSH

You can run OpenSSH (`sshd`) and Mote on the same server indefinitely:

| Layer | OpenSSH (`sshd`) | Mote (`mote`) | Conflict? |
| :--- | :--- | :--- | :--- |
| **Network port** | `TCP/22` | `UDP/4242` (`serve`) / `TCP/443` or `4443` (`exec-serve`) | None |
| **Client keys** | `~/.ssh/id_ed25519` | Reads `~/.ssh/id_ed25519` read-only (`exec`) | None |
| **Agent** | `SSH_AUTH_SOCK` | Talks to the same `ssh-agent` (`exec ... agent`) | None |
| **Known hosts** | `~/.ssh/known_hosts` | Reads via `MOTE_KNOWN_HOSTS` read-only | None |
| **Authorized keys** | `~/.ssh/authorized_keys` | Recommended: `~/.mote/authorized_keys` (Ed25519 only) | None |

---

## 6. Quick Troubleshooting

| Symptom | Cause & Fix |
| :--- | :--- |
| `mote: key file already exists` | `mote keygen` refuses to overwrite existing keys for safety. Choose a new filename or remove the old key intentionally. |
| `mote: host key revoked in known_hosts` | Your `MOTE_KNOWN_HOSTS` file contains a matching `@revoked` entry for this host/key. Do not connect until verified. |
| `mote: unsupported key type` on `authorized_keys` | The file contains a legacy non-Ed25519 key (e.g., `ssh-rsa`). Filter to `ssh-ed25519` lines only. |
| `exec` command truncated / failed over 16 MiB | `MOTE/2` bounds single-shot `exec` capture to 16 MiB per stream (`stdout`/`stderr`) to prevent server OOM. Stream larger artifacts or wait for `v0.3.0` chunked `mote cp`. |

---

## Next Steps

- Understand *why* Mote is so small and fast: **[Core Concepts](concepts.md)**
- Inspect the cryptographic guarantees: **[Security Policy](../../SECURITY.md)**
- Dive into the wire format or contribute: **[LLM / Engineering Reference](../../LLMS.md)**
