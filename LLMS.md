# Mote — Engineering & Agent Operations Guide

This guide tracks `v0.6.3-beta.1` and `main` (including `auth`, `attach --agent`, and `attach --once`). Mote runs its own wire protocol on both ends and can reuse OpenSSH Ed25519 keys, `known_hosts`, `config` and `ssh-agent`. For delegated operations use the [agent skill](integrations/agent-skill/SKILL.md) or [stdio MCP server](integrations/mote-mcp/README.md).

> **Audience:** Coding agents, LLMs, operators, and contributors working on `conreo/mote`.
> **Human docs:** [README.md](README.md) · [docs/humans/getting-started.md](docs/humans/getting-started.md) · [docs/humans/concepts.md](docs/humans/concepts.md)
> **Deep specs:** [docs/llm/protocol.md](docs/llm/protocol.md) · [docs/llm/architecture.md](docs/llm/architecture.md) · [SECURITY.md](SECURITY.md) · [proofs/MoteProtocol.lean](proofs/MoteProtocol.lean)

---

## 1. Implementation & Maturity Boundaries

- **Production implementation:** Rust `2021` in [rust/](rust/) (MSRV **Rust 1.89+** per locked `ml-kem 0.3.8` / `keccak 0.2.4`; pure-Rust crypto & `miniz_oxide` DEFLATE — no OpenSSL or C `libzstd`).
- **CI test coverage:** Rust release test suite runs natively on Linux `x86_64`, Linux `aarch64`, macOS `arm64`, and Windows `x86_64`. Android `aarch64` (`mote-android-aarch64`) is cross-built with Android NDK (not natively test-executed in CI). On Linux CI, `.deb` packages run install & smoke checks (`apt-get install -y`), while `.rpm` packages are inspected via `rpm -qlvp`.
- **Formal model:** [proofs/MoteProtocol.lean](proofs/MoteProtocol.lean) is checked with Lean `4.35.0` (**37 explicit `#print axioms` reports, zero `sorryAx`**). Proofs check the modeled protocol state machines, not the Rust compiler or third-party crypto crates.
- **Historical Blood prototype:** [src/](src/) (`Blood 0.0.26`) is an earlier reference prototype using legacy MOTE/1 + zstd conventions; it is **not** wire-identical to the current `v0.6.x` Rust DEFLATE/16 KiB TCP implementation.
- **Audit status:** Early beta without an independent third-party cryptographic audit.

---

## 2. Canonical CLI Surface (`mote --help` writes to `stdout`)

```text
# Connect (runs under the daemon's OS user; `user@` does not switch remote OS accounts)
mote [CLIENT_OPTS] <host[:port]>                   # Roaming UDP shell (4242, 1.5s TCP 4443 fallback)
mote [CLIENT_OPTS] -s <name> <host[:port]>         # Persistent named session (1h in-memory detach TTL)
mote [CLIENT_OPTS] --raw <host[:port]>             # Raw TCP PTY passthrough (cannot combine with cmd)
mote [CLIENT_OPTS] <host[:port]> -- <cmd...>       # Bounded binary exec (<=16 MiB stdin/stdout/stderr)

# Identity & Enrollment
mote id [host] [-i <key|agent>]                    # Active identity, visual identicon & fingerprint (alias: whoami)
mote keygen [path]                                 # 256-bit OS-CSPRNG Ed25519 key, 0600 (default ~/.mote/id_ed25519)
mote auth list [--auth <path>]
mote auth add <public-line|file.pub> [--auth <path>] [--comment <label>]
mote auth revoke <SHA256:fingerprint-or-prefix|public-line> [--auth <path>] [--force]
mote pair -k|--host-key <f> -a|--auth <f> [--bind ip:p] [--host addr] [--ttl 60] [--udp-port 4242] [--tcp-port 4443] [--yes] [--no-qr]
mote join <mote://pair?...> [-i <f>] [--known-hosts <f>] [--name <label>]

# Files & Tunnels (single -L, -R, or -D per invocation; cannot combine with cmd)
mote cp [-r] [CLIENT_OPTS] <src> <dst>             # SHA-256 verified file or MOTEDIR1 dir copy (<=256 MiB)
mote forward -L|-R|-D <spec> [CLIENT_OPTS] <host>  # Equivalent to inline `mote -L|-R|-D <spec> <host>`

# Server
mote daemon -k|--host-key <f> [-a|--auth <f>] [--trusted-ca <f>] [--audit-log <f>] \
            [--listen-udp ip:p|--no-udp] [--listen-tcp ip:p|--no-tcp] \
            [--sandbox | --privsep] [--run-as <user>] [--shell <path>]

# Delegation & Audit (requires daemon --trusted-ca <ca_pub>)
mote grant --ca-key <f> [--ttl 900] [--caps csv] [--cmd-prefix <cmd>] [--json]
mote grant inspect [token]
mote cert issue --ca-key <f> --subject <pub|file> --ttl <sec> [--caps csv] [--cmd-prefix <cmd>] [--serial n] -o <file>
mote cert inspect <cert_file>
mote audit verify <jsonl_file> --server-pub <64-hex>

# Live Observation & Experimental Collaboration
mote attach -s <name> [--read-only|--agent] [--json [--once]] [CLIENT_OPTS] <host>
mote handoff -s <name> --to human|agent|shared [CLIENT_OPTS] <host>   # [experimental]
mote blob fetch <sha256> [--offset N] [--len M] [CLIENT_OPTS] <host>  # [experimental]

# Utility
mote help [command] | mote --version | mote bench
```

*(Compatible legacy aliases kept: daemon `--key`, `--ca`, `--udp`, `--tcp`; pair `--key`; grant/cert `--ca`. Legacy developer subcommands `serve`, `connect`, `exec`, `exec-serve`, `bench-v2` remain for benchmark harnesses; `_privsep-worker` is internal.)*

---

## 3. Precedence Rules & Hard Operational Limits

### Authorization file edits

Operator-only `mote auth` commands use `--auth` → `MOTE_AUTH_KEYS` → `~/.mote/authorized_keys`. The packaged service needs `--auth /etc/mote/authorized_keys`. Add one OpenSSH Ed25519 or SK public key. A duplicate retains its original options and comment. Revoke matches one distinct key, removes all its copies and refuses the last key unless forced. A unique SHA256: prefix is required even with `--force`. Changes affect the file only. Reload for new connections. Without a CA, an empty reload retains previous credentials. Stop the daemon to disable access or add a replacement before reloading.

### Identity Resolution Order
1. `MOTE_GRANT` (when neither `-i` nor `--cert` is passed; bearer secret containing ephemeral seed + cert)
2. Explicit `-i` / `--key`
3. `~/.ssh/config` `IdentityFile`
4. `~/.mote/id_ed25519`
5. `~/.ssh/id_ed25519` → `~/.ssh/id_ed25519_sk`
6. `SSH_AUTH_SOCK` (`ssh-agent`, first Ed25519 or FIDO2 SK key)
7. Interactive TTY first-run prompt to generate `~/.mote/id_ed25519` (`0600`)

### Endpoint, Port, & Host Pin Precedence
- Common client options (`CLIENT_OPTS` across connect, `cp`, `forward`, `attach`, `handoff`, `blob`): `-i/--key`, `-p/--port`, `--tcp-port`, `--tofu`, `--server-pub`, `--cert`, `-J/--jump`, `--jump-pub` (plus `--tcp`, `--raw`, `-s/--session` on the primary `mote <host>` command).
- Primary port: `-p`/`--port` → explicit `host:port` → `--tcp-port` (for forced TCP) → `~/.ssh/config` `Port` (ignoring `0`, `22`, `4242`) → default (`4242` UDP shell, `4443` TCP exec/cp/forward/attach).
- Interactive UDP shells check `known_hosts` for **both** the primary UDP port and the companion TCP fallback port (`--tcp-port` or `4443`), failing closed if either is `@revoked` or mismatched, or if `known_hosts` exceeds 1 MiB / cannot be read. `mote --tofu <host>` (for UDP shells) probes the companion TCP port and pins both ports after one confirmation (and repairs a missing companion pin if a UDP pin already exists); TCP-only commands (`exec`/`cp`) pin their TCP port.
- `mote join` strictly reads `known_hosts` and pre-checks the URI's advertised UDP/TCP ports before contacting the server, then commits both pins in a single atomic file replacement (with recovery guidance if any post-approval local write fails).
- ProxyJump (`-J`) verifies `MOTE_KNOWN_HOSTS` against the logical destination `(host, port)` across all spawned worker threads (shell, `exec`, `cp`, `-L`, `-D`); note that `--tofu` probes the destination before opening the jump tunnel.
- Audit log scope: persistent `--audit-log` records post-authentication session events and authorization denials (`udp_pty_open`, `tcp_pty_open`, `raw_pty_open`, `exec`, `exec_denied`, `privsep_pty_denied`, `tcp_fwd`, `unix_fwd`, `rev_fwd`, `bulk_cp`, `attach_ro`, `attach_agent`, `handoff`, `handoff_denied`, `write_denied`, `owner_write_denied`, `blob_denied`, `cert_expired`; `ts_us` holds Unix seconds; best-effort writes; TCP `cid` starts at `100` per connection handler). Pre-auth TCP rejections log to daemon `stderr`; UDP pre-auth drops are silent.

### Hard Operational Limits
- **Exec (`mote host -- cmd`):** Piped `stdin`, captured `stdout`, and captured `stderr` are each buffered and capped at **16 MiB**.
- **Copy (`mote cp` / `cp -r`):** Single files and `MOTEDIR1` directory archives capped at **256 MiB**, **10,000 entries**, **depth 64**; explicit destination filename required; packaged systemd `moted` uses `ProtectSystem=strict` + `PrivateTmp=yes` + `ReadWritePaths=/var/log/mote /var/lib/mote`.
- **Reverse forward (`-R`):** Accepts a single inbound connection (120s accept timeout) and exits when that relay closes.
- **Named detached PTYs (`-s`):** Retained in daemon RAM for **1 hour** (lost on daemon restart; `main` is not retained; 1–32 ASCII `[A-Za-z0-9_-]`).
- **Daemon isolation:** `--sandbox` allows interactive PTYs (Linux/Android `seccomp-bpf` denylist). `--privsep` denies interactive PTY and `--raw` requests, forwards `SIGHUP` from monitor to worker, and cannot be combined with `--run-as` or `--sandbox`. Removing the last authorized key + `SIGHUP` fails closed and retains the previous authorization set.
- **Capabilities (`--caps`):** `pty`, `exec`, `fwd` (`port-fwd`), `cp` (`bulk-cp`), `ro` (`read-only`), `agent`, `collab`, `all` (includes all 7 bits).
- **Observer streams & grants:** `mote attach -s <missing>` exits nonzero; established observer streams disconnect automatically when a grant/cert TTL expires.

---

## 4. Machine-Readable Output Schemas

- **`mote grant --json`:**
  ```json
  {"grant":"mote-grant-v1:...","serial":123,"valid_before":1798600000,"caps":"exec","cmd_prefix":"git status"}
  ```
- **`mote attach -s <name> --read-only --json <host>` (JSONL):**
  ```json
  {"protocol":"mote/2","session":"work","gen":4,"owner":"human","cwd":"","exit_code":0,"screen_text":"..."}
  ```
  *(`exit_code` is emitted once the session has exited; `cwd` is currently `""`.)*
- **Non-TTY `mote keygen <path>`:** prints `public=<64-hex>` to stdout.
- **Non-TTY `mote cp`:** prints `mote cp: uploaded|downloaded <bytes> bytes sha256=<64-hex>` to stderr.

---

## 5. Verification Commands (Run From Repository Root)

```bash
# Rust release test suite + build + microbenchmarks (requires Rust 1.89+)
(cd rust && cargo test --release --locked && cargo build --release --locked)
./rust/target/release/mote --version
./rust/target/release/mote bench

# Lean 4.35.0 formal proof check (must print 37 axiom lines, 0 sorryAx)
(cd proofs && lean MoteProtocol.lean)

# Installer shell syntax check
bash -n packaging/install.sh
bash -n packaging/update-homebrew.sh
bash -n docs/demos/record-all.sh
python3 -m unittest discover -s integrations/mote-mcp -v
```
