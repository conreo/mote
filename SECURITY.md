# Security Policy & Cryptographic Architecture

## Cryptographic Primitives

| Component | Unified Mote PQ Protocol (`v0.7.0-beta.1`) |
| --- | --- |
| **Key Exchange** | Hybrid **NIST FIPS 203 `ML-KEM-768` + `X25519`** across every transport (UDP, TCP, and pairing) |
| **Identity & Signatures** | `Ed25519` (Suite 2), **FIDO2 / YubiKey `sk-ssh-ed25519@openssh.com`** (Suite 3 via `SSH_AUTH_SOCK` / `id_ed25519_sk` key handles, enforcing `UP`/`verify-required` & strict suite separation), `MoteCert` CA, passphrase-encrypted `id_ed25519` (`aes256-ctr` + `bcrypt` capped at 4,096 rounds) |
| **KDF & Transcript Binding** | `HKDF-SHA256(salt = SHA256("MOTE2-TH" \|\| CH2 \|\| SH2), ikm = x25519_ss \|\| mlkem_ss)` binding intended server identity |
| **AEAD Transport** | `ChaCha20-Poly1305` (monotonic per-direction nonces) + forward-secret rekey epochs (`u32`) |
| **Anti-Replay** | Per-epoch 64-slot sliding bitmap (`pkt_num == 0` rejected) + immediate previous-key retirement on `max_seen >= 2` |
| **DoS Protection** | 34 B stateless `HMAC-SHA256` rotating retry cookie, 5s provisional TTL, bounded slot pools, **TCP-only TOFU probing** (0× UDP amplification) |
| **Compression** | Pure-Rust `miniz_oxide` raw RFC 1951 DEFLATE (mode `0x01`, no OpenSSL or C `libzstd`) with hard `MAX_DECOMPRESSED_FRAME = 1 MiB` zip-bomb ceiling |

## Explicitly Dropped Legacy Algorithms (Fail-Closed)

Mote deliberately refuses obsolete and historically vulnerable algorithms:
- **No** `ssh-rsa`, `ssh-dss` (DSA), `ecdsa-sha2-*`, `sk-ecdsa-*`, or SSH-1.
- **No** `CBC`, `RC4`, `MD5`, SHA-1 signatures, or unauthenticated compression.
- **No** password authentication, X11 forwarding, PAM/utmp daemon surface, or legacy SFTP v3.
- **No** OpenSSL or C compression libraries on the wire (static musl Linux packages have zero shared-library dependencies; dynamic GNU builds link only system `libc`/`libgcc`).

## Daemon Isolation Modes & Privileges

- **`--sandbox` (recommended default for interactive shells; used by `moted.service`, `launchd`, and Windows service templates):** Single-process daemon with `RLIMIT_CORE=0` / `PR_SET_DUMPABLE=0` hardening and Linux/Android `seccomp-bpf` denylist. Interactive PTYs, `exec`, `cp`, `forward`, and `attach` are supported.
- **`--privsep` (multi-process isolation — full streaming `exec` + interactive/`--raw` PTY support):** Spawns a Monitor process (`MPS1`/`MPS2` full-duplex streaming exec broker + `MPP1` PTY broker with Monitor-pinned `--shell`) and a kernel-locked network/crypto/VT worker (Linux/Android `seccomp-bpf` blocking `execve`/`execveat`/`fork`/`vfork`/non-thread `clone`/`clone3`/`memfd_create`, macOS Seatbelt `sandbox_init`, Windows Job Object `ActiveProcessLimit=1`) bootstrapped over an authenticated loopback socket passed strictly via anonymous stdin pipe (`MPB1`). The network-facing worker cannot execute binaries or fork child processes; interactive UDP PTYs, TCP PTYs, detached named sessions, `--raw` PTYs, and full-duplex streaming `exec` are all delegated to the Monitor over constant-time bearer-authenticated loopback channels (`privsep_pty_denied` is only emitted if a standalone strict worker lacks a Monitor broker). `SIGHUP` sent to the Monitor is forwarded to the worker. `--privsep` cannot be combined with `--run-as` (run the monitor directly as the target unprivileged OS user, e.g. via `systemd User=mote`).
- **Multi-user OS account isolation (`user=<acct>` in `authorized_keys`):** By default, keys without `user=` run under the daemon's OS account (ignoring client-supplied `user@`). Adding `user=<os_user>` in `authorized_keys` binds that key to a specific OS account: when the Monitor/daemon runs as root, it drops groups, GID, and UID (`initgroups` + `setgid` + `setuid`) in the forked child before `execvp` (`root` is rejected unless `--allow-root-users` is explicitly set); when running unprivileged, any mismatched `user=` is denied fail-closed and logged as `user_denied`.
- **Live auth reload & active session revocation (`SIGHUP`):** Reloads `--auth` and `--trusted-ca` live without dropping still-authorized sessions, while **immediately terminating active UDP/TCP/`--raw` PTYs, detached named sessions, tunnels (`-L`/`-R`/`-D`/`-J`), collab observers, `cp`, and streaming `exec` sessions** whose key or CA was removed (`session_revoked` logged in `audit.jsonl`). Reloading an empty authorization set (zero keys and zero CAs) is refused fail-closed, preserving the previous active set and logging a warning.

## Additional Hardening & Security Boundaries

- **Constant-time verification & memory zeroization:** Constant-time comparisons (`subtle`) across MAC tags, key pins, checkints, and ML-KEM implicit rejection; `Zeroize`/`ZeroizeOnDrop`/`Zeroizing` across keys, seeds, HKDF PRKs, session keys, passphrases, `MPB1` tokens, and PEM buffers.
- **Exclusive `0600` keygen & safe file transfer:** `O_CREAT | O_EXCL | O_NOFOLLOW` with mode `0600`; `MOTEDIR1` recursive `cp -r` validates relative paths, depth (`<=64`), entry count (`<=10,000`), and regular-file `O_NOFOLLOW` descriptors.
- **QR pairing (`mote pair` / `mote join`):** Runs over `ML-KEM-768 + X25519 + ChaCha20-Poly1305`, pins `server_pub` from the out-of-band QR URI, pre-checks local `known_hosts` for `@revoked`/mismatch before contacting the server, burns its 128-bit single-use token on first verification, caps attempts at 3, enforces `10..=300s` TTL, requires client Proof-of-Possession, and never sends private keys.
- **CA delegation & ephemeral grants (`mote cert` / `mote grant`):**
  - `MOTE_GRANT` tokens embed the ephemeral Ed25519 private seed + signed `MoteCert` — treat them as **bearer secrets** (do not log, commit, or export globally; use command-scoped assignment).
  - Expiry is enforced at handshake admission (`now_s >= valid_before_s`) and actively terminates established collaboration observer streams at the exact same boundary (`wall_unix_seconds() >= valid_before_s`).
  - CA-issued certificates derive their authority from the trusted CA (`--trusted-ca`) and capability bitmask (`--caps`), not from a static client key's ownership identity; static-key users remain isolated from each other's detached PTYs, snapshots, and blobs.
  - Restricted `--cmd-prefix` grants reject shell metacharacters at issuance and execution time and invoke `execvp` directly (never `/bin/sh -c`).
- **Signed event log (`--audit-log` / `mote audit verify`):** Optional append-only Ed25519-signed SHA-256 hash-chained JSONL log recording post-authentication daemon events (`udp_pty_open`, `tcp_pty_open`, `raw_pty_open`, `exec`, `exec_denied`, `user_denied`, `session_revoked`, `privsep_pty_denied`, `tcp_fwd`, `unix_fwd`, `rev_fwd`, `bulk_cp`, `attach_ro`, `attach_agent`, `handoff`, `handoff_denied`, `write_denied`, `owner_write_denied`, `blob_denied`, `cert_expired`). Pre-authentication TCP handshake failures are logged to daemon `stderr` (UDP pre-auth drops are silent); keystrokes typed inside a PTY are not recorded. The `ts_us` JSON field currently stores Unix epoch seconds, writes are best-effort, and TCP connection IDs start at `100` per connection handler (do not treat TCP `cid` as globally unique across connections). `mote audit verify` enforces a 16 MiB file cap via a strict single-pass structural JSON parser (daemon startup verification caps existing logs at 64 MiB; rotate logs periodically).
- **Formal verification, fuzzing, KAT & soak/chaos verification:**
  - **37 axiom-audited invariants** checked in [proofs/MoteProtocol.lean](proofs/MoteProtocol.lean) (`Lean 4.35.0`, zero `sorryAx`) covering the abstract protocol model.
  - **4 libFuzzer + ASan targets** under [rust/fuzz/fuzz_targets/](rust/fuzz/fuzz_targets/) (`fuzz_parsers`, `fuzz_handshake`, `fuzz_vt`, `fuzz_archive_audit`) run in nightly/CI smoke checks, plus deterministic adversarial fuzz-corpus & per-byte tamper KAT tests ([rust/tests/hardening_kat_tests.rs](rust/tests/hardening_kat_tests.rs)).
  - **Independent Python KAT verifier** ([tests/verify_kat.py](tests/verify_kat.py)) checking OpenSSH Ed25519 fingerprints, binary `MoteCert` & `MOTE_GRANT` layouts, and `audit.jsonl` SHA-256 hash-chain continuity outside Rust.
  - **Live `--privsep` soak & network-chaos suite** ([tests/soak_chaos.py](tests/soak_chaos.py)) exercising UDP packet loss/duplication/reordering + NAT source-port migration, pre-auth UDP floods, concurrent `exec`/`cp`/fail-closed `SIGHUP` reloads, PTY churn, and FD/zombie/RSS stability.
  - **Supply-chain & CI gates:** strict `cargo clippy --all-targets --locked -- -D warnings`, RustSec advisory audit (`rustsec/audit-check`), least-privilege per-job GitHub Actions permissions, and SLSA build provenance attestations (`actions/attest-build-provenance`) on tagged releases.

## Production vs Prototype Builds & Audit Status

- **Production binary:** Use the Rust implementation in [rust/](rust/) (backed by RustCrypto/dalek crates `ml-kem`, `x25519-dalek`, `ed25519-dalek`, `chacha20poly1305`, `hkdf`, `sha2`, `aes`, `zeroize`, `subtle`, and `miniz_oxide`).
- **Blood prototype ([src/](src/)):** Historical protocol reference prototype (uses earlier MOTE/1 + zstd conventions; Blood `0.0.26` stdlib crypto is pre-alpha and unaudited).
- **Audit status:** Mote has **not** undergone an independent third-party cryptographic or security audit. Run it alongside OpenSSH (`sshd`) rather than as your sole production remote access path.
