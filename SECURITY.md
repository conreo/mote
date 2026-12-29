# Security Policy & Cryptographic Architecture

## Cryptographic Primitives

| Component | Unified Mote PQ Protocol (`v0.6.0-beta.1`) |
| --- | --- |
| **Key Exchange** | Hybrid **NIST FIPS 203 `ML-KEM-768` + `X25519`** across every transport (UDP & TCP) |
| **Identity & Signatures** | `Ed25519`, **FIDO2 / YubiKey `sk-ssh-ed25519@openssh.com`** (OpenSSH `PROTOCOL.u2f` via `SSH_AUTH_SOCK` / `id_ed25519_sk` key handles, enforcing `UP`/`verify-required` & strict suite separation), `MoteCert` CA, passphrase-encrypted `id_ed25519` (`aes256-ctr` + `bcrypt` capped at 4,096 rounds) |
| **KDF & Transcript Binding** | `HKDF-SHA256(salt = SHA256("MOTE2-TH" \|\| CH2 \|\| SH2), ikm = x25519_ss \|\| mlkem_ss)` binding intended server identity |
| **AEAD Transport** | `ChaCha20-Poly1305` (monotonic per-direction nonces) + forward-secret rekey epochs (`u32`) |
| **Anti-Replay** | Per-epoch 64-slot sliding bitmap (`pkt_num == 0` rejected) + immediate previous-key retirement on `max_seen >= 2` |
| **DoS Protection** | 34 B stateless `HMAC-SHA256` rotating retry cookie, 5s provisional TTL, bounded slot pools, **TCP-only TOFU probing** (0× UDP amplification) |
| **Compression** | 100% pure-Rust `miniz_oxide` DEFLATE (zero C code) with a hard `MAX_DECOMPRESSED_FRAME = 1 MiB` zip-bomb ceiling |

## Explicitly Dropped Legacy Algorithms (Fail-Closed)

Mote deliberately refuses obsolete and historically vulnerable algorithms:
- **No** `ssh-rsa`, `ssh-dss` (DSA), `ecdsa-sha2-*`, `sk-ecdsa-*`, or SSH-1.
- **No** `CBC`, `RC4`, `MD5`, SHA-1 signatures, or unauthenticated compression.
- **No** password authentication, X11 forwarding, PAM/utmp daemon surface, or legacy SFTP v3.
- **No** C libraries on the wire (no OpenSSL, no `libzstd` C dependency).

## Hardening Guarantees

- **Multi-process privilege separation (`--privsep`) & OS syscall sandboxing:** Isolates the network-facing worker process under Linux `seccomp-bpf` (`AUDIT_ARCH` checked; blocks `execve`, `execveat`, `fork`, `vfork`, non-thread `clone`, `clone3`, `memfd_create`, `memfd_secret`), macOS Seatbelt (`sandbox_init` blocking `process-exec*`/`process-fork`), or Windows Job Objects (`ActiveProcessLimit=1`), communicating with the privileged exec broker over an authenticated loopback socket bootstrapped strictly via stdin pipe (`MPB1`, never env vars or argv).
- **Constant-time verification:** All MAC tags, public key pins, checkints, and ML-KEM-768 implicit rejection paths use constant-time comparisons (`subtle` / `std.crypto.ct_eq`).
- **Memory zeroization:** `Zeroize` / `ZeroizeOnDrop` / `Zeroizing` in Rust across identity keys, ephemeral X25519/ML-KEM keys, HKDF PRKs, session keys, passphrase buffers, `MPB1` bootstrap tokens, and temporary PEM buffers.
- **Exclusive `0600` key generation & safe file transfer:** `O_CREAT | O_EXCL | O_NOFOLLOW` with mode `0600`; `MOTEDIR1` recursive copy validates paths, depth, conflicts, and regular-file `O_NOFOLLOW` fds before writing a single byte.
- **Human ↔ AI Agent isolation:** Session snapshots prevent cross-user squatting; `authorize_handoff` prevents non-owner AI agents from stealing write control from a human-owned session; `BlobStore` enforces per-owner SHA-256 access isolation; every handoff and session event is recorded in an append-only Ed25519-signed hash-chained JSONL audit log verified by a strict single-pass structural JSON parser.
- **Terminal & command safety:** Control-character injection rejected on the wire; `ATTR_HIDDEN` redacted in both live viewport and scrollback; restricted certificate grants validate exact token boundaries with zero shell metacharacters and execute directly (`execvp`) without `/bin/sh -c`.
- **Modern pairing & ephemeral LLM delegation:** `mote pair` / `mote join` runs over `ML-KEM-768 + X25519 + ChaCha20-Poly1305` pinning `server_pub` from the out-of-band QR code (zero MITM), burns its 128-bit single-use token on first verification, caps failed attempts at 3, enforces hard `10..=300s` TTL, requires client Proof-of-Possession, and never transmits private keys; `mote grant` mints RAM-only ephemeral keys bound to short-lived scoped `MoteCert`s (defaulting to `read-only` least privilege) verified on decode.
- **Formal verification:** **37 core protocol invariants** (including FIDO2 `UP`/`UV`/application binding, hardware-vs-software cross-suite isolation, single-use QR pairing TTL, and ephemeral grant scope confinement) machine-checked in [proofs/MoteProtocol.lean](proofs/MoteProtocol.lean) (`Lean 4.35.0`, zero `sorryAx`).

## Note on Production vs Prototype Builds & Audit Status

- **Production binary:** Use the pure-Rust build under [rust/](rust/) (backed by audited RustCrypto/dalek crates `ml-kem`, `x25519-dalek`, `ed25519-dalek`, `chacha20poly1305`, `hkdf`, `sha2`, `aes`, `zeroize`, `subtle`, plus pure-Rust `miniz_oxide`).
- **Blood implementation ([src/](src/)):** Reference protocol prototype & cross-language wire-interop oracle (Blood `0.0.26` stdlib crypto is pre-alpha and unaudited).
- **Important:** Neither implementation has undergone an independent third-party cryptographic audit yet. Run Mote alongside OpenSSH (`sshd`) rather than as your sole remote access path on production hosts.
