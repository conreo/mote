# Security Policy & Cryptographic Architecture

## Cryptographic Primitives

| Component | MOTE/1 | MOTE/2 |
| --- | --- | --- |
| **Key Exchange** | Ephemeral `X25519` | Hybrid **NIST FIPS 203 `ML-KEM-768` + `X25519`** |
| **Identity & Signatures** | `Ed25519` (client + pinned server) | `Ed25519` + `SSH_AUTH_SOCK` (`ssh-agent`) + `MoteCert` CA |
| **KDF & Transcript Binding** | `HKDF-SHA256` over full canonical transcript | `HKDF-SHA256(salt = SHA256("MOTE2-TH" \|\| CH2 \|\| SH2), ikm = x25519_ss \|\| mlkem_ss)` |
| **AEAD Transport** | `ChaCha20-Poly1305` (monotonic per-direction nonces) | `ChaCha20-Poly1305` + forward-secret rekey epochs (`u32`) |
| **Anti-Replay** | 64-slot sliding bitmap (`pkt_num == 0` rejected) | Per-epoch 64-slot bitmap + immediate previous-key retirement on `max_seen >= 2` |
| **DoS Protection** | Bounded provisional handshake gate before PTY spawn | 34 B stateless `HMAC-SHA256` rotating retry cookie + 5s provisional TTL |

## Explicitly Dropped OpenSSH Legacy Algorithms (Fail-Closed)

Mote deliberately refuses obsolete and historically vulnerable algorithms:
- **No** `ssh-rsa`, `ssh-dss` (DSA), `ecdsa-sha2-*`, or SSH-1.
- **No** `CBC`, `CTR`, `RC4`, `MD5`, or unauthenticated compression.
- **No** password authentication, X11 forwarding, PAM/utmp daemon surface, or legacy SFTP v3.
- Encrypted private keys on disk are rejected with a directive to use `SSH_AUTH_SOCK` (`ssh-agent` / hardware FIDO2).

## Hardening Guarantees

- **Constant-time verification:** All MAC tags, public key pins, and ML-KEM-768 implicit rejection paths use constant-time comparisons (`subtle` / `std.crypto.ct_eq`).
- **Memory zeroization:** Linear types + `std.crypto.Secret` / `Vec.zeroize` in Blood; `Zeroize` / `ZeroizeOnDrop` / `Zeroizing` in Rust across identity keys, ephemeral X25519/ML-KEM keys, HKDF PRKs, session keys, and temporary PEM buffers.
- **Exclusive `0600` key generation:** `O_CREAT | O_EXCL | O_NOFOLLOW` with mode `0600` — never overwrites an existing file or preserves loose permissions.
- **Terminal & command safety:** Control-character injection rejected on the wire; `ATTR_HIDDEN` redacted in both live viewport and scrollback; restricted certificate grants validate exact token boundaries with zero shell metacharacters and execute directly (`execvp`) without `/bin/sh -c`.
- **Formal verification:** 26 core protocol invariants machine-checked in [proofs/MoteProtocol.lean](proofs/MoteProtocol.lean) (`Lean 4.35.0`, zero `sorryAx`).

## Note on Prototype vs Production Builds

- **Production binary:** Use the Rust build under [rust/](rust/) (backed by audited RustCrypto crates `ml-kem`, `x25519-dalek`, `ed25519-dalek`, `chacha20poly1305`, `hkdf`, `sha2`, `zeroize`, `subtle`).
- **Blood implementation ([src/](src/)):** Reference protocol prototype & cross-language wire-interop oracle (Blood `0.0.26` stdlib crypto is pre-alpha and unaudited).
- Neither implementation has undergone an independent third-party cryptographic audit yet.
