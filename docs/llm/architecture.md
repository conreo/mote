# Mote Architecture & Codebase Map (Engineering / LLM Reference)

## 1. Production Rust Module Map (`rust/src/`)

[rust/src/lib.rs](../../rust/src/lib.rs) exposes the 20 production modules backing the `mote` binary:

| Module | Responsibility |
| --- | --- |
| `rust/src/main.rs` | CLI dispatcher, unified endpoint/port/TOFU/ProxyJump resolver, identity precedence, `mote id`/`keygen`/`pair`/`join`/`grant`/`cert`/`audit`/`cp`/`forward`/`attach`/`handoff`/`blob`/`daemon`/`bench` |
| `rust/src/cli_ui.rs` | Zero-dependency TTY/`NO_COLOR`-aware styling, stdout help screens, 5×9 visual key identicons, OS-CSPRNG keygen animation, actionable error hints |
| `rust/src/daemon.rs` | Multi-session UDP + TCP daemon, detached named PTYs (1h TTL), `cp` server/client with semantic `ChanClose` error codes, `-L`/`-R` relays, SIGHUP reload |
| `rust/src/privsep.rs` | `--privsep` Monitor `MPS1` exec + `MPP1` PTY broker (`MPB1` stdin bootstrap, Monitor-pinned shell, loopback constant-time auth, `ManagedPty`), SIGHUP forwarding to worker, OS sandboxing (Linux/Android `seccomp-bpf`, macOS Seatbelt, Windows Job Object) |
| `rust/src/mote2_crypto.rs` | Unified PQ handshake (`ML-KEM-768 + X25519 + Ed25519` Suite 2 & FIDO2 `sk-ssh-ed25519` Suite 3), HKDF key schedule, epoch rekey/retirement, stateless UDP cookie, `MoteCert`, `AuditLog` |
| `rust/src/mote2_features.rs` | Extension frames (`0x20..=0x2B`), `TcpFrameBuffer` (`<=16,384 B`), `BlobStore`, `Mote2DaemonHub`, JSON formatting (`push_json_escaped`) |
| `rust/src/mote2_runtime.rs` | TCP handshake & `TcpV2Channel`, bounded dual-pipe `exec` (`<=16 MiB`), `LogicalKnownHostsGuard` for ProxyJump, `bench-v2` |
| `rust/src/openssh_compat.rs` | OpenSSH `id_ed25519` (plaintext & `aes256-ctr`+`bcrypt` encrypted), FIDO2 `sk-ssh-ed25519@openssh.com` key handles & `PROTOCOL.u2f` sigs, `ssh-agent` (`SSH_AUTH_SOCK`), `authorized_keys`, `known_hosts` (`@revoked`, `|1|`), `~/.ssh/config` |
| `rust/src/pairing.rs` | Single-use PQ QR device pairing (`mote pair` / `mote join`) and ephemeral bearer grants (`mote grant` / `MOTE_GRANT`) |
| `rust/src/qr.rs` | Pure-Rust zero-dependency ISO/IEC 18004 QR code encoder & terminal Unicode half-block renderer |
| `rust/src/collab.rs` | Live session snapshots, read-only `attach` (`--json` JSONL with `exit_code`), active-session cert expiry enforcement, experimental `handoff` & `blob fetch` |
| `rust/src/v03_ops.rs` | TCP-only TOFU probe/confirm, `MOTEDIR1` recursive archive pack/unpack, SOCKS5 `-D`, Unix socket forwarding, `-J` ProxyJump, `--raw` PTY client, `PersistentAuditLog`, `--run-as` privilege drop, `parse_caps_csv` |
| `rust/src/vt.rs` | High-speed contiguous slab/ring-buffer VT100/CSI/Truecolor/UTF-8/CJK emulator & `ScrollbackRing` (`ATTR_HIDDEN` redaction) |
| `rust/src/sync.rs` | Viewport diff encoder/decoder, dirty-row skipping, lazy scrollback paging, overlay ANSI renderer |
| `rust/src/session.rs` | Interactive UDP roaming state machine (`ClientSession`/`ServerSession`), input frontier, signal window, final-gen-gated `Close` |
| `rust/src/runtime.rs` | Live interactive UDP client & server loops, `generate_identity_file` (`O_EXCL | O_NOFOLLOW`, `0600`) |
| `rust/src/pty_sys.rs` | Cross-platform POSIX PTY / Windows ConPTY / Android `posix_openpt` & exclusive `0600` file creation |
| `rust/src/crypto.rs` | Ed25519 identity wrapper, `ChaCha20-Poly1305`, 64-slot sliding anti-replay window, `random_bytes` (`getrandom`) |
| `rust/src/dict.rs` | Pure-Rust `miniz_oxide` raw RFC 1951 DEFLATE (mode `0x01`) with hard `1 MiB` decompression cap |
| `rust/src/frame.rs` & `rust/src/varint.rs` | Interactive VT state-sync frames (`< 0x20`), canonical LEB128 varints, ZigZag, hex, SWAR safe-cell-text validation |

---

## 2. Formal Model & Historical Blood Prototype

- **Formal model ([proofs/MoteProtocol.lean](../../proofs/MoteProtocol.lean)):** Checked with Lean `4.35.0` (**37 explicit axiom-audited theorems**, zero `sorryAx`) covering replay windows, roaming monotonicity, epoch retirement (`max_seen >= 2`), lossless `Close`, provisional TTL, `known_hosts` revocation, `MOTEDIR1` path safety, SIGHUP reload, decompression cap, FIDO2 `UP`/`UV`/suite separation, QR pairing TTL, and grant scope confinement.
- **Historical Blood prototype ([src/](../../src/)):** Earlier reference prototype (`Blood 0.0.26`) from `v0.1–v0.2` (uses legacy MOTE/1 + zstd dictionary framing and `1,200 B` TCP max). Retained as historical/research reference; it is **not** kept in 1:1 module or wire parity with `v0.6.x` Rust.

---

## 3. Invariants Contributors Must Preserve

1. **Zero C Crypto/Compression Dependencies:** Do not reintroduce OpenSSL, `zstd-sys`, or other C wire libraries into `rust/Cargo.toml`. Keep `rust/` compiling cleanly with `cargo build --release --locked` on Rust 1.89+.
2. **UDP MTU Bound:** Every UDP datagram MUST remain `<= 1,200` bytes (`MAX_UDP_PACKET`). TCP frames are bounded at `<= 16,384` bytes (`MAX_TCP_PACKET`).
3. **Secret Hygiene:** Preserve `Zeroize` / `ZeroizeOnDrop` / `Zeroizing` across keys, seeds, HKDF PRKs, session keys, passphrases, `MPB1` bootstrap tokens, and temporary PEM buffers.
4. **Cross-Platform Separation:** Keep `#[cfg(unix)]`, `#[cfg(target_os = "android")]`, `#[cfg(target_os = "macos")]`, and `#[cfg(windows)]` cleanly separated. Verify cross-targets with `cargo check --tests --target <triple>` (no C cross-compiler required).
5. **Proof & Docs Sync:** Update [proofs/MoteProtocol.lean](../../proofs/MoteProtocol.lean), [docs/llm/protocol.md](protocol.md), [LLMS.md](../../LLMS.md), and [packaging/mote.1](../../packaging/mote.1) whenever protocol state machines, flags, or operational limits change.
