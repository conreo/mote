# Mote Architecture & 1:1 Codebase Map (LLM Reference)

## Cross-Language Module Correspondence

| Responsibility | Blood Reference (`src/`) | Rust Production (`rust/src/`) | Lean 4 Model (`proofs/`) |
| --- | --- | --- | --- |
| Varint, ZigZag, Hex, Text Safety | `src/varint.blood` | `rust/src/varint.rs` | `zigzag_roundtrip` |
| Shared Zstd Terminal Dictionary | `src/dict.blood` | `rust/src/dict.rs` | — |
| MOTE/1 Crypto & Anti-Replay | `src/crypto.blood` | `rust/src/crypto.rs` | `ReplayWindow`, `SenderCounter` |
| MOTE/1 Frames & Diff Codec | `src/frame.blood` | `rust/src/frame.rs` | — |
| VT100 Engine & Viewport Sync | `src/sync.blood` (+ `vt` pkg) | `rust/src/vt.rs`, `rust/src/sync.rs` | `applyDiff`, `Assembler` |
| MOTE/1 Session State Machines | `src/session.blood` | `rust/src/session.rs` | `RoamState`, `InputDeliveryState`, `ClientAckFrontier`, `CloseMachine` |
| OS PTY / ConPTY & Live UDP | `src/net_runtime.blood` | `rust/src/pty_sys.rs`, `rust/src/runtime.rs` | — |
| FIPS 203 ML-KEM-768 | `src/mlkem768.blood` | `ml-kem = "0.3.8"` crate | — |
| MOTE/2 PQ Handshake, Rekey, Cert, Audit | `src/mote2_crypto.blood` | `rust/src/mote2_crypto.rs` | `EpochRxState`, `ProvisionalGate`, `serverAcceptsClientHello2` |
| OpenSSH Retro-Compat & `ssh-agent` | `src/openssh_compat.blood` | `rust/src/openssh_compat.rs` | `evalKnownHosts` |
| MOTE/2 Frames, Hub, Blobs, TCP Framing | `src/mote2_features.blood` | `rust/src/mote2_features.rs` | `canUseChannel` |
| MOTE/2 Live TCP `exec` & Bench | `src/mote2_runtime.blood` | `rust/src/mote2_runtime.rs` | — |
| CLI Entrypoint | `src/main.blood` | `rust/src/main.rs` | — |
| Test Suites | `src/protocol_tests.blood`, `src/mote2_tests.blood` | `rust/tests/protocol_tests.rs`, `rust/tests/mote2_tests.rs` | `proofs/MoteProtocol.lean` |

---

## Key Invariants Agents Must Preserve When Editing

1. **Wire Compatibility:** Any change to packet layouts, frame tags, dictionary bytes (`TERMINAL_DICT_BYTES`), KDF labels (`MOTE2-TH`, `MOTE2-C2S`, `MOTE2-S2C`, `MOTE2-REKEY`, `MOTE2-CONFIRM`, `MOTE2-CH`, `MOTE2-SH`, `MOTE2-COOKIE`, `MOTE2-CERT`, `MOTE2-AUDIT`), or nonce construction MUST be applied identically to **both** `src/` (Blood) and `rust/src/` (Rust) and verified with bidirectional live interop.
2. **MTU Bound:** Every UDP datagram and TCP-framed packet MUST stay `<= 1,200` bytes (`MAX_UDP_PACKET`).
3. **Secret Hygiene:** Never drop `Zeroize`/`ZeroizeOnDrop`/`Zeroizing` (Rust) or `linear` / `std.crypto.Secret` / `Vec.zeroize` (Blood) on keys, seeds, PRKs, ML-KEM `dk`, or temporary PEM buffers.
4. **Cross-Platform Compilation:** Keep `#[cfg(unix)]` and `#[cfg(windows)]` cleanly separated in `rust/src/pty_sys.rs`, `rust/src/runtime.rs`, `rust/src/openssh_compat.rs`, and `rust/src/mote2_runtime.rs`. Always verify `aarch64-apple-darwin`, `x86_64-apple-darwin`, `x86_64-pc-windows-msvc`, and `x86_64-pc-windows-gnu` via `PKG_CONFIG_ALLOW_CROSS=1 ZSTD_SYS_USE_PKG_CONFIG=1 cargo check --tests --target <triple>`.
5. **Proof Sync:** Any change to replay windows, roaming monotonicity, epoch retirement, provisional TTL, Close gating, channel capability gating, or `known_hosts` revocation precedence MUST be reflected in [proofs/MoteProtocol.lean](../../proofs/MoteProtocol.lean) and verified with `lean MoteProtocol.lean` (zero `sorryAx`).
