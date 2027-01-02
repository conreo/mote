# Mote Production Wire Protocol Reference (`rust/src/`, `v0.6.3-beta.1`)

> **Authority:** This document tracks the **production Rust implementation** under [rust/src/](../../rust/src/).
> The historical Blood prototype under [src/](../../src/) retains earlier MOTE/1 + zstd dictionary framing (`1,200 B` TCP max) and is **not** wire-identical to `v0.6.x` Rust.

All multi-byte fixed integers in packet/handshake headers are **little-endian**, EXCEPT:
- `TcpFrameBuffer` length prefix: **big-endian `u16`** (`1..=16_384`, `MAX_TCP_PACKET = 16_384`).
- OpenSSH wire strings & `ssh-agent` lengths: **big-endian `u32`** (per OpenSSH `PROTOCOL.key` and RFC 9987).
- Frame bodies use canonical minimal unsigned LEB128 varints (rejecting non-canonical encodings like `0x80 0x00`).

---

## 1. Packet Type Dispatch Byte (`pkt[0]`)

Production Rust paths use the unified post-quantum MOTE/2 framing (`PROTO_V2 = 2`) across both UDP (`<= 1,200 B`) and TCP (`<= 16,384 B`).

| Byte | Constant | Transport Layout |
| --- | --- | --- |
| `0x10` | `PKT_V2_COOKIE_RETRY` | `34 B` fixed (`0x10, proto=2, client_nonce(16), cookie(16)`) |
| `0x11` | `PKT_V2_HANDSHAKE_FRAG` | `12 B` header (`0x11, msg_type(1), hs_id(8), frag_idx(1), frag_cnt(1)`) + chunk (`<= 1,188 B`, aggregate `<= 8,192 B`) |
| `0x12` | `PKT_V2_DATA` | `22 B` header (`0x12, flags(1), cid(8), epoch(4), pkt_num(8)`) + AEAD ciphertext + `16 B` Poly1305 tag (`<= 1,200 B` UDP / `<= 16,384 B` TCP) |
| `0x13` | `PKT_V2_PUBKEY_PROBE` | TCP-only TOFU host public key probe (`2 B` req `[0x13, 0x02]` → `34 B` resp `[0x13, 0x02, server_pub(32)]`) |

*(Legacy MOTE/1 dispatch bytes `0x01..=0x04` remain only inside library unit tests and the historical Blood prototype; live CLI client/daemon paths use unified V2 exclusively.)*

`flags` bitmask (`ALLOWED_DATA_FLAGS = 0x03`):
- `0x01` (`FLAG_DIR_S2C`): `1` for server→client, `0` for client→server.
- `0x02` (`FLAG_COMPRESSED`): `1` if decrypted payload is prefixed by compression mode byte **`0x01`** followed by **raw RFC 1951 DEFLATE** (`miniz_oxide`), bounded by `MAX_DECOMPRESSED_FRAME = 1_048_576` (1 MiB hard zip-bomb ceiling; see [rust/src/dict.rs](../../rust/src/dict.rs)).

---

## 2. Post-Quantum Hybrid Handshake, Suites, & Rekeying

- **Protocol & Suites (`mote2_crypto.rs`):**
  - `PROTO_V2 = 2` (`u8` 1 byte on the wire)
  - **`SUITE_V2_PQ = 2`** (`u8` 1 byte on the wire; client & server start with bytes `02 02`): `ML-KEM-768 + X25519 + Ed25519 + ChaCha20-Poly1305` (`64 B` Ed25519 client signature trailer).
  - **`SUITE_V2_PQ_SK = 3`** (`u8` 1 byte on the wire; client starts with `02 03`, server replies with `02 02`): `ML-KEM-768 + X25519 + FIDO2 sk-ssh-ed25519@openssh.com + ChaCha20-Poly1305`.
    - **Wire client signature trailer** (`70 + app_len` bytes, [mote2_crypto.rs](../../rust/src/mote2_crypto.rs)):
      `app_len(u8) || app(app_len) || flags(u8) || counter_le(u32le) || ed25519_sig(64)`
    - **Authenticator signing input** (OpenSSH `PROTOCOL.u2f`, [openssh_compat.rs](../../rust/src/openssh_compat.rs)):
      `SHA256(app) || flags(u8) || counter_be(u32be) || SHA256("MOTE2-CH" || unsigned_body)`
      *(Note: the counter is encoded **little-endian** in the wire trailer and **big-endian** in the FIDO2 authenticator signing input.)*
  - Strict suite separation: software keys (`Suite 2`) cannot authenticate against SK `authorized_keys` entries (`Suite 3`) and vice versa.
- **Handshake `msg_type`:** `1 = ClientHello2`, `2 = ServerHello2`, `3 = ClientConfirm2`.
- **`ClientHello2` unsigned body:**
  `proto(1) || suite(1) || client_pub(32) || expected_server_pub(32) || client_x25519_pub(32) || mlkem768_ek(1184) || client_nonce(16) || cookie(16) || requested_caps(4) || session_name_len(1, <=64) || session_name || cert_len(2, <=2048) || cert_bytes`
  - Signed over `"MOTE2-CH" || unsigned_body` (`64 B` trailer for Suite 2; `70 + app_len B` trailer for Suite 3).
- **`ServerHello2` unsigned body (`1,246 B` signed total = `1,182 B` unsigned + `64 B` Ed25519 signature):**
  `proto(1) || suite(1) || cid(8) || server_pub(32) || server_x25519_pub(32) || mlkem768_ct(1088) || server_nonce(16) || granted_caps(4)`
  - Signed with server Ed25519 over `"MOTE2-SH" || SHA256(ClientHello2) || unsigned_body`.
- **Hybrid KDF:**
  - `th = SHA256("MOTE2-TH" || ClientHello2 || ServerHello2)`
  - `ikm = x25519_ss(32) || mlkem768_ss(32)`
  - `master = HKDF-SHA256-Extract(salt = th, ikm = ikm)`
  - `confirm_mac = HMAC-SHA256(master, "MOTE2-CONFIRM" || th)`
  - Per epoch `e` (`chain_0 = master`):
    - `c2s_k_e = HKDF-Expand(chain_e, "MOTE2-C2S" || cid_le8 || e_le4, 32)`
    - `s2c_k_e = HKDF-Expand(chain_e, "MOTE2-S2C" || cid_le8 || e_le4, 32)`
    - `chain_{e+1} = HKDF-Expand(chain_e, "MOTE2-REKEY" || cid_le8 || e_le4, 32)`
- **AEAD Nonce (`12 B`):**
  `nonce[0] = (is_server ? 0x80 : 0x00) ^ epoch_le[0]`, `nonce[1..4] = epoch_le[1..4]`, `nonce[4..12] = pkt_num_le[0..8]`.
- **Epoch Retirement Invariant (Lean `epoch_retire_on_packet_two`):**
  Once any authenticated packet in the current epoch causes `rx_window.max_seen >= 2`, `prev_rx_key` is zeroized and retired permanently.
- **Stateless Anti-DoS Cookie (UDP):**
  `HMAC-SHA256(secret, "MOTE2-COOKIE" || peer_tag_le8 || client_nonce(16) || (now_us / 120_000_000)_le8)[..16]` (accepts current or previous 120s bucket).

---

## 3. Capability Bitmask (`MoteCert` & `Mote2DaemonHub`)

| Bit | Constant | CLI `--caps` name | Scope |
| --- | --- | --- | --- |
| `0x01` | `CAP_PTY` | `pty` | Interactive PTY shell, `--raw`, & handoff |
| `0x02` | `CAP_EXEC` | `exec` | Non-interactive `ExecReq` / `ExecData(STDIN)` |
| `0x04` | `CAP_PORT_FWD` | `fwd` / `port-fwd` | TCP (`-L`/`-R`), Unix socket, & SOCKS5 (`-D`) channels |
| `0x08` | `CAP_BULK_CP` | `cp` / `bulk-cp` | `mote cp` & `mote cp -r` (`MOTEDIR1`) |
| `0x10` | `CAP_AGENT_STREAM` | `agent` | Structured `AgentSync` JSONL stream |
| `0x20` | `CAP_COLLAB_WRITE` | `collab` | Collaborative write & `AgentHandoff` |
| `0x40` | `CAP_READ_ONLY` | `ro` / `read-only` | Read-only observation & `BlobFetch` |

`--caps all` sets all 7 bits (`0x7F`). When `MoteCert.allowed_cmd_prefix` is non-empty, `CAP_EXEC` enforces exact token-prefix equality via `split_safe_argv` (rejecting shell metacharacters at issuance and execution) and executes directly via `execvp` (never `/bin/sh -c`).

---

## 4. Extension Frame Tags (`0x20..=0x2B`) & Channel Kinds

Interactive VT state-sync frames use tags `< 0x20` (defined in [rust/src/frame.rs](../../rust/src/frame.rs)). MOTE/2 extension frames use `0x20..=0x2B` ([rust/src/mote2_features.rs](../../rust/src/mote2_features.rs)):

| Tag | Variant | Direction / Notes |
| --- | --- | --- |
| `0x20` | `ExecReq { req_id, command }` | Client → Server (`CAP_EXEC`) |
| `0x21` | `ExecData { req_id, stream, eof, data }` | Client→Server (`STDIN`) · Server→Client (`STDOUT`/`STDERR`); `MAX_TCP_EXT_DATA = 16_000 B` |
| `0x22` | `ExecExit { req_id, exit_code }` | Server → Client |
| `0x23` | `ChanOpen { chan_id, kind, target_host, target_port }` | Client → Server (`target_host <= 256 B`) |
| `0x24` | `ChanData { chan_id, offset, eof, data }` | Bidirectional |
| `0x25` | `ChanClose { chan_id, code }` | Bidirectional (bulk `cp` error codes: `0` normal, `2` ENOENT, `13` denied, `21` EISDIR, `22` EINVAL, `27` EFBIG; collab observer codes: `0` normal, `2` not found, `13` denied, `110` cert expired; raw PTY passes POSIX exit codes `0..=255` through verbatim, emits `0x1000_007E` only if a strict `--privsep` worker has no Monitor PTY broker, and reserves `0x1000_006E` as a client-recognized sentinel not currently emitted by the daemon—raw PTY sessions do not enforce mid-session cert expiry) |
| `0x26` | `BlobNotice { hash, total_len, summary }` | Server → Client |
| `0x27` | `BlobFetch { hash, offset, max_len }` | Client → Server |
| `0x28` | `BlobChunk { hash, offset, eof, data }` | Server → Client |
| `0x29` | `AgentSync { gen, cwd, has_exit, exit_code, control_owner, clean_text }` | Server → Client |
| `0x2A` | `AgentHandoff { new_owner }` | Client → Server (`0=human, 1=agent, 2=shared`) |
| `0x2B` | `Rekey { new_epoch }` | Bidirectional |

### `ChanOpen.kind` Registry
| Kind | Constant | Purpose |
| --- | --- | --- |
| `1` | `CHAN_KIND_TCP_FWD` | Local TCP forward (`-L`, `-D`, `-J`) |
| `2` | `CHAN_KIND_BULK_CP` | SHA-256 verified file/dir copy (`target_port`: `1=upload, 2=download, 3=upload-dir, 4=download-dir`) |
| `3` | `CHAN_KIND_REV_FWD` | Single-connection remote TCP forward (`-R`) |
| `4` | `CHAN_KIND_UNIX_FWD` | Unix domain socket forward (`-L /local:/remote`) |
| `5` | `CHAN_KIND_RAW_PTY` | Raw encrypted TCP PTY passthrough (`--raw`) |
| `6` | `CHAN_KIND_COLLAB_ATTACH` | Observation/handoff/blob channel (`target_port`: `1=watch-text, 2=agent-json, 3=handoff, 4=blob-fetch`) |

---

## 5. Pairing (`mote pair`/`join`) & Ephemeral Grant (`mote grant`) Formats

- **Pairing URI ([rust/src/pairing.rs](../../rust/src/pairing.rs)):**
  `mote://pair?h=<host:port>&p=<b64url(server_pub[32])>&c=<b64url(token[16])>&e=<unix_expiry>[&u=<udp_port>][&t=<tcp_port>]`
  *(Optional `&u=` and `&t=` parameters are appended whenever non-default daemon ports `!= 4242` / `!= 4443` are advertised; omitted values default to `4242` / `4443`.)*
  (QR code encodes the ready-to-paste command `mote join 'mote://pair?...'` using pure-Rust ISO/IEC 18004 encoder in [rust/src/qr.rs](../../rust/src/qr.rs)).
  Runs an encrypted TCP exchange (`MP2C` / `MP2S`) using `ML-KEM-768 + X25519 + Ed25519` pinning `server_pub` from the URI, verifying client Proof-of-Possession, burning the single-use 128-bit token, and returning `(approved, daemon_udp_port, daemon_tcp_port)`.
- **Ephemeral Grant (`MOTE_GRANT`):**
  `mote-grant-v1:<b64url("MG1\0" || ephemeral_seed[32] || cert_len_le[2] || MoteCert_bytes)>`
  Bearer secret decoded in RAM; verifies signature, `subject_pub == ephemeral_id.public`, and local expiry before dialing.
