# MOTE/1 & MOTE/2 Wire Protocol Specification (LLM / Implementer Reference)

All multi-byte fixed integers in packet/handshake headers are **little-endian**, EXCEPT:
- `TcpFrameBuffer` length prefix: **big-endian `u16`** (`1..=1200`).
- OpenSSH wire strings & `ssh-agent` lengths: **big-endian `u32`** (per OpenSSH `PROTOCOL.key` and RFC 9987).
- Frame bodies use canonical minimal unsigned LEB128 varints (rejecting non-canonical encodings like `0x80 0x00`).

---

## 1. Packet Type Dispatch Byte (`pkt[0]`)

| Byte | Constant | Protocol | Transport Layout |
| --- | --- | --- | --- |
| `0x01` | `PKT_CLIENT_HELLO` | MOTE/1 | `179 B` fixed (`ver=1, suite=1, x25519_pub(32), cli_pub(32), srv_pub(32), nonce(16), ed25519_sig(64)`) |
| `0x02` | `PKT_SERVER_HELLO` | MOTE/1 | `155 B` fixed (`ver=1, suite=1, cid(8), x25519_pub(32), srv_pub(32), nonce(16), ed25519_sig(64)`) |
| `0x03` | `PKT_DATA` | MOTE/1 | `18 B` header (`type(1), flags(1), cid(8), pkt_num(8)`) + AEAD ciphertext + `16 B` Poly1305 tag (`<= 1200 B`) |
| `0x04` | `PKT_CLIENT_CONFIRM` | MOTE/1 | `42 B` fixed (`type(1), ver(1), cid(8), confirm_tag(32)`) |
| `0x10` | `PKT_V2_COOKIE_RETRY` | MOTE/2 | `34 B` fixed (`0x10, proto=2, client_nonce(16), cookie(16)`) |
| `0x11` | `PKT_V2_HANDSHAKE_FRAG` | MOTE/2 | `12 B` header (`0x11, msg_type(1), hs_id(8), frag_idx(1), frag_cnt(1)`) + chunk (`<= 1188 B`, aggregate `<= 8192 B`) |
| `0x12` | `PKT_V2_DATA` | MOTE/2 | `22 B` header (`0x12, flags(1), cid(8), epoch(4), pkt_num(8)`) + AEAD ciphertext + `16 B` tag (`<= 1200 B`) |

`flags` bitmask (`ALLOWED_DATA_FLAGS = 0x03`):
- `0x01` (`FLAG_DIR_S2C`): `1` for server→client, `0` for client→server.
- `0x02` (`FLAG_COMPRESSED`): `1` if payload is zstd-compressed with `TERMINAL_DICT_BYTES` (`MAX_DECOMPRESSED_FRAME = 1_048_576`).

---

## 2. MOTE/2 Post-Quantum Hybrid Key Schedule & Rekeying

- **Handshake `msg_type`:** `1 = ClientHello2`, `2 = ServerHello2`, `3 = ClientConfirm2`.
- **`ClientHello2` unsigned body:**
  `proto(2) || suite(2) || client_pub(32) || expected_server_pub(32) || client_x25519_pub(32) || mlkem768_ek(1184) || client_nonce(16) || cookie(16) || requested_caps(4) || session_name_len(1, <=64) || session_name || cert_len(2, <=2048) || cert_bytes`
  - Signed with Ed25519 over `"MOTE2-CH" || unsigned_body` (`64 B` signature appended).
- **`ServerHello2` unsigned body (`1,246 B` signed total):**
  `proto(2) || suite(2) || cid(8) || server_pub(32) || server_x25519_pub(32) || mlkem768_ct(1088) || server_nonce(16) || granted_caps(4)`
  - Signed with Ed25519 over `"MOTE2-SH" || SHA256(ClientHello2) || unsigned_body`.
- **Hybrid KDF:**
  - `th = SHA256("MOTE2-TH" || ClientHello2 || ServerHello2)`
  - `ikm = x25519_ss(32) || mlkem768_ss(32)`
  - `master = HKDF-SHA256-Extract(salt = th, ikm = ikm)`
  - `confirm_mac = HMAC-SHA256(master, "MOTE2-CONFIRM" || th)`
  - For epoch `e` (`chain_0 = master`):
    - `c2s_k_e = HKDF-Expand(chain_e, "MOTE2-C2S" || cid_le8 || e_le4, 32)`
    - `s2c_k_e = HKDF-Expand(chain_e, "MOTE2-S2C" || cid_le8 || e_le4, 32)`
    - `chain_{e+1} = HKDF-Expand(chain_e, "MOTE2-REKEY" || cid_le8 || e_le4, 32)`
- **MOTE/2 AEAD Nonce (`12 B`):**
  `nonce[0] = (is_server ? 0x80 : 0x00) ^ epoch_le[0]`, `nonce[1..4] = epoch_le[1..4]`, `nonce[4..12] = pkt_num_le[0..8]`.
- **Epoch Retirement Invariant (R6, Lean Theorem 13):**
  Whenever ANY authenticated packet in the current epoch causes `rx_window.max_seen >= 2` (regardless of arrival order — e.g. `2` before `1`), `prev_rx_key` is immediately zeroized and retired (`has_prev_rx = false`).
- **Stateless Anti-DoS Cookie:**
  `HMAC-SHA256(secret, "MOTE2-COOKIE" || peer_tag_le8 || client_nonce(16) || (now_us / 120_000_000)_le8)[..16]`, accepting current or previous 120s bucket.

---

## 3. Capability Bitmask (`MoteCert` & `Mote2DaemonHub`)

| Bit | Constant | Scope |
| --- | --- | --- |
| `0x01` | `CAP_PTY` | Interactive PTY shell attachment & handoff |
| `0x02` | `CAP_EXEC` | Non-interactive `ExecReq` / `ExecData(STDIN)` |
| `0x04` | `CAP_PORT_FWD` | `ChanOpen(TCP_FWD)` / `ChanData` / `ChanClose` |
| `0x08` | `CAP_BULK_CP` | `ChanOpen(BULK_CP)` / `ChanData` / `ChanClose` |
| `0x10` | `CAP_AGENT_STREAM` | Structured Agent JSON stream attachment |
| `0x20` | `CAP_COLLAB_WRITE` | Collaborative write & `AgentHandoff` |
| `0x40` | `CAP_READ_ONLY` | Read-only observation & `BlobFetch` |

When `MoteCert.allowed_cmd_prefix` is non-empty, `CAP_EXEC` enforces exact token-prefix equality via `split_safe_argv` (zero shell metacharacters) and executes directly via `execvp` (never `/bin/sh -c`).

---

## 4. MOTE/2 Extension Frame Tags (`0x20..=0x2B`)

| Tag | Variant | Allowed Direction |
| --- | --- | --- |
| `0x20` | `ExecReq { req_id, command }` | Client → Server (`CAP_EXEC`) |
| `0x21` | `ExecData { req_id, stream, eof, data }` | Client→Server (`STDIN` only, open `req_id`) · Server→Client (`STDOUT`/`STDERR`) |
| `0x22` | `ExecExit { req_id, exit_code }` | Server → Client only |
| `0x23` | `ChanOpen { chan_id, kind, target_host, target_port }` | Client → Server (`CAP_PORT_FWD` / `CAP_BULK_CP`) |
| `0x24` | `ChanData { chan_id, offset, eof, data }` | Bidirectional (must reference open `chan_id`) |
| `0x25` | `ChanClose { chan_id, code }` | Bidirectional (must reference open `chan_id`) |
| `0x26` | `BlobNotice { hash, total_len, summary }` | Server → Client only |
| `0x27` | `BlobFetch { hash, offset, max_len }` | Client → Server |
| `0x28` | `BlobChunk { hash, offset, eof, data }` | Server → Client only |
| `0x29` | `AgentSync { gen, cwd, has_exit, exit_code, control_owner, clean_text }` | Server → Client only |
| `0x2A` | `AgentHandoff { new_owner }` | Client → Server (`CAP_COLLAB_WRITE` or `CAP_PTY`) |
| `0x2B` | `Rekey { new_epoch }` | Bidirectional (`new_epoch == keys.epoch`) |
