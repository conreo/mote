# How Mote Works (Plain-English Concepts)

<p align="left">
  <img src="../../assets/icon.svg" alt="Mote icon" width="48" />
</p>

SSH was designed in 1995 for wired networks where a terminal was treated as an endless byte stream pushed over TCP. Mote focuses on a narrower, modern problem: **a low-bandwidth, post-quantum remote shell that stays responsive on unreliable and roaming networks while coexisting with OpenSSH.**

---

## 1. Why 99.8% Less Bandwidth? (Viewport State-Sync vs Byte Streams)

Imagine running `cargo build` or `tail -f app.log` over airplane Wi-Fi or a congested mobile tether.

- **Traditional SSH** sends every byte of those 2,000 log lines (`160,660 bytes`) in strict TCP order. When a packet drops, TCP head-of-line blocking stalls everything behind it — including your `Ctrl+C`.
- **Mote** runs a fast Virtual Terminal (VT) directly on the server. While your build prints 2,000 lines, the server VT absorbs them locally, coalesces intermediate frames, and sends **only the diff to reach the current 24×80 visible screen**, compressed with pure-Rust RFC 1951 DEFLATE (`miniz_oxide`).

```text
Traditional SSH:  [2,000 log lines = 160,660 B] ═══ TCP stream (stalls on drop) ═══▶ Client
Mote:             [Server VT absorbs burst] ── 354 B diff+ACK (PQ UDP + DEFLATE) ──▶ Client
                  (Scrollback stays on server; fetched lazily via Ctrl+] / PgUp / PgDn)
```

Concealed text (like password prompts using ANSI SGR 8 / `ATTR_HIDDEN`) is redacted before entering the scrollback ring so secrets do not linger in scrollback history.

---

## 2. Roaming, Fallback, & Detached Sessions

TCP binds a connection to `(client IP, client port, server IP, server port)`. When your laptop switches from Wi-Fi to 5G or wakes from sleep on a new IP, TCP breaks.

Mote separates **session identity** from **network address**:

1. Every authenticated UDP session gets a server-assigned 64-bit **Connection ID (`cid`)** unique within the daemon hub (TCP connections use per-connection handler IDs starting at `100`).
2. Packets are authenticated with `ChaCha20-Poly1305` and strictly monotonic per-direction nonces (64-slot sliding anti-replay window).
3. When an authenticated packet with a higher `(epoch, pkt_num)` arrives from a new IP/port, the server atomically migrates the peer endpoint. Delayed packets from the old network cannot revert the migration.
4. **Firewall fallback:** If UDP (`4242`) is blocked during the initial 1.5s handshake, Mote automatically falls back to encrypted TCP (`4443`).
5. **Named detached sessions (`-s work`):** Detached PTYs remain in daemon RAM for up to 1 hour (reattachable by the same owner key; cleared if the daemon restarts). `main` is not retained on detach.

---

## 3. Hybrid Post-Quantum Security Everywhere

Every Mote connection (UDP shell, TCP shell/exec/cp/forward, and QR pairing) uses a **hybrid post-quantum handshake** to defend against "Harvest Now, Decrypt Later":

- **Classical KEX:** `X25519`
- **Post-Quantum KEX:** `ML-KEM-768` (NIST FIPS 203)
- **Authentication:** `Ed25519` or FIDO2/YubiKey `sk-ssh-ed25519@openssh.com` mutual signatures bound to the handshake transcript and intended server identity
- **Transport AEAD:** `ChaCha20-Poly1305` with periodic epoch rekeying and immediate retirement of the previous receive key once `max_seen >= 2` in the new epoch
- **DoS resistance:** A 34-byte stateless HMAC-SHA256 retry cookie gates UDP handshakes before the server allocates session state or runs ML-KEM decapsulation; `--tofu` probes run strictly over TCP (0× UDP amplification).

---

## 4. OpenSSH Coexistence — Without the Legacy Surface

Mote uses its own wire protocol (it does not speak SSH-2 on the wire), while reusing your existing `~/.ssh` files:

- **Reused:** `id_ed25519` (plaintext and passphrase-encrypted `aes256-ctr` + `bcrypt`), `id_ed25519_sk` FIDO2 key handles, `SSH_AUTH_SOCK` (`ssh-agent`), `known_hosts` (`[host]:port`, `|1|` hashed hosts, `@revoked`), and `~/.ssh/config` (`HostName`, `IdentityFile`, `Port`).
- **Permanently dropped:** `ssh-rsa` (SHA-1), `ssh-dss`, `ecdsa-*`, `sk-ecdsa-*`, `CBC`, `RC4`, `SHA-1` MACs, SSHv1, X11 forwarding, and password auth.

Skipping legacy algorithms and C dependencies (`OpenSSL`, C `libzstd`) keeps the entire single-binary client + server around ~1 MiB (varies by target; see [Releases](https://github.com/conreo/mote/releases)).

---

## 5. Scoped Delegation, Observation, & Signed Event Logs

- **Short-lived Capability Credentials (`mote cert` & `mote grant`):** A trusted CA (`--trusted-ca`) can issue time-bounded credentials restricting capabilities (`pty`, `exec`, `fwd`, `cp`, `ro`, `agent`, `collab`, `all`) and exact executable/argument prefixes (`--cmd-prefix`, executed directly via `execvp` without `/bin/sh -c`). Active observer streams terminate automatically when a grant expires.
- **Live Observation (`mote attach --read-only --json`):** Streams structured JSONL screen + exit-code snapshots from a named session. (`mote handoff` and `mote blob fetch` are currently experimental protocol features.)
- **Signed Event Log (`--audit-log` + `mote audit verify`):** Optional append-only Ed25519-signed SHA-256 hash-chained JSONL log of post-authentication daemon events (UDP/TCP PTY open, exec, cp, forward, handoff, authorization/blob denials, and cert expiry; pre-auth TCP rejections log to daemon `stderr` while UDP pre-auth drops are silent, and keystrokes typed inside a PTY are not logged).

---

## 6. What the Lean 4 Model Checks

In [`proofs/MoteProtocol.lean`](../../proofs/MoteProtocol.lean), Mote's core protocol state machines are modeled and mechanically checked by **Lean 4 (4.35.0)** with **37 explicit axiom-audited theorems** (zero `sorryAx`), covering:

- Replay & nonce monotonicity
- Authenticated peer-migration monotonicity
- Immediate previous-epoch key retirement on `max_seen >= 2`
- Lossless `Close` gated on final viewport generation acknowledgement
- Stateless cookie validation, provisional TTL, capability & channel direction gating, `known_hosts` `@revoked` precedence
- `MOTEDIR1` archive path safety, SIGHUP auth reload safety, decompression cap enforcement
- FIDO2 `UP`/`UV`/cross-suite isolation, single-use QR pairing TTL, and ephemeral grant scope confinement

*(Formal proofs verify the modeled state machines and invariants; cryptographic hardness relies on standard assumptions for `ML-KEM-768`, `X25519`, `Ed25519`, `SHA-256`, and `ChaCha20-Poly1305`. Mote has not yet had an independent third-party cryptographic audit.)*

---

## Further Reading

- **[Getting Started](getting-started.md)** — Install, pair your first device, and run `moted`
- **[Security Policy](../../SECURITY.md)** — Cryptographic choices, daemon modes, and zeroization guarantees
- **[Wire Protocol (LLM / Dev)](../llm/protocol.md)** — Current Rust wire format, KDF labels, and frame tags
- **[Architecture Map (LLM / Dev)](../llm/architecture.md)** — Production Rust modules, Lean 4 proofs, and historical Blood prototype
