# How Mote Works (Plain-English Concepts)

<p align="left">
  <img src="../../assets/icon.svg" alt="Mote icon" width="48" />
</p>

SSH was invented in 1995 for wired university networks where a terminal was treated as an endless tape of characters pushed over TCP. Mote rethinks remote access around five modern realities: **slow/roaming links, post-quantum threats, formal verification, single-binary simplicity, and Human ↔ AI collaboration.**

---

## 1. Why 99.8% Less Bandwidth? (State-Sync vs Byte Streams)

Imagine running `cargo build` or `tail -f app.log` on a remote server over airplane Wi-Fi or a congested cellular tether.

- **Traditional SSH** faithfully sends **every single byte** of those 2,000 log lines (`160,660 bytes`) in strict TCP order. If packet #4 drops, TCP stalls everything behind it (head-of-line blocking), and your Ctrl+C sits in a queue behind megabytes of stale logs you will never read.
- **Mote** runs a tiny, ultra-fast Virtual Terminal (VT) right on the server (~1.33 GB/s). While your build prints 2,000 lines, Mote's server VT absorbs them locally, coalesces intermediate frames, and sends **only the diff to reach the current 24×80 visible screen**, compressed with a shared terminal Zstandard dictionary.

```text
Traditional SSH:  [2,000 log lines = 160,660 B] ═══ TCP stream (stalls on drop) ═══▶ Client
Mote:             [Server VT absorbs burst] ── 321 B screen diff (PQ UDP + zstd) ─▶ Client
                  (Scrollback stays on server; fetched lazily only if you scroll up)
```

Even better: **concealed text** (like `sudo` or password prompts using ANSI SGR 8) is automatically redacted before entering the scrollback ring so secrets don't linger in history.

---

## 2. How Roaming Works Without Dropping Your Session

TCP identifies a connection by its 4-tuple `(client IP, client port, server IP, server port)`. The instant your laptop wakes up on a different Wi-Fi network or switches from Wi-Fi to 5G, your client IP changes and every open SSH session dies.

Mote separates **identity** from **network address**:

1. Every authenticated session gets a random 64-bit **Connection ID (`cid`)**.
2. Packets are authenticated with `ChaCha20-Poly1305` using strictly monotonic nonces (with a replay window).
3. If an authenticated packet with a higher nonce arrives from a new IP/port, the server atomically migrates your peer address to the new endpoint. Out-of-order stale packets from the old network can never revert your migration.

---

## 3. Post-Quantum Security Everywhere

Attackers today can record encrypted network traffic and store it until a future quantum computer can break classical Diffie-Hellman (`X25519`) — known as **"Harvest Now, Decrypt Later."**

Every Mote session (both interactive UDP shells and TCP `exec`) protects against classical and quantum adversaries using a **hybrid handshake**:

- **Classical:** `X25519` (elliptic-curve Diffie-Hellman)
- **Post-Quantum:** `ML-KEM-768` (NIST FIPS 203 lattice-based KEM)
- **Authentication:** `Ed25519` mutual signatures bound to the full handshake transcript and intended server identity
- **Encryption:** `ChaCha20-Poly1305` with periodic epoch rekeying and strict retirement of old receive keys

Even if a flaw were ever discovered in one of the two key-exchange algorithms, the other still protects your session confidentiality.

To prevent UDP reflection / CPU-exhaustion DoS attacks against the larger ML-KEM handshake, Mote also enforces a **34-byte stateless retry cookie**: unverified clients must echo back an HMAC-authenticated cookie before the server allocates any session state or runs ML-KEM decapsulation.

---

## 4. OpenSSH Compatibility — Without the 1990s Baggage

Migrating tools fails when it forces you to throw away existing keys and workflows. Mote takes an opinionated middle ground:

- **Kept:** Standard OpenSSH `id_ed25519` keys, `ssh-ed25519` `authorized_keys`, `ssh-agent` (`SSH_AUTH_SOCK`), `known_hosts` (including `|1|` hashed hosts, `[host]:port`, and `@revoked`), and `~/.ssh/config` host resolution.
- **Permanently dropped:** `ssh-rsa` (SHA-1), `ssh-dss`, `ecdsa-*`, `3des-cbc`, `aes-cbc`, `arcfour`, `diffie-hellman-group1-sha1`, `hmac-sha1`, SSHv1, password auth, and untrusted terminal report echo loops.

Every dropped feature removes an entire class of historical CVEs and shrinks the attack surface — which is a big reason the entire stripped Rust binary is only **840 KB**.

---

## 5. Built for Human ↔ AI Agent Workflows

Modern servers are increasingly operated by both humans and coding/ops agents. Mote's core protocol includes primitives built specifically for that world (verified in the protocol engine and test suite; full multi-session daemon CLI coming in `v0.2`):

- **Short-lived Capability Certificates (`MoteCert`):** Instead of handing an agent a permanent root SSH key, a CA issues a time-bounded certificate granting exact capabilities (e.g., read-only inspection, or structured executable + argument allowlists — never brittle shell string prefixes).
- **Human ↔ AI Handoff (`AgentSync` / `AgentHandoff`):** Attach to the same live session, watch an agent run diagnostics, pause or take over keyboard control, and hand back with full context.
- **Tamper-Evident Audit Log (`AuditLog`):** Every session action chains into a SHA-256 hash log so you can verify who (human or agent) ran what and when.

---

## 6. What the 26 Lean 4 Proofs Guarantee

Tests prove that specific examples work; **formal proofs** prove that an invariant holds for **all possible inputs, reorderings, and packet sequences**.

In [`proofs/MoteProtocol.lean`](../../proofs/MoteProtocol.lean), Mote's core protocol state machine is modeled and mechanically checked by **Lean 4 (4.35.0)** with **26 theorems and zero `sorry` axioms**, proving properties such as:

- **Replay & nonce monotonicity:** A previously accepted packet nonce can never be accepted twice.
- **Migration safety:** Delayed packets from an old IP can never revert an authenticated peer migration.
- **Fail-closed rekeying:** Once the new epoch authenticates packet #2 (regardless of whether packet #2 arrived before packet #1), the previous epoch's receive key is retired permanently.
- **Lossless close & state convergence:** Sessions do not report clean closure before the final terminal generation is acknowledged.
- **Cookie & capability enforcement:** Unauthenticated or expired credentials and unauthorized frame directions are rejected fail-closed.

*(Note: Formal proofs verify the modeled protocol state machines and invariants; cryptographic hardness relies on standard assumptions for `ML-KEM-768`, `X25519`, `Ed25519`, `SHA-256`, and `ChaCha20-Poly1305`, and implementation parity is continuously checked by adversarial review and bidirectional Blood ↔ Rust interop tests.)*

---

## Further Reading

- **[Getting Started](getting-started.md)** — Install, generate keys, and run your first live session
- **[Security Policy](../../SECURITY.md)** — Detailed cryptographic choices and zeroization guarantees
- **[Protocol Specification (LLM / Dev)](../llm/protocol.md)** — Exact wire bytes, KDF labels, and state transitions
- **[Architecture Map (LLM / Dev)](../llm/architecture.md)** — 1:1 mapping across Blood, Rust, and Lean 4
