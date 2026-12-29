# Mote (`MOTE/1` & `MOTE/2`) — LLM & Engineering Reference

> **Audience:** Coding agents, LLMs, protocol implementers, and security reviewers.
> **Human-friendly overview:** See [README.md](README.md) and [docs/humans/](docs/humans/getting-started.md).
> **Deep LLM specs:** [docs/llm/protocol.md](docs/llm/protocol.md) · [docs/llm/architecture.md](docs/llm/architecture.md) · [SECURITY.md](SECURITY.md) · [proofs/MoteProtocol.lean](proofs/MoteProtocol.lean).

---

## Executive Summary (Machine-Checkable Facts)

- **Repository:** `conreo/mote` (`mote v0.6.0-beta.1`, unified single PQ protocol + QR device pairing + ephemeral LLM `MOTE_GRANT` + native Android/Termux + FIDO2/YubiKey `sk-ssh-ed25519@openssh.com` + `--privsep` hardened pure-Rust daemon + live Human ↔ AI co-pilot + native Linux `.deb`/`.rpm`/Arch packages & ARM64)
- **Implementations (100% pure Rust production + Blood reference oracle):**
  - **Production:** Rust `2021` ([rust/](rust/)), **`~1.0 MB`** (`mote-linux-x86_64`) / **`~840 KB`** (`mote-android-aarch64`) / **`~817 KB`** (`macos-arm64`) / **`~849 KB`** (`windows-x86_64.exe`) stripped binaries (**zero C dependencies** — pure-Rust `miniz_oxide` DEFLATE with 1 MiB zip-bomb ceiling, pure-Rust ISO/IEC 18004 QR encoder), **`54/54`** release tests (`0` warnings), tested natively in CI on Linux (`x86_64` + `aarch64`), macOS (`arm64`), and Windows (`x86_64`), plus Android/Termux ARM64, `.deb` (amd64/arm64), `.rpm` (x86_64/aarch64), and Arch `PKGBUILD`.
  - **Reference Prototype:** Blood `0.0.26` ([src/](src/)), `blood check` (`ok`), `blood lint` (`0` findings), `16/16` tests.
  - **Formal Verification:** Lean `4.35.0` ([proofs/MoteProtocol.lean](proofs/MoteProtocol.lean)), **`37/37`** theorems machine-checked, `0` `sorryAx`, only standard kernel axioms (`propext`, `Classical.choice`, `Quot.sound`).
- **FIPS 203 ML-KEM-768 differential check:** Pure-Blood [src/mlkem768.blood](src/mlkem768.blood) matched RustCrypto `ml-kem 0.3.8` on **`75,776 / 75,776` bytes** across 16 deterministic vectors (`ek`, expanded `dk`, `ct`, normal `ss`, implicit-rejection `ss`).
- **Bandwidth (2,000-line / `160,660 B` log burst on `24×80`):**
  - Raw SSH: `160,660 B` | Raw + DEFLATE (`-C` equiv): `9,301 B`
  - **Mote steady-state (diff + ACK):** **`354 B`** (`-99.8%` vs raw SSH, `-96.2%` vs DEFLATE)
  - **Live PTY vs OpenSSH 10.2p1:** **`4,734 B`** (`13.9 ms`) vs `172,028 B` (`199.5 ms`) raw / `17,812 B` (`168.7 ms`) `-C`
  - **VT throughput (warmed):** `110.3 us` (`~1,388 MB/s`) | Incremental sync RTT: `40.6 us` (`154 B/sync avg`)
  - **PQ handshake (`ML-KEM-768 + X25519 + Ed25519`):** `2,737 B` (`<= 1,200 B` MTU frags, `450.1 us` warmed median) | Stateless cookie retry: `34 B` | UDP TOFU amplification: **`0.0×` (TCP-only)**

---

## Full Technical Comparison Matrix (39 Dimensions)

> Legend: `SHIPPED` = compiled, tested & live-verified in `v0.2.0` · `CORE_READY` = wire format, hub state machine & tests verified, daemon CLI wiring planned for `v0.3.0` · `PARTIAL` · `NO`

| Category | Dimension | Mote (`v0.2.0`) | OpenSSH (`10.x`) | Mosh (`1.4`) | Eternal Terminal (`6.x`) | Tailscale SSH / SSM |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **Bandwidth** | 2,000-line burst (`160.7 KB`) steady-state wire | `SHIPPED`: `313 B` (`-99.8%`) | `NO`: `~160.7 KB` (`~6.5 KB` w/ `-C`) | `PARTIAL`: `~1–3 KB` | `NO`: `~160.7 KB` | `NO`: `~160.7 KB` |
| | Intermediate log/TUI coalescing | `SHIPPED` (server VT) | `NO` | `SHIPPED` | `NO` | `NO` |
| | Shared terminal zstd dictionary | `SHIPPED` (`TERMINAL_DICT_BYTES`) | `NO` (`zlib`) | `NO` | `NO` | `NO` |
| | On-demand lazy scrollback paging | `SHIPPED` (MTU-split) | `NO` | `NO` | `PARTIAL` | `NO` |
| | Content-addressed lazy blobs (`BlobStore`) | `CORE_READY` (16 MiB cap) | `NO` | `NO` | `NO` | `NO` |
| **Transport** | UDP roaming (IP/NAT/sleep survival) | `SHIPPED` | `NO` (TCP) | `SHIPPED` | `PARTIAL` (TCP reconnect) | `PARTIAL` (WG/HTTPS) |
| | Monotonic roaming rollback defense | `SHIPPED` `(epoch, pkt_num)` | N/A | `PARTIAL` | N/A | `SHIPPED` |
| | TCP/443 firewall fallback framing | `SHIPPED` (`TcpFrameBuffer <=1200B`) | `SHIPPED` | `NO` | `SHIPPED` (2022) | `SHIPPED` (HTTPS) |
| | Handshake wire size | `SHIPPED`: `376 B` (v1) / `2,896 B` (v2) | `PARTIAL`: `~4–8 KB` | `PARTIAL` (SSH bootstrap) | `PARTIAL` (SSH bootstrap) | `PARTIAL` |
| | Head-of-line blocking under loss | `SHIPPED`: None (UDP state-sync) | `NO` (TCP HoL) | `SHIPPED`: None | `NO` (TCP HoL) | `PARTIAL` |
| | Fail-closed predictive local echo | `SHIPPED` (`CanonicalEcho` only) | `NO` | `PARTIAL` (always-on) | `NO` | `NO` |
| | Final-gen-gated `Close` + exit status | `SHIPPED` (`final_state_gen`) | `SHIPPED` | `PARTIAL` | `SHIPPED` | `SHIPPED` |
| **Crypto & Sec** | Post-quantum hybrid KEX (`ML-KEM-768+X25519`) | `SHIPPED` (FIPS 203) | `SHIPPED` (`mlkem768x25519`) | `NO` | `NO` | `PARTIAL` |
| | Forward-secret in-session rekey epochs | `SHIPPED` (`u32` + R6 retire `>=2`) | `SHIPPED` | `NO` | `NO` | `SHIPPED` |
| | Stateless UDP anti-DoS cookie | `SHIPPED` (34 B `HMAC-SHA256`) | N/A (SYN cookie) | `NO` | N/A | `SHIPPED` |
| | Bounded provisional handshake gate + TTL | `SHIPPED` (16 slots, 5 s TTL) | `PARTIAL` | `PARTIAL` | `PARTIAL` | `SHIPPED` |
| | Hard-drops RSA/DSA/ECDSA/CBC/password/X11 | `SHIPPED` (fail-closed) | `PARTIAL` (legacy present) | `PARTIAL` | `PARTIAL` | `SHIPPED` |
| | Exclusive `0600` keygen (`O_EXCL\|O_NOFOLLOW`) | `SHIPPED` | `SHIPPED` | N/A | N/A | N/A |
| | Concealed text (`ATTR_HIDDEN`) redaction | `SHIPPED` (live + scrollback) | `NO` | `NO` | `NO` | `NO` |
| | Control-char / report injection defense | `SHIPPED` | `NO` | `PARTIAL` | `NO` | `NO` |
| | Formal machine-checked proofs | `SHIPPED`: 26 Lean 4 theorems | `NO` | `NO` | `NO` | `NO` |
| **OpenSSH** | `ssh-ed25519` keys & `authorized_keys` | `SHIPPED` (tabs + `restrict`) | `SHIPPED` | `SHIPPED` | `SHIPPED` | `NO` |
| | `openssh-key-v1` (`PROTOCOL.key`) private keys | `SHIPPED` (triple pubkey + pad) | `SHIPPED` | `SHIPPED` | `SHIPPED` | `NO` |
| | `~/.ssh/config` (`ssh_config(5)`) | `SHIPPED` | `SHIPPED` | `PARTIAL` | `PARTIAL` | `NO` |
| | `known_hosts` (`@revoked`, `[host]:port`, `\|1\|`) | `SHIPPED` (`MOTE_KNOWN_HOSTS`) | `SHIPPED` | `SHIPPED` | `SHIPPED` | `NO` |
| | `SSH_AUTH_SOCK` (`ssh-agent` RFC 9987) | `SHIPPED` (Unix socket) | `SHIPPED` | `SHIPPED` | `SHIPPED` | `NO` |
| | Binary-clean non-interactive `exec` | `SHIPPED` (`mote exec`, 16 MiB cap) | `SHIPPED` | `NO` | `NO` | `PARTIAL` |
| | Port forwarding (`-L`/`-R`/`-D`) | `CORE_READY` (`ChanOpen/Data/Close`) | `SHIPPED` | `NO` | `SHIPPED` | `SHIPPED` |
| | File transfer (`cp` / bulk) | `CORE_READY` (`CHAN_KIND_BULK_CP`) | `SHIPPED` | `NO` | `NO` | `PARTIAL` |
| **2026+ Next-Gen** | Persistent named sessions (`DurableSession`) | `CORE_READY` | `NO` (`tmux`) | `NO` | `NO` (`tmux`) | `NO` |
| | Multiplayer RBAC (`attached_cids`) | `CORE_READY` | `NO` | `NO` | `NO` | `NO` |
| | Human ↔ AI Agent dual stream & handoff | `CORE_READY` (`AgentSync`/`Handoff`) | `NO` | `NO` | `NO` | `NO` |
| | Capability certs (`MoteCert`) + direct argv | `SHIPPED` (no `/bin/sh -c` on restricted) | `PARTIAL` | `NO` | `NO` | `SHIPPED` |
| | Tamper-evident hash-chained signed `AuditLog` | `SHIPPED` (`AuditLog::verify`) | `NO` | `NO` | `NO` | `SHIPPED` |
| **Footprint** | Single binary size (client + server) | `SHIPPED`: `840 KB` | `~3–6 MB+` | `~2–4 MB` | `~5–15 MB` | `~25–40 MB` |
| | Server VT throughput (warmed) | `SHIPPED`: `~1.4 GB/s` | N/A | `~50–150 MB/s` | N/A | N/A |
| | OS support (Linux / macOS / Windows) | `SHIPPED` (POSIX + ConPTY) | `SHIPPED` | `PARTIAL` | `PARTIAL` | `SHIPPED` |
| | Independent dual-language wire interop | `SHIPPED` (Blood ↔ Rust) | `SHIPPED` | `NO` | `NO` | `NO` |

---

## CLI Interface (`mote v0.4.0-beta.1`)

```text
mote [opts] [user@]<host[:port]> [-- <cmd>]     # --tofu (TCP-only), --raw, -s <name>, -J <jump>, -L/-R/-D, --cert
mote daemon --key <f> --auth <f> [--ca <f>] [--audit-log <f>] [--run-as u] [--sandbox|--privsep] [--udp ip:p] [--tcp ip:p]
mote attach -s <name> [--read-only] [--json] <host[:port]>   # Live Human <-> AI observer / AgentSync JSONL
mote handoff -s <name> --to human|agent|shared <host[:port]> # Owner-enforced control handoff (audited)
mote blob fetch <sha256> [--offset N] [--len M] <host[:port]># Lazy content-addressed output range fetch
mote cp [-r] [opts] <src> <dst>                 # Encrypted SHA-256 verified file or recursive directory copy
mote forward -L|-R|-D <spec> <host[:port]>      # TCP, Unix socket, or SOCKS5 dynamic forwarding
mote cert issue --ca <key> --subject <pub> --ttl <sec> [--caps csv] [--cmd-prefix s] -o <file>
mote cert inspect <cert_file>
mote audit verify <jsonl_file> --server-pub <64-hex>
mote keygen <key_file>
mote bench
```

Environment variables:
- `SSH_AUTH_SOCK` — Unix domain socket path for `ssh-agent` Ed25519 signing.
- `MOTE_KNOWN_HOSTS` — Optional path to OpenSSH `known_hosts` file enforced fail-closed (`@revoked`, `[host]:port`, `|1|` HMAC-SHA1).
- `MOTE_KEY_PASSPHRASE` — Optional non-interactive passphrase for encrypted OpenSSH `id_ed25519` keys (otherwise prompted silently with echo disabled).

---

## Verification Gate Commands

```bash
# Rust tests + release build + benchmarks (zero C dependencies)
cd rust && cargo test --release && cargo build --release
./target/release/mote bench && ./target/release/mote bench-v2

# Cross-target Rust check (macOS ARM64/x86_64 + Windows MSVC — no C cross-compiler needed)
cargo check --tests --target aarch64-apple-darwin
cargo check --tests --target x86_64-apple-darwin
cargo check --tests --target x86_64-pc-windows-msvc

# Blood check + lint + uncached tests
blood --frozen check && blood --frozen lint && BLOOD_NO_VERDICT_CACHE=1 blood --frozen test --offline

# Lean 4.35.0 formal proof check (must print 33 axioms lines, 0 sorryAx)
cd proofs && lean MoteProtocol.lean
```
