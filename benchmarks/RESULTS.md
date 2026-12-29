# Head-to-Head Live Wire Benchmark: Mote vs OpenSSH (`v0.4.0-beta.1`)

Measured end-to-end on real loopback sockets through transparent TCP/UDP byte-counting proxies (`benchmarks/bench_vs_ssh.py`).

- **OpenSSH version:** `OpenSSH_10.2p1, OpenSSL 3.5.9 29 Sep 2026` (default PQ `mlkem768x25519-sha256` KEX)
- **Mote binary:** `mote v0.4.0-beta.1` stripped pure-Rust release (`1,012,128` bytes / `988 KiB`, zero C dependencies)
- **Workload 1 (Interactive PTY):** 2,000-line build log burst (`160,660` raw bytes)
- **Workload 2 (Binary `exec`):** `1,048,576` B random binary `stdout` + `stderr` + exit code `29` (SHA-256 verified)
- **Workload 3 (Short PQ `exec`):** 5-run median full connect + PQ handshake + `printf ok` + exit

## 1. Interactive PTY — 2,000-Line Burst (`160,660` B raw)

| Transport & Network Profile | Total Live Wire Bytes (incl. handshake) | Savings vs OpenSSH Raw | Wall Time | Dropped Pkts |
| :--- | ---: | ---: | ---: | ---: |
| **OpenSSH (`Compression=no`, LAN)** | `172,028 B` | baseline | `199.5 ms` | 0 |
| **OpenSSH (`-C` zlib, LAN)** | `17,812 B` | `89.6%` | `168.7 ms` | 0 |
| **Mote PQ UDP (0% loss, LAN)** | **`4,734 B`** | **`97.25%`** (`73.4%` vs `-C`) | **`13.9 ms`** | 0 |
| **Mote PQ UDP (5% loss, 150 ms RTT)** | **`4,742 B`** | **`97.24%`** | `577.8 ms` | `0` |
| **Mote PQ UDP (15% loss, 400 ms RTT)** | **`16,587 B`** | **`90.36%`** | `2164.2 ms` | `8` |

## 2. Post-Quantum Binary `exec` — 1 MiB Random Binary + `stderr` + Exit `29`

| Transport | Total Live Wire Bytes | Wire Overhead vs 1 MiB Payload | Wall Time | SHA-256 & Exit `29` |
| :--- | ---: | ---: | ---: | :--- |
| **OpenSSH 10.2p1 (PQ KEX)** | `1,057,584 B` | `+9,008 B` (`0.86%`) | `139.1 ms` | Exact |
| **Mote PQ TCP `exec` (ML-KEM-768 + X25519)** | **`1,054,646 B`** | **`+6,070 B` (`0.58%`)** | **`73.4 ms`** | Exact |

## 3. Short Post-Quantum Command (`printf ok`, 5-Run Median)

| Transport | Median Wire Bytes (Full Session) | Median Wall Time (Spawn + PQ KEX + Exec) |
| :--- | ---: | ---: |
| **OpenSSH 10.2p1 (PQ KEX)** | `7,528 B` | `171.5 ms` |
| **Mote PQ TCP `exec` (ML-KEM-768 + X25519)** | **`2,934 B`** | **`46.1 ms`** |
