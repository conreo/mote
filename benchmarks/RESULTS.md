# Head-to-Head Live Wire Benchmark: Mote vs OpenSSH (`v0.3.0-beta.1`)

Measured end-to-end on real loopback sockets through transparent TCP/UDP byte-counting proxies (`benchmarks/bench_vs_ssh.py`).

- **OpenSSH version:** `OpenSSH_10.2p1, OpenSSL 3.5.9 29 Sep 2026` (default PQ `mlkem768x25519-sha256` KEX)
- **Mote binary:** `mote v0.3.0-beta.1` stripped release (`1,036,832` bytes / 1.01 MB)
- **Workload 1 (Interactive PTY):** 2,000-line build log burst (`160,660` raw bytes)
- **Workload 2 (Binary `exec`):** `1,048,576` B random binary `stdout` + `stderr` + exit code `29` (SHA-256 verified)
- **Workload 3 (Short PQ `exec`):** 5-run median full connect + PQ handshake + `printf ok` + exit

## 1. Interactive PTY — 2,000-Line Burst (`160,660` B raw)

| Transport & Network Profile | Total Live Wire Bytes (incl. handshake) | Savings vs OpenSSH Raw | Wall Time | Dropped Pkts |
| :--- | ---: | ---: | ---: | ---: |
| **OpenSSH (`Compression=no`, LAN)** | `172,224 B` | baseline | `435.3 ms` | 0 |
| **OpenSSH (`-C` zlib, LAN)** | `19,160 B` | `88.9%` | `363.3 ms` | 0 |
| **Mote PQ UDP (0% loss, LAN)** | **`5,009 B`** | **`97.09%`** (`73.9%` vs `-C`) | **`54.7 ms`** | 0 |
| **Mote PQ UDP (5% loss, 150 ms RTT)** | **`5,016 B`** | **`97.09%`** | `598.2 ms` | `0` |
| **Mote PQ UDP (15% loss, 400 ms RTT)** | **`16,479 B`** | **`90.43%`** | `2079.3 ms` | `7` |

## 2. Post-Quantum Binary `exec` — 1 MiB Random Binary + `stderr` + Exit `29`

| Transport | Total Live Wire Bytes | Wire Overhead vs 1 MiB Payload | Wall Time | SHA-256 & Exit `29` |
| :--- | ---: | ---: | ---: | :--- |
| **OpenSSH 10.2p1 (PQ KEX)** | `1,057,512 B` | `+8,936 B` (`0.85%`) | `187.7 ms` | Exact |
| **Mote PQ TCP `exec` (ML-KEM-768 + X25519)** | **`1,054,646 B`** | **`+6,070 B` (`0.58%`)** | **`53.6 ms`** | Exact |

## 3. Short Post-Quantum Command (`printf ok`, 5-Run Median)

| Transport | Median Wire Bytes (Full Session) | Median Wall Time (Spawn + PQ KEX + Exec) |
| :--- | ---: | ---: |
| **OpenSSH 10.2p1 (PQ KEX)** | `7,528 B` | `227.3 ms` |
| **Mote PQ TCP `exec` (ML-KEM-768 + X25519)** | **`2,934 B`** | **`56.6 ms`** |
