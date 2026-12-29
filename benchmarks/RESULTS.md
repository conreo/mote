# Head-to-Head Live Wire Benchmark: Mote vs OpenSSH

Measured end-to-end on real loopback sockets through transparent TCP/UDP byte-counting proxies (`benchmarks/bench_vs_ssh.py`).

- **OpenSSH version:** `OpenSSH_10.2p1, OpenSSL 3.5.9 29 Sep 2026` (default PQ `mlkem768x25519-sha256` KEX)
- **Mote binary:** `mote` stripped release (`843,704` bytes)
- **Workload 1 (Interactive PTY):** 2,000-line build log burst (`160,660` raw bytes)
- **Workload 2 (Binary `exec`):** `1,048,576` B random binary `stdout` + `stderr` + exit code `29` (SHA-256 verified)
- **Workload 3 (Short PQ `exec`):** 5-run median full connect + PQ handshake + `printf ok` + exit

## 1. Interactive PTY — 2,000-Line Burst (`160,660` B raw)

| Transport & Network Profile | Total Live Wire Bytes (incl. handshake) | Savings vs OpenSSH Raw | Wall Time | Dropped Pkts |
| :--- | ---: | ---: | ---: | ---: |
| **OpenSSH (`Compression=no`, LAN)** | `172,012 B` | baseline | `184.9 ms` | 0 |
| **OpenSSH (`-C` zlib, LAN)** | `17,612 B` | `89.8%` | `175.3 ms` | 0 |
| **Mote PQ UDP (0% loss, LAN)** | **`4,707 B`** | **`97.26%`** (`73.3%` vs `-C`) | `14.3 ms` | 0 |
| **Mote PQ UDP (5% loss, 150 ms RTT)** | **`4,708 B`** | **`97.26%`** | `583.3 ms` | `0` |
| **Mote PQ UDP (15% loss, 400 ms RTT)** | **`9,612 B`** | **`94.41%`** | `1427.9 ms` | `6` |

## 2. Post-Quantum Binary `exec` — 1 MiB Random Binary + `stderr` + Exit `29`

| Transport | Total Live Wire Bytes | Wire Overhead vs 1 MiB Payload | Wall Time | SHA-256 & Exit `29` |
| :--- | ---: | ---: | ---: | :--- |
| **OpenSSH 10.2p1 (PQ KEX)** | `1,057,548 B` | `+8,972 B` (`0.86%`) | `143.5 ms` | Exact |
| **Mote PQ TCP `exec` (ML-KEM-768 + X25519)** | **`1,098,669 B`** | `+50,093 B` (`4.78%`) | **`73.6 ms`** | Exact |

## 3. Short Post-Quantum Command (`printf ok`, 5-Run Median)

| Transport | Median Wire Bytes (Full Session) | Median Wall Time (Spawn + PQ KEX + Exec) |
| :--- | ---: | ---: |
| **OpenSSH 10.2p1 (PQ KEX)** | `7,528 B` | `169.4 ms` |
| **Mote PQ TCP `exec` (ML-KEM-768 + X25519)** | **`2,889 B`** | **`45.5 ms`** |
