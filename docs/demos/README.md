# Mote Live Demos

All recordings below run real `mote v0.6.3-beta.1` binaries against local loopback daemons with temporary keys and automated assertions verifying every step.

## 1. End-to-End Overview: QR Pairing, PQ Connect, File Copy & Benchmark

![Mote end-to-end overview: QR pairing, zero-flag PQ exec, encrypted cp, and 2,000-line burst benchmark](../../assets/mote-demo.gif)

## 2. Single-Use QR Device Pairing & `mote auth list`

![Single-use QR device pairing, enrollment identicon, mote auth list, and PQ connect](../../assets/mote-pairing.gif)

## 3. Roaming Shell Across a Network Switch + 2,000-Line Burst

![A real Mote UDP shell keeps the exact same shell PID across a 2,000-line burst and UDP port migration](../../assets/mote-roaming.gif)

A hidden loopback UDP relay migrates the client's upstream UDP source port after `pid_before` is written and drops all replies to the old port. Watch the shell PID remain identical before and after the switch.

## 4. Scoped Ephemeral AI Grants & Signed Audit Verification

![A 5-minute Mote grant scoped to uname permits uname -sr, blocks id, and verifies the Ed25519 hash-chained audit log](../../assets/mote-grant.gif)

---

## Record All Four Demos Locally

Use a Unix machine with Bash, Python 3.9+, [VHS](https://github.com/charmbracelet/vhs), `ttyd`, FFmpeg, and Chrome or Chromium. From the repository root:

```sh
(cd rust && cargo build --release --locked)
./docs/demos/record-all.sh
```

Recordings are written to `rust/target/demos/` (or set `MOTE_DEMO_OUT`). Each tape runs in its own isolated temporary `$HOME` using [demo_env.py](demo_env.py) for hidden background fixture setup (ephemeral loopback daemon, `~/.ssh/config` `Host prod` alias, and UDP NAT-rebind relay), and fails if its post-run verification assertions do not pass.

| Tape | Output GIF | What it verifies |
| --- | --- | --- |
| [00 · Hero overview](00-hero-overview.tape) | `assets/mote-demo.gif` | `mote pair` QR invite → `mote join` → zero-flag `mote prod` exec & `mote cp` → `mote bench` |
| [01 · QR pairing](01-qr-pairing.tape) | `assets/mote-pairing.gif` | `mote pair` → `mote join` → `mote auth list` → PQ `mote prod` exec |
| [02 · Roaming log flood](02-roaming-log-flood.tape) | `assets/mote-roaming.gif` | Live UDP shell PID identical across 2,000-line burst + UDP port migration + `udp_pty_open` audit event |
| [03 · Grant guardrail](03-ai-grant-guardrail.tape) | `assets/mote-grant.gif` | Scoped 5-min `mote grant` allows `uname -sr`, denies `id` (`exec_denied`), and passes `mote audit verify` |
