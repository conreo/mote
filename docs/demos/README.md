# Mote Live Terminal Demos

All three GIFs are recorded from real loopback `mote` sessions with [Charm VHS](https://github.com/charmbracelet/vhs) and [demo_env.py](demo_env.py).

## 1. Basic Shell & Verified File Copy ([00-hero-overview.tape](00-hero-overview.tape))

![Real terminal session: mote prod interactive shell and mote cp upload](../../assets/mote-demo.gif)

## 2. QR Device Pairing ([01-qr-pairing.tape](01-qr-pairing.tape))

![Real terminal session: mote pair QR code, mote join with visual identicon, and mote prod exec](../../assets/mote-pairing.gif)

## 3. Scoped AI Agent Grant & Audit ([03-ai-grant-guardrail.tape](03-ai-grant-guardrail.tape))

![Real terminal session: scoped MOTE_GRANT allowing uname, blocking id, and mote audit verify](../../assets/mote-grant.gif)

---

## Re-record Locally

From the repository root (requires `vhs`, `ttyd`, `ffmpeg`, and Python 3.9+):

```sh
(cd rust && cargo build --release --locked)
bash docs/demos/record-all.sh
```
