# Watch Mote change networks

![A real Mote session keeps the same shell PID when the UDP source port changes](../../assets/mote-roaming.gif)

The relay switches UDP source ports after the shell prints 2,000 lines. Watch the shell PID before and after the switch. The final `mote bench` runs a **separate**, repeatable build-log workload. Its byte counts describe that workload alone.

[Watch QR pairing](../../assets/mote-pairing.gif) · [Watch a grant deny a command](../../assets/mote-grant.gif)

## Record all three scenes

Use a Unix machine with Bash, Python 3.9+, [VHS](https://github.com/charmbracelet/vhs), ttyd, FFmpeg, Chrome or Chromium, and the usual `seq`, `tee` and `uname` utilities. From the repository root, run

```sh
(cd rust && cargo build --release --locked)
./docs/demos/record-all.sh
```

Find the GIFs in `rust/target/demos/` or set `MOTE_DEMO_OUT`. The runner prefers the checkout's release binary and checks for `mote help auth`. Each tape runs [loopback.py](loopback.py) against a real daemon on ephemeral `127.0.0.1` ports. The harness uses an isolated home, temporary keys and an empty client configuration. It writes a completion marker only after the scenario succeeds. A recording without its marker fails the run.

| Tape | What to watch |
| --- | --- |
| [01 · QR pairing](01-qr-pairing.tape) | Pair and join consume a fresh invitation. The authorized key appears in `mote auth list` and the client runs `uname -s`. Automatic approval is for this disposable loopback demo only. |
| [02 · Roaming log flood](02-roaming-log-flood.tape) | A UDP relay changes its upstream source port, drops the old return path and checks for a reply on the new port. The harness also checks the daemon’s UDP event and the two PID files. This simulates NAT rebinding on one machine. |
| [03 · Grant guardrail](03-ai-grant-guardrail.tape) | A 60-second grant permits `uname -s` and denies `id`. The CLI may show EOF or a reset on denial. Look for `exec_denied` in the real log and the result of `mote audit verify`. The bearer value stays out of the recording. |

To see the pairing or grant flow without VHS, put the source-built `mote` on `PATH` and run `python3 docs/demos/loopback.py pair` or `python3 docs/demos/loopback.py grant`. Never record production credentials, live invitations or private session output.
