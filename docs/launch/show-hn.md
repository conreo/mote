# Show HN draft

**Show HN: Mote – A Rust remote shell that sends the screen you can see**

[github.com/conreo/mote](https://github.com/conreo/mote)

I wanted to keep a shell open when my laptop switches networks, and still be able to interrupt a noisy build on a slow connection. Mote runs the terminal on the server. It sends changes to the visible screen over UDP and fetches older lines when you scroll back.

Try `mote bench` locally. In the included 2,000-line burst, the raw log is 160,660 bytes. Updating an already-connected 80×24 screen and acknowledging the change costs 354 bytes. That excludes setup and scrollback. A [separate, older loopback test](https://github.com/conreo/mote/blob/main/benchmarks/RESULTS.md) measured 4,734 bytes for the full Mote session, including setup. If you need every byte, use exec or copy the log.

Mote has its own wire protocol. Both ends need it. It can reuse OpenSSH Ed25519 keys, `known_hosts`, `config` and `ssh-agent`. It's early beta, with no independent cryptographic or security audit. Keep SSH running.

I'd love reports of a real terminal workload that renders incorrectly or costs more bandwidth than you expected. Please include the terminal, Mote version, transport and a small reproducible command.

## Six questions worth answering up front

**Why not SSH?** Use SSH for existing hosts, multiple login accounts or a byte-for-byte terminal stream. Mote trades some terminal fidelity for roaming and coalescing. Everyone on a daemon runs as its OS user.

**Why not Mosh?** [Mosh](https://mosh.org/) already handles roaming very well and has predictive local echo. It bootstraps through SSH. Mote runs a separate daemon that also supports TCP fallback on connect, file copy, command execution and scoped delegation. Choose Mosh if it already fits.

**Custom crypto?** The handshake and wire protocol are custom. Mote uses Rust implementations of ML-KEM-768 and X25519 for hybrid key establishment, Ed25519 for authentication and ChaCha20-Poly1305 for transport. Standard primitives leave protocol design and implementation risks. The signatures are classical.

**Why Lean 4?** Small state machines have tricky edge cases. Can a delayed packet undo a roam? Can a close hide the last frame? [37 explicitly audited theorems](lean4-deep-dive.md) address model properties. There is no machine-checked equivalence to the Rust binary.

**Why AI grants?** An operator can let a tool run `uname -s` for five minutes without handing it a long-lived SSH key. Grants embed a disposable private seed. Anyone holding the token can use its capabilities while valid on a trusting daemon. A command prefix permits extra arguments. Keep the scope narrow.

**Audit status?** No independent third-party audit yet. Try it on loopback or a disposable host. Keep an independent way back in. See the [security policy](https://github.com/conreo/mote/blob/main/SECURITY.md) for limits and reporting.

## Other communities

Keep the beta warning, reproduction steps and affiliation in each submission. Choose the part the audience can meaningfully critique.

- **Lobsters** — “When should a roaming terminal ignore a late packet?” Link the [Lean walkthrough](lean4-deep-dive.md) and ask where the model misses operational behavior.
- **Reddit / self-hosting** — “A phone-to-server shell over a tailnet.” Show the [Termux pairing steps](../guides/termux-android.md), link the [demo](../demos/README.md) and explain the one-account limit.
- **Rust communities** — “Building a terminal state synchronizer in Rust.” Link [the synchronizer](../../rust/src/sync.rs) and [benchmark harness](../../benchmarks/bench_vs_ssh.py). Ask for reproducible cases involving Unicode, resizing or packet loss.

Before posting, check the tag and install instructions against fresh downloads. Only announce a tap, AUR package, crates.io release or new CLI flag after it is actually available there.
