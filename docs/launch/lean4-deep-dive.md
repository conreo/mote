# Can a late packet steal back a roaming shell?

*Technical post draft · Lean 4.35.0 · [Protocol model](../../proofs/MoteProtocol.lean)*

Your laptop changes networks. The server sees authenticated packet 42 from the new address, then packet 41 arrives over the old route. Packet 41 may be genuine and new to the receiver. Should the server send its next screen update to the old address?

Mote separates two decisions. A replay window decides whether to process the packet. A separate high-water mark decides where to send replies. A previously unseen packet can pass the first check and fail the second. That distinction makes a good first theorem.

## One rule, two properties

In `RoamState.onValidatedPacket` the model changes the peer tag only if the incoming packet number is **strictly greater** than the highest valid one. Given the sequence above, 42 advances the threshold. Then 41 leaves both fields alone. So does a second 42.

- `roaming_no_rollback` says every packet at or below the threshold leaves the modeled state unchanged, for any proposed peer.
- `roaming_monotone_threshold` says the threshold never decreases.

The argument starts **after validation**. The model takes a natural number. The [Rust session](../../rust/src/session.rs) compares an epoch and a packet number as a combined ordering. The [daemon](../../rust/src/daemon.rs) updates the socket address on a `Roamed` event. Connecting those steps to the model requires code review and tests. The [loopback demo](../demos/README.md) checks one actual port change with the same shell PID.

## Two boundary cases that matter to users

**The last screen.** Suppose the remote shell exits at screen generation 18 and the close arrives while you are viewing 17. `close_never_loses_final_output` states that immediate close requires the viewport to have reached the final generation. Otherwise the model can wait. `pending_close_completes_at_final_gen` says an advance to at least 18 then closes with the saved exit code. Neither result promises eventual network delivery.

**The last key.** `auth_reload_fail_closed` starts with a nonempty authorization set. A parse failure or an empty replacement keeps the old counts. This matters when removing access. Deleting the last key on disk and sending SIGHUP leaves the previous credentials active if there is no CA. Stop the daemon or provision a replacement and verify the reload. The theorem talks about counts, leaving file locking, ownership and rename behavior to [Rust integration tests](../../rust/tests/v06_pairing_grant_tests.rs).

## The other 32 audited statements

Together with the five above, these are the names in the file's `#print axioms` section. Each group describes the modeled checks and their assumptions.

| Area | Property and theorem names |
| --- | --- |
| Replay window | Packet zero is rejected, the predicate agrees with acceptance, and the resulting window rejects the accepted number. Starting well formed, the window remains well formed and its maximum cannot fall. `replay_rejects_zero`, `replay_accept_iff`, `replay_no_double_accept`, `replay_preserves_wf_and_monotone` |
| Sender counter | A successful step increases the counter. A counter at or beyond the 64-bit maximum refuses another step. `nonce_strictly_increasing`, `nonce_exhaustion_fails_closed` |
| Input and ACKs | A successful commit preserves a contiguous input prefix. ACKs preserve `acked ≤ transmitted ≤ next` from a sound state. An ACK beyond the transmitted frontier leaves the acknowledged sequence unchanged. `input_commit_preserves_contiguous`, `ack_soundness_preserved`, `unsent_ack_rejected` |
| Screen updates | A newer message constructed with the client's base generation and the server's grid yields that grid. A stale target is ignored. `state_sync_convergence`, `state_sync_stale_noop` |
| Reassembly and encoding | A valid retry for the same transfer retains earlier chunks. A newer transfer starts with only its own first received index. Mathematical signed integers round-trip through the ZigZag functions. `assembler_retry_preserves_chunks`, `assembler_newer_transfer_isolates`, `zigzag_roundtrip` |
| Key epochs | An authenticated packet numbered at least two retires the previous receive epoch, including on an epoch advance. Once retired, older epochs are rejected. `rekey_retires_prev_on_pkt_ge_2_current`, `rekey_retires_prev_on_pkt_ge_2_advance`, `rekey_no_rollback_when_retired` |
| Handshake admission | Confirmation fails at the provisional deadline or certificate expiry. A mismatched expected server identity fails the modeled second hello. `provisional_rejects_after_ttl`, `provisional_rejects_expired_cert`, `ch2_rejects_mismatched_server` |
| Channels, trust and routing | The channel must be open and authorized. A host or port revocation takes precedence over a positive match. Updating one connection ID leaves a different ID alone. `channel_data_requires_open_and_cap`, `known_hosts_revocation_overrides_positive`, `daemon_cid_isolation` |
| File transfer | Receipts compare equal digests. Accepted path components exclude empty strings, `.` and `..`. The model assumes the components have already been split. `cp_digest_integrity`, `archive_path_safe_no_traversal` |
| Resource bounds | A limiter starting within its cap stays within it. A successful bounded decompression result fits the supplied size limit. `rate_limiter_never_exceeds_cap`, `decompression_respects_hard_limit` |
| Human control | Human ownership blocks an agent write even when the write capability is present. `handoff_blocks_agent_when_human_owns` |
| Hardware keys | Hardware acceptance needs the matching suite, key, application and any required presence or verification flags. The software and hardware suites reject each other's authorization paths. `sk_ed25519_requires_user_presence_and_app_binding`, `sk_ed25519_no_cross_suite_confusion` |
| Enrollment and grants | Successful pairing requires an unused, unexpired token, attempts remaining, a token match and proof of possession. The next attempt fails. Grant acceptance requires a nonzero requested mask contained in the granted bits and time in `[validAfter, validBefore)`. `pairing_token_single_use_and_ttl`, `grant_ephemeral_cert_bounded_and_scoped` |

## Read the assumptions as carefully as the names

In `state_sync_convergence` the message already contains the server grid and its base is fixed to the client generation. The premise `full = true ∨ cli.gen = cli.gen` is always satisfied. The statement checks the abstract update rule. Correct byte encoding, decompression and terminal rendering still need independent tests. Similarly, `cp_digest_integrity` compares two abstract numbers. It takes the computed digests as inputs.

## Reproduce the audit

From the repository root with Lean 4.35.0 installed, run

```sh
cd proofs
lean --version
lean MoteProtocol.lean
```

There are 39 theorem declarations, including two initialization helpers, and **37 explicit axiom reports**. The 37 list only subsets of `propext`, `Classical.choice` and `Quot.sound`, with zero `sorryAx`. The two helpers, `replay_empty_wf` and `input_init_contiguous`, are outside the explicit report list.

These are machine-checked results about the Lean model (E1). The link to the hand-written Rust implementation is reviewed and tested empirically (E4). The model supplies no end-to-end verification of the Rust implementation, cryptographic libraries, OS or deployment. Mote remains early beta without an independent third-party security or cryptographic audit.
