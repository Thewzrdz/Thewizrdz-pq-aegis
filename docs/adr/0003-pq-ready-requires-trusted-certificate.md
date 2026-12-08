# ADR 0003: `PQ-READY` requires a trusted, unexpired certificate

Status: PROPOSED (written with the fixes from the code review of v0.1.0; not yet reviewed)
Date: 2026-12-08

## Context

`aegis check` gave the verdict `PQ-READY` when a hybrid key exchange was negotiated and the leaf certificate's public key and signature were both ML-DSA. It collected `chain_verified` and `expired` for the certificate but did not use them in the verdict. The review reproduced the result: a self-signed ML-DSA certificate, and one that had expired, both produced `PQ-READY` and exit code 0 under `--fail-on partial`. Anyone can make such a certificate in a few lines, so the top verdict could be earned by a server that no browser or client would accept. `PQ-READY` is the one result a pipeline would treat as a pass, so it has to mean that a normal client could complete the connection.

The review also showed that this path was unreachable with Go 1.25: `crypto/tls` has no ML-DSA signature schemes before Go 1.27 (see the update in [ADR 0001](0001-language.md)). With Go 1.27.5 the path can be tested end to end, which is how the rule below was checked.

## Decision

1. `PQ-READY` needs all of: a hybrid group negotiated by the hybrid-only handshake, a leaf certificate classified `post-quantum`, `chain_verified` true for the target host name, and `expired` false.
2. If the first two hold but the certificate is expired or the chain did not verify, the verdict is `PARTIAL`. The reason names the problem, for example "the certificate chain did not verify for this host (x509: certificate signed by unknown authority); not counted as PQ-READY".
3. `expired`, `chain_verified` and `chain_error` stay separate JSON fields with the same meaning as before.
4. For private or internal CAs there is one opt-in: `--ca-file FILE`, a PEM file of trust anchors. The chain is verified against the system roots **plus** the certificates in the file, and counts as verified if it verifies against either. An unreadable file, or a file with no certificate, is a usage error (exit code 2). Use of the flag is visible: the JSON has `tls.ca_file` (the path, omitted when the flag is not used), and the table shows `Chain verified: yes, for HOST (trust: system roots + --ca-file PATH)`.
5. The JSON `schema_version` stays `"1"`. No field is removed or renamed and the set of verdict values is unchanged. `tls.ca_file` is added. The `PQ-READY` rule is stricter, and this is treated as a bug fix: the old result was wrong, not a documented contract that consumers could rely on.

## Alternatives considered

| Option | Why not |
|---|---|
| Add `--allow-untrusted` to skip verification | It would let anyone obtain `PQ-READY` with a self-signed certificate on the command line, or by a pipeline default nobody reads. The verdict would then say nothing. A private CA is the legitimate case, and `--ca-file` covers it while keeping verification on. |
| Keep `PQ-READY` and only add a note when the chain fails | The verdict and the exit code are what automation reads. A note is easy to miss and does not change `--fail-on`. |
| Make an untrusted or expired certificate `NOT-READY` | The key exchange part is ready, and the fault is in the certificate. `PARTIAL` already means "some of it is ready", and the reason says what to fix. |
| Replace the system roots with the `--ca-file` certificates | A private CA would then lose every public site checked in the same pipeline, and the flag would be a trap. Adding to the system roots is the less surprising behaviour. |

## Consequences

- A result that was `PQ-READY` before may be `PARTIAL` now. Only certificates that no client would accept are affected.
- A user with an internal CA must pass `--ca-file`. The output shows that extra trust was used, so a reader can see what the result depends on.
- `PQ-READY` still looks at the leaf only. A leaf with an ML-DSA key under an intermediate signed with RSA still counts. This is a known limitation listed in the README.
- Unchanged: SSH never gives `PQ-READY`.

## What was verified

- `TestMLDSAUntrustedIsNotPQReady`, `TestCheckUntrustedMLDSAIsNotPQReady`, `TestMLDSAPQReadyEndToEnd` and `TestCheckCAFile` run real loopback TLS 1.3 handshakes with X25519MLKEM768 and an ML-DSA-65 leaf from a test ML-DSA CA, generated at test time. They cover: trusted CA is `PQ-READY` with exit code 0; the same server without the CA, a self-signed certificate, and an expired leaf are `PARTIAL`.
- Unit rows in `TestTLSVerdict` cover each combination of `chain_verified` and `expired`.
- `docs/standards-verified.md` records that Go 1.27.5's `crypto/tls` and `crypto/x509` handle ML-DSA-65 end to end.
- Run against the tree before this change (commit dad9707, tests copied in, Go 1.27.5 toolchain with vet off), `TestMLDSAUntrustedIsNotPQReady` and `TestCheckUntrustedMLDSAIsNotPQReady` fail: the self-signed, the expired and the unknown-CA ML-DSA server all got `PQ-READY` and exit code 0.
