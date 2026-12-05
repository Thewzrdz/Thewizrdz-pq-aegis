# Live-verified endpoints

Observed with `aegis check` built from this branch, on **2026-12-04**. Each row is one real run. Nothing here is filled in from memory.

**Results can change over time.** Servers get reconfigured, load balancers route to differently configured backends, and TLS libraries are upgraded. A row here is a record of what one run saw on one day, not a statement about the host now. Do not use this file as a test oracle; offline tests use loopback fixtures instead.

## TLS

The verdict, groups and versions are copied from the tool's JSON output. "Hybrid group" is the group negotiated when the client offered only X25519MLKEM768. "Classical group" is what was negotiated when it offered x25519, secp256r1, secp384r1 and secp521r1.

| Endpoint | Date | Verdict | Hybrid group | Classical group | TLS version (hybrid / classical) | Leaf key |
|---|---|---|---|---|---|---|
| cloudflare.com:443 | 2026-12-04 | PARTIAL | X25519MLKEM768 | x25519 | TLS 1.3 / TLS 1.3 | ECDSA P-256 |
| www.google.com:443 | 2026-12-04 | PARTIAL | X25519MLKEM768 | x25519 | TLS 1.3 / TLS 1.3 | ECDSA P-256 |
| pq.cloudflareresearch.com:443 | 2026-12-04 | PARTIAL | X25519MLKEM768 | x25519 | TLS 1.3 / TLS 1.3 | ECDSA P-256 |
| www.amazon.com:443 | 2026-12-04 | PARTIAL | X25519MLKEM768 | x25519 | TLS 1.3 / TLS 1.3 | RSA |
| www.microsoft.com:443 | 2026-12-04 | PARTIAL | X25519MLKEM768 | x25519 | TLS 1.3 / TLS 1.3 | RSA |
| www.wikipedia.org:443 | 2026-12-04 | NOT-READY | handshake failed (`remote error: tls: handshake failure`) | x25519 | n/a / TLS 1.3 | ECDSA P-256 |
| tls-v1-2.badssl.com:1012 | 2026-12-04 | NOT-READY | handshake failed (`remote error: tls: handshake failure`) | secp256r1 | n/a / TLS 1.2 | RSA |
| www.badssl.com:443 | 2026-12-04 | NOT-READY | handshake failed (`remote error: tls: handshake failure`) | secp256r1 | n/a / TLS 1.2 | RSA |

Five endpoints negotiated the hybrid group and three did not, so both counts the milestone asked for (at least three each) were met. No endpoint reached PQ-READY: every leaf certificate was classical, which is what PARTIAL means. In all eight runs the certificate chain verified for the host name.

## SSH

SSH rows list what the server **offers** in its key exchange init packet. They say nothing about what a given client would negotiate.

| Endpoint | Date | Verdict | Hybrid key exchange offered | Host key algorithms offered |
|---|---|---|---|---|
| bitbucket.org:22 | 2026-12-04 | PARTIAL | mlkem768x25519-sha256 | ssh-ed25519, ecdsa-sha2-nistp256, rsa-sha2-256, rsa-sha2-512, ssh-rsa |

Two more SSH servers were read once each with a plain TCP client to record the replay fixtures in `tests/fixtures/ssh/` (not with `aegis check`, so there is no verdict from the tool for them). What they offered, decoded from the saved bytes with a throwaway script:

| Endpoint | Date | Hybrid key exchange offered |
|---|---|---|
| github.com:22 | 2026-12-04 | mlkem768x25519-sha256, sntrup761x25519-sha512, sntrup761x25519-sha512@openssh.com |
| gitlab.com:22 | 2026-12-04 | mlkem768x25519-sha256 |

All three SSH hosts offered a hybrid method. A recorded SSH server without one was not found, so the non-hybrid SSH test fixture is derived from the github.com recording and is labelled as such in `tests/fixtures/ssh/README.md`.

## Hosts contacted while building this

Public hosts only, each for ordinary single connections, no scanning. Total 11 hosts, at most 2 runs each.

| Host | Contacts |
|---|---|
| cloudflare.com:443 | 2 (one JSON survey run, one table run) |
| www.google.com:443 | 2 (one JSON survey run, one JSON demo run) |
| www.wikipedia.org:443 | 2 (survey, `--fail-on not-ready` demo) |
| pq.cloudflareresearch.com:443 | 1 |
| www.amazon.com:443 | 1 |
| www.microsoft.com:443 | 1 |
| tls-v1-2.badssl.com:1012 | 1 |
| www.badssl.com:443 | 1 |
| github.com:22 | 2 (the first raw capture was not saved because of a path mistake in my capture script, so it was repeated) |
| gitlab.com:22 | 2 (same reason) |
| bitbucket.org:22 | 2 (one raw capture, one `aegis check` run) |
