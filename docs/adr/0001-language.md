# ADR 0001: Language and stack for the public repo

Status: ACCEPTED (approved by Sebastian, 2026-12-04)
Date: 2026-12-04

## Decision

Write the public repo (`check`, `scan`, `score`, `map`) in **Go**, minimum Go 1.25, built with the current stable toolchain (1.27.x today).

Leave the private repo's language open. Decide it in its own ADR at Milestone 5.

## Why Go

| Criterion from the handoff | Go | Python |
|---|---|---|
| TLS with post-quantum groups | `crypto/tls` in the standard library supports X25519MLKEM768 since Go 1.24 and reports the negotiated group through `ConnectionState.CurveID` since Go 1.25. The behaviour is compiled into our binary, so it is the same on every user's machine. | The `ssl` module only gained `SSLSocket.group()` and `SSLContext.get_groups()` in Python 3.15 (released 2026-10-09). Hybrid support depends on whichever OpenSSL the user's Python was linked against, so results vary by machine. |
| X.509 | `crypto/x509` in the standard library. | `cryptography` (51.0.1 today) is strong and already has ML-DSA key types. |
| SSH | `golang.org/x/crypto/ssh` lists `mlkem768x25519-sha256` as a supported key exchange. `check` only needs to read the server's offered algorithm lists, which is a small amount of code either way. | `paramiko` or a raw socket read. Comparable. |
| Install | One static binary per platform from GitHub Releases, or `go install`. No runtime, no dependency conflicts. | `pipx install`. Easy, but needs a recent Python, and a recent OpenSSL behind it, for `check` to work at all. |
| Fit with the private agent layers | Weaker. Agent SDKs are best in Python. | Stronger. |
| Delivery speed with worker sub-agents | Good. Workers write Go well, and the compiler catches a class of errors before review. | Slightly faster to write. |

The deciding point is `check`. Its whole job is to report what a server negotiates. In Go the handshake code ships inside the tool. In Python the answer depends on the user's Python and OpenSSL versions, and a user on Python 3.12 could not run the hybrid test at all. A readiness checker that gives different answers on different laptops is not something to sell to a contractor facing an assessor.

Fit with the agent layers is Go's one real weakness, and it does not bind us. The handoff says each stage reads the previous stage's output file, and the one-language rule applies to the public repo only. The private repo can call the `aegis` binary and read its JSON, in any language.

Rust was not evaluated in depth. It would meet the single-binary goal, but I expect slower delivery from workers and see no advantage here that Go lacks. That is a judgement, not a measured result.

## Consequences

- CI builds and tests on Linux and Windows. Releases ship binaries for Linux, macOS and Windows.
- Dependencies stay small: standard library for TLS and X.509, `golang.org/x/crypto` for SSH, one YAML parser, one CLI library. Each addition needs a reason in the pull request.
- Detection and classification rules live in `rules/` as data files, as the handoff requires, so they can be edited without knowing Go.
- `crypto/tls` can only offer the groups it implements. If we later need to probe groups Go does not ship, we will have to hand-build a ClientHello. Not needed for Milestone 1, which requires X25519MLKEM768 only.
- Go is not installed on the build machine yet. Installing it is free and is the first step after approval.

## What was verified, and what was not

Verified on 2026-12-04:

| Claim | Source |
|---|---|
| X25519MLKEM768 supported and on by default in `crypto/tls`; new `crypto/mlkem` package | Go 1.24 release notes, https://go.dev/doc/go1.24 |
| `ConnectionState.CurveID` exposes the negotiated key exchange; X25519MLKEM768 allowed in FIPS 140-3 mode | Go 1.25 release notes, https://go.dev/doc/go1.25 |
| `KeyExchangeMLKEM768X25519 = "mlkem768x25519-sha256"`, first in the default preference list | `ssh/common.go` in golang/crypto, master branch |
| Current stable Go is 1.27.4; `golang.org/x/crypto` is v0.59.0 (2026-11-11) | go.dev/VERSION and proxy.golang.org |
| `SSLSocket.group()` and `SSLContext.get_groups()` added in Python 3.15 | https://docs.python.org/3.15/library/ssl.html |
| `cryptography` is at 51.0.1 and has ML-DSA key types | PyPI and the cryptography changelog |

Not verified:

- Which OpenSSL version the python.org installers bundle on Windows and macOS. The argument above holds either way, since the result still varies by installation.
- Whether `SSLContext.set_groups()` exists in Python 3.15. I confirmed `get_groups()` and `group()` only.
- Whether `golang.org/x/crypto/ssh` implements `sntrup761x25519-sha512`. It does not matter for `check`, which reads the server's offer rather than completing that exchange.
- The FIPS 140-3 validation status of the Go cryptographic module. Relevant to the FIPS warning in `map`, not to this decision. To be checked against the NIST CMVP list at Milestone 4.
- Whether an existing Go CycloneDX library covers the CBOM fields we need. To be checked at Milestone 2. Writing the JSON directly against the schema is the fallback.

## Sign-off

- [x] Approved by Sebastian, 2026-12-04

Update 2026-12-04: Go 1.27.4 is installed on the build machine.

Update 2026-12-08: the minimum is now Go 1.27.5 (`go 1.27.5` in `go.mod`), found in a code review of the v0.1.0 tree. The decision above stands; only the floor moved, for three reasons that were checked today.

- Support window. The Go release policy says "Each major Go release is supported until there are two newer major releases" (https://go.dev/doc/devel/release). On 2026-12-08 the supported lines are 1.27 and 1.26, so the earlier floor of 1.25 was out of support. go1.27.5 was released on 2026-12-08 with security fixes to `encoding/json`, `encoding/json/v2`, `mime`, `mime/multipart` and `net/http`, and `https://go.dev/VERSION?m=text` returned go1.27.5. This tool encodes JSON.
- Function. Go 1.27 added ML-DSA signatures to `crypto/tls` in TLS 1.3 (`MLDSA44`, `MLDSA65`, `MLDSA87` signature schemes) and added `crypto/mldsa` (https://go.dev/doc/go1.27). Before that, a Go client does not offer ML-DSA signature schemes, so `aegis check` built with an older toolchain cannot complete a handshake with an ML-DSA server and could never report `PQ-READY`. The end-to-end test in `src/check` needs 1.27 for the same reason.
- Vulnerabilities. `govulncheck` v1.10.0 on 2026-12-08: a build with go1.27.0 reports 2 reachable standard library vulnerabilities (GO-2026-6809, fixed in crypto/x509 go1.27.3, and GO-2026-6607, fixed in crypto/tls go1.27.2); a build with go1.27.5 reports none. The vulnerability database was last modified on 2026-12-04, before go1.27.5, so the encoding/json fixes in 1.27.5 are not yet reflected in that result. CI now runs `govulncheck` and `staticcheck` on every change so the floor cannot drift again.
