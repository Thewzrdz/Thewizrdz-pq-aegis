# Verified standards

Every claim here was checked against the listed source on the date shown. These rows are copied from the "Verified on 2026-12-04" table in [ADR 0001](adr/0001-language.md).

| Claim | Source | Date verified |
|---|---|---|
| X25519MLKEM768 supported and on by default in `crypto/tls`; new `crypto/mlkem` package | Go 1.24 release notes, https://go.dev/doc/go1.24 | 2026-12-04 |
| `ConnectionState.CurveID` exposes the negotiated key exchange; X25519MLKEM768 allowed in FIPS 140-3 mode | Go 1.25 release notes, https://go.dev/doc/go1.25 | 2026-12-04 |
| `KeyExchangeMLKEM768X25519 = "mlkem768x25519-sha256"`, first in the default preference list | `ssh/common.go` in golang/crypto, master branch | 2026-12-04 |
| Current stable Go is 1.27.4; `golang.org/x/crypto` is v0.59.0 (2026-11-11) | go.dev/VERSION and proxy.golang.org | 2026-12-04 |
| `SSLSocket.group()` and `SSLContext.get_groups()` added in Python 3.15 | https://docs.python.org/3.15/library/ssl.html | 2026-12-04 |
| `cryptography` is at 51.0.1 and has ML-DSA key types | PyPI and the cryptography changelog | 2026-12-04 |

## Rule

Every algorithm name, group identifier and version number must be added to this table when it is first hard-coded in the project, with its primary source and the date it was verified.
