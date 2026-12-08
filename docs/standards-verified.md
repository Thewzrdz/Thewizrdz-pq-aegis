# Verified standards

Every claim here was checked against the listed source on the date shown. The first six rows come from the "Verified on 2026-12-04" table in [ADR 0001](adr/0001-language.md); the rest were added when `aegis check` was built.

| Claim | Source | Date verified |
|---|---|---|
| X25519MLKEM768 supported and on by default in `crypto/tls`; new `crypto/mlkem` package | Go 1.24 release notes, https://go.dev/doc/go1.24 | 2026-12-04 |
| `ConnectionState.CurveID` exposes the negotiated key exchange; X25519MLKEM768 allowed in FIPS 140-3 mode | Go 1.25 release notes, https://go.dev/doc/go1.25 | 2026-12-04 |
| `KeyExchangeMLKEM768X25519 = "mlkem768x25519-sha256"`, first in the default preference list | `ssh/common.go` in golang/crypto, master branch | 2026-12-04 |
| Current stable Go is 1.27.4; `golang.org/x/crypto` is v0.59.0 (2026-11-11) | go.dev/VERSION and proxy.golang.org | 2026-12-04 |
| Go release policy: each major release is supported until there are two newer major releases; go1.27.5 was released 2026-12-08 with security fixes to `encoding/json`, `encoding/json/v2`, `mime`, `mime/multipart` and `net/http`; go.dev/VERSION returned go1.27.5. Basis for `go 1.27.5` in `go.mod` | https://go.dev/doc/devel/release and https://go.dev/VERSION?m=text | 2026-12-08 |
| Go 1.27 adds `crypto/mldsa`; `crypto/x509` supports ML-DSA private keys, public keys and signatures; `crypto/tls` supports ML-DSA signatures in TLS 1.3 (new `MLDSA44`, `MLDSA65`, `MLDSA87` `SignatureScheme` values); the `tlsrsakex`, `tls3des` and `tls10server` GODEBUG settings are removed | Go 1.27 release notes, https://go.dev/doc/go1.27 | 2026-12-08 |
| RFC 4251 section 6: algorithm and method names are printable US-ASCII, non-empty, at most 64 characters, and "MUST NOT contain ... comma (","), whitespace, control characters (ASCII codes 32 or less), or the ASCII code 127 (DEL)"; section 5: a name-list element has non-zero length and no comma. Enforced by `validAlgName` in `src/check/ssh.go`. The at-sign rules are not enforced | RFC 4251, https://www.rfc-editor.org/rfc/rfc4251.txt | 2026-12-08 |
| RFC 4253 section 4.2: the identification string is `SSH-protoversion-softwareversion SP comments CR LF`, protoversion MUST be "2.0", at most 255 characters including CR LF, the null character MUST NOT be sent, protoversion and softwareversion are printable US-ASCII without whitespace or the minus sign, and other lines may precede it and MUST NOT begin with "SSH-". Section 5.1: a server in compatibility mode identifies as "1.99" and clients MUST treat it as 2.0. Enforced by `ReadBanner`. Real servers send a minus sign inside softwareversion (for example `Cisco-1.25`), so that is accepted | RFC 4253, https://www.rfc-editor.org/rfc/rfc4253.txt | 2026-12-08 |
| Go's `crypto/tls` client completes a TLS 1.3 handshake with an ML-DSA-65 leaf certificate (X25519MLKEM768 negotiated), and `crypto/x509` verifies its chain to an ML-DSA-65 CA. Shown by running `TestMLDSAPQReadyEndToEnd` (src/check) and `TestCheckCAFile` (cmd/aegis/internal/cli) on go1.27.5 against loopback servers whose keys are generated at test time | Test run, not a document | 2026-12-08 |
| `SSLSocket.group()` and `SSLContext.get_groups()` added in Python 3.15 | https://docs.python.org/3.15/library/ssl.html | 2026-12-04 |
| `cryptography` is at 51.0.1 and has ML-DSA key types | PyPI and the cryptography changelog | 2026-12-04 |
| TLS group `X25519MLKEM768` = 4588 (0x11EC), recommended "Y"; `SecP256r1MLKEM768` = 4587; `SecP384r1MLKEM1024` = 4589. Hard-coded in `src/check/tls.go` | IANA TLS Supported Groups registry (CSV export), https://www.iana.org/assignments/tls-parameters/tls-parameters-8.csv | 2026-12-04 |
| X25519MLKEM768, SecP256r1MLKEM768 and SecP384r1MLKEM1024 are the hybrid ML-KEM groups for TLS 1.3 (the IANA entries cite RFC 10024) | RFC 10024, https://www.rfc-editor.org/rfc/rfc10024.txt | 2026-12-04 |
| Classical TLS groups `secp256r1` = 23, `secp384r1` = 24, `secp521r1` = 25, `x25519` = 29 | IANA TLS Supported Groups registry (same CSV as above) | 2026-12-04 |
| SSH hybrid key exchange `mlkem768x25519-sha256`, `mlkem768nistp256-sha256`, `mlkem1024nistp384-sha384` | RFC 10042, https://www.rfc-editor.org/rfc/rfc10042.txt | 2026-12-04 |
| SSH hybrid key exchange `sntrup761x25519-sha512`; the earlier name `sntrup761x25519-sha512@openssh.com` is an alias that should also be announced and accepted | RFC 9941 (text around "Some earlier implementations may implement this protocol only through the name sntrup761x25519-sha512@openssh.com"), https://www.rfc-editor.org/rfc/rfc9941.txt | 2026-12-04 |
| OpenSSH uses `mlkem768x25519-sha256` by default for key agreement; `sntrup761x25519-sha512@openssh.com` was added as a hybrid method in earlier releases | OpenSSH release notes, https://www.openssh.com/releasenotes.html | 2026-12-04 |
| SSH_MSG_KEXINIT is message number 20; layout is a 16-byte cookie, ten name-lists, a boolean, a uint32; unencrypted binary packet; receivers must handle packets up to 35000 bytes | RFC 4253 sections 6 and 7.1, https://www.rfc-editor.org/rfc/rfc4253.txt | 2026-12-04 |
| SSH host key names `ssh-rsa`, `ssh-dss` | RFC 4253 section 6.6 | 2026-12-04 |
| SSH host key names `ecdsa-sha2-nistp256` (and the `ecdsa-sha2-` family) | RFC 5656, https://www.rfc-editor.org/rfc/rfc5656.txt | 2026-12-04 |
| SSH host key names `rsa-sha2-256`, `rsa-sha2-512` | RFC 8332, https://www.rfc-editor.org/rfc/rfc8332.txt | 2026-12-04 |
| SSH host key names `ssh-ed25519`, `ssh-ed448` | RFC 8709, https://www.rfc-editor.org/rfc/rfc8709.txt | 2026-12-04 |
| SSH host key names with the `x509v3-` prefix (`x509v3-ssh-dss`, `x509v3-ssh-rsa`, ...) | RFC 6187, https://www.rfc-editor.org/rfc/rfc6187.txt (table of contents) | 2026-12-04 |
| OpenSSH security-key host key names `sk-ecdsa-sha2-nistp256@openssh.com`, `sk-ssh-ed25519@openssh.com` and their `-cert-v01@openssh.com` forms | OpenSSH PROTOCOL.u2f, https://raw.githubusercontent.com/openssh/openssh-portable/master/PROTOCOL.u2f | 2026-12-04 |
| ML-DSA signature OIDs: `id-ml-dsa-44` = 2.16.840.1.101.3.4.3.17, `id-ml-dsa-65` = 2.16.840.1.101.3.4.3.18, `id-ml-dsa-87` = 2.16.840.1.101.3.4.3.19; parameters absent. Hard-coded in `src/check/tls.go` as the only OIDs counted as post-quantum | RFC 9881 section 2, https://www.rfc-editor.org/rfc/rfc9881.html (cites the NIST CSOR registration) | 2026-12-04 |
| ML-DSA is NIST FIPS 204, status Final | https://csrc.nist.gov/pubs/fips/204/final | 2026-12-04 |
| Names reserved for tests: names under `.invalid` can be assumed to return NXDOMAIN and applications may treat them as special | RFC 6761 section 6.4, https://www.rfc-editor.org/rfc/rfc6761.txt | 2026-12-04 |
| CycloneDX 1.6 schema: `component.type` includes `cryptographic-asset`; `cryptoProperties.assetType` is one of `algorithm`, `certificate`, `protocol`, `related-crypto-material`; `algorithmProperties.primitive` enum (drbg, mac, block-cipher, stream-cipher, signature, hash, pke, xof, kdf, key-agree, kem, ae, combiner, other, unknown); `nistQuantumSecurityLevel` is an integer 0 to 6 where 0 means no category is met; `evidence.occurrences` needs `location`. Used by `src/scan/cyclonedx.go` and checked by the tests against the vendored schema | https://raw.githubusercontent.com/CycloneDX/specification/master/schema/bom-1.6.schema.json (saved as `tests/fixtures/cyclonedx/bom-1.6.schema.json`) | 2026-12-08 |
| RSA, ECDSA and EdDSA signatures and finite-field and elliptic-curve Diffie-Hellman key establishment are quantum-vulnerable: for security strength below 128 bits, deprecated after 2030 and disallowed after 2035; for 128 bits or more, disallowed after 2035 | NIST IR 8547, https://csrc.nist.gov/pubs/ir/8547/final (tables 2 to 4 read; this is the basis for `quantum-vulnerable` in `rules/algorithms.json`) | 2026-12-08 |
| ML-KEM is NIST FIPS 203 and SLH-DSA is NIST FIPS 205, status Final; both are listed as post-quantum in NIST IR 8547 | https://csrc.nist.gov/pubs/fips/203/final and https://csrc.nist.gov/pubs/fips/205/final | 2026-12-08 |

## Rule

Every algorithm name, group identifier and version number must be added to this table when it is first hard-coded in the project, with its primary source and the date it was verified.

## Not verified

These are used in the code or the docs but I did not confirm them against a primary source, so they are not in the table above.

- The names `ssh-rsa-cert-v01@openssh.com`, `ecdsa-sha2-nistp256-cert-v01@openssh.com` and `ssh-ed25519-cert-v01@openssh.com` (OpenSSH certificate host keys). The code labels any name ending in `-cert-v01@openssh.com` as the classical type it wraps. The OpenSSH PROTOCOL.certkeys file could not be fetched (the raw GitHub URL returned 404). Only the `sk-` certificate names are covered by PROTOCOL.u2f above.
- Any post-quantum SSH host key algorithm name. None is hard-coded; no SSH result is ever PQ-READY.
- SLH-DSA (FIPS 205) certificate OIDs and ML-DSA composite/hybrid certificate OIDs. They are not in the code's post-quantum set, so a certificate using them is reported as `unknown` with its OID and cannot give PQ-READY.
- The `weakened` and `quantum-resistant` classifications in `rules/algorithms.json` for AES-128, AES-192, AES-256, SHA-1, SHA-2, MD5, DES, 3DES, RC4 and ChaCha20-Poly1305. They are project judgements (legacy status and the generic Grover bound), not statements checked against a NIST publication. Each entry says so in its `basis`.
- DSA as quantum-vulnerable. It follows from DSA relying on the discrete logarithm problem; DSA is not in the NIST IR 8547 tables as read for this project.
- X25519 and X448 as quantum-vulnerable. They are elliptic-curve Diffie-Hellman, which the tables cover; the two names themselves were not found in the tables.
- The ML-KEM parameter-set names (512, 768, 1024) and Go's `crypto/mlkem` function names `GenerateKey768` and `GenerateKey1024` used by the Go rule. Taken from the Go 1.24 release notes' mention of the package and from FIPS 203 naming; the function names were not fetched from pkg.go.dev.
- Every regular expression in `rules/code.json` and `rules/config.json` was written from knowledge of the APIs, not checked against the libraries' documentation. Each has a sample line in `src/scan/rules_test.go` that proves it matches that sample, not that it covers the API.
- The NIST security categories 2, 3 and 5 for ML-DSA-44, -65 and -87, which `nistQuantumSecurityLevel` uses in the CBOM (`mldsaQuantumLevel` in `src/scan/cyclonedx.go`). The category numbers come from memory of FIPS 204; the page was not re-read for this. IR 8547 as read gave 128, 192 and 256 bits.
