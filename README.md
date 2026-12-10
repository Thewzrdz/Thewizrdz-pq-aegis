# Thewizrdz-pq-aegis

[![CI](https://github.com/Thewzrdz/Thewizrdz-pq-aegis/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/Thewzrdz/Thewizrdz-pq-aegis/actions/workflows/ci.yml)

[![Go Reference](https://pkg.go.dev/badge/github.com/Thewzrdz/Thewizrdz-pq-aegis.svg)](https://pkg.go.dev/github.com/Thewzrdz/Thewizrdz-pq-aegis)

`aegis` finds cryptography that a quantum computer will break, ranks it by real risk, and plans the migration. It is a command line tool with four subcommands: `check`, `scan`, `score` and `map`.

Run it (needs Go 1.27.5 or newer; on Windows the binary is `aegis.exe`):

```
git clone https://github.com/Thewzrdz/Thewizrdz-pq-aegis.git
cd Thewizrdz-pq-aegis
go build ./cmd/aegis
./aegis check cloudflare.com
```

`./aegis scan .` inventories the cryptography in a folder instead.

## Status

**Pre-release. `aegis check` (released in v0.1.0) and `aegis scan` (released in v0.2.0) work.** `score` and `map` print "not implemented yet" and exit with code 2. `aegis version` and `aegis --help` also work. The tagged releases are v0.1.0 and v0.2.0; there are no prebuilt binaries, so build from source. Not built yet: `score`, `map` and the CVE rule set (milestones below).

Security self-assessment and its evidence: [SECURITY-AUDIT.md](SECURITY-AUDIT.md).

## Milestones

| Version | Milestone | State |
|---|---|---|
| v0.1.0 | `check`: tell whether an endpoint is post-quantum ready | released |
| v0.2.0 | `scan`: build a crypto inventory (CBOM) from a path | released |
| v0.3.0 | `score`: rank findings by harvest-now-decrypt-later risk | not built yet |
| v0.4.0 | `map`: turn ranked findings into a migration plan | not built yet |
| v0.5.0 | CVE rule set: match dependencies against known CVEs | not built yet |

## Build from source

Requires Go 1.27.5 or newer. Go supports only the two newest major releases, so 1.25 and earlier are out of support, and `crypto/tls` can only sign and verify with ML-DSA certificates from Go 1.27, so a build with an older toolchain could never report `PQ-READY`. Go 1.27.5 also carries the standard library security fixes released on 2026-12-08. See [ADR 0001](docs/adr/0001-language.md).

```
git clone https://github.com/Thewzrdz/Thewizrdz-pq-aegis.git
cd Thewizrdz-pq-aegis
go build ./cmd/aegis
./aegis --help
go test ./...
```

On Windows the binary is `aegis.exe`.

## Quick start: `aegis check`

![Terminal recording: aegis check cloudflare.com reports PARTIAL, aegis check www.wikipedia.org reports NOT-READY, and the same check with --fail-on not-ready exits with code 1](docs/demo/aegis-check.gif)

```
aegis check cloudflare.com
aegis check --format json www.google.com
aegis check --fail-on not-ready www.wikipedia.org; echo $?
aegis check bitbucket.org:22
```

Sample output, copied from a run on 2026-12-04 (results for a public host can change):

```
$ aegis check cloudflare.com
Target:   cloudflare.com:443 (TLS)
Verdict:  PARTIAL
Reason:   hybrid key exchange negotiated; the leaf certificate uses classical algorithms (ECDSA P-256, ECDSA-SHA256)
Checked:  2026-12-04T20:56:31Z

Hybrid handshake (offered only X25519MLKEM768): succeeded
  Group: X25519MLKEM768   Version: TLS 1.3   Cipher suite: TLS_AES_128_GCM_SHA256
Classical handshake (offered x25519, secp256r1, secp384r1, secp521r1): succeeded
  Group: x25519   Version: TLS 1.3   Cipher suite: TLS_AES_128_GCM_SHA256

Leaf certificate
  Subject:              CN=cloudflare.com
  Issuer:               CN=WE1,O=Google Trust Services,C=US
  Signature algorithm:  ECDSA-SHA256
  Public key:           ECDSA P-256, 256 bits
  Expires:              2027-02-01
  Chain verified:       yes, for cloudflare.com
  Classification:       classical
```

`aegis check` makes two ordinary TLS handshakes (or, for SSH, reads the server's first key exchange packet) and closes. It does not scan, authenticate or send anything else. Use it only on systems you are authorized to assess.

Port 22, or `--ssh`, selects the SSH check. SSH output lists what the server **offers**, not what a client would negotiate.

### Verdicts

| Verdict | Meaning |
|---|---|
| `PQ-READY` | TLS only: a hybrid key exchange was negotiated, the leaf certificate's key and signature use ML-DSA, and that certificate verified for the host name against the trusted roots and is not expired. A self-signed or expired ML-DSA certificate gives `PARTIAL`. Never produced for SSH, and not seen on any endpoint tried so far. See [ADR 0003](docs/adr/0003-pq-ready-requires-trusted-certificate.md). |
| `PARTIAL` | A hybrid key exchange works (TLS) or is offered (SSH), but the certificate or host keys are classical. This is the usual state today. |
| `NOT-READY` | The hybrid-only TLS handshake failed, or the SSH server offers no hybrid key exchange. |
| `NOT-CHECKED` | The check could not run (timeout, connection refused, DNS failure, not a TLS/SSH service). This is never a pass. |

Flags: `--format table|json` (default table), `--fail-on not-ready|partial|never` (default never), `--timeout` (default 10s, per connection attempt), `--ssh`, `--ca-file FILE` (PEM file of extra trust anchors, used in addition to the system roots, for a private CA; the output says when it was used).

Exit codes: 0 ran and the threshold was not hit; 1 verdict at or worse than `--fail-on`; 2 usage error; 3 the check could not run.

The JSON fields are documented in [docs/check-output.md](docs/check-output.md). Endpoints checked live while building this are recorded in [tests/fixtures/endpoints.md](tests/fixtures/endpoints.md). The recording at the top of this section shows three real runs; how it was made is in [docs/demo/README.md](docs/demo/README.md).

## Known limitations

These problems in `aegis check` were found in a code review and are not fixed yet.

- The hybrid probe offers only X25519MLKEM768. A server that supports only SecP256r1MLKEM768 or SecP384r1MLKEM1024 is reported `NOT-READY` even though it does support a hybrid key exchange.
- The two TLS handshakes look up the name and connect separately. Behind DNS round robin or a load balancer they can reach different servers, and the address that was checked is not shown.
- `PQ-READY` looks at the leaf certificate only. A leaf with an ML-DSA key under an intermediate signed with RSA still counts, and `mixed` does not say which part of the certificate is classical.
- There is no way to cancel a check from a library caller, and `--timeout` applies to each connection attempt. A TLS check makes up to two attempts, so it can take up to about twice `--timeout`; the SSH check makes one.

## Quick start: `aegis scan`

```
aegis scan .
aegis scan --format json -o aegis-scan.json ./src
aegis scan --format cyclonedx -o cbom.json .
aegis scan --fail-on vulnerable /etc/ssl; echo $?
```

`aegis scan <path>` walks a directory (or reads one file) and lists the cryptography it finds: X.509 certificates, certificate requests and keys in PEM or DER files, and crypto API calls and settings in Go, Python, Java and Kotlin, C and C++, JavaScript and TypeScript, shell, Dockerfile and YAML, and nginx, Apache, OpenSSH and OpenSSL config. Every finding is classified `quantum-vulnerable`, `weakened`, `unknown`, `hybrid`, `quantum-resistant` or `post-quantum`. It only reads files. Private key bytes are never written to any output.

Sample output, copied from a run on 2026-12-08 on the test fixtures in `tests/fixtures/scan/testdata/tree` (most rows omitted here):

```
$ aegis scan tests/fixtures/scan/testdata/tree
Root:      tests/fixtures/scan/testdata/tree
Scanned:   16 files
Findings:  53 (quantum-vulnerable 29, weakened 11, unknown 2, hybrid 3, quantum-resistant 7, post-quantum 1)

LOCATION                        CLASSIFICATION      ALGORITHM          PRIMITIVE                 DETAIL
certs/rsa2048.crt.pem:1         quantum-vulnerable  RSA-2048           signature                 certificate CN=aegis-test-rsa2048,O=aegis test fixtures (not real), signature SHA256-RSA, expires 2036-01-01
conf/nginx.conf:6               quantum-vulnerable  ECDH-P-256         key-exchange              nginx-ssl-ecdh-curve: ssl_ecdh_curve X25519MLKEM768:X25519:secp256r1;
conf/nginx.conf:6               quantum-vulnerable  X25519             key-exchange              nginx-ssl-ecdh-curve: ssl_ecdh_curve X25519MLKEM768:X25519:secp256r1;
conf/nginx.conf:6               hybrid              X25519MLKEM768     key-exchange              nginx-ssl-ecdh-curve: ssl_ecdh_curve X25519MLKEM768:X25519:secp256r1;
conf/sshd_config:2              quantum-vulnerable  DH                 key-exchange              sshd-algorithm-list: KexAlgorithms mlkem768x25519-sha256,curve25519-sha256,diffie-hellman-group14-sha1
conf/sshd_config:2              weakened            SHA-1              hash                      sshd-algorithm-list: KexAlgorithms mlkem768x25519-sha256,curve25519-sha256,diffie-hellman-group14-sha1
conf/sshd_config:2              quantum-vulnerable  X25519             key-exchange              sshd-algorithm-list: KexAlgorithms mlkem768x25519-sha256,curve25519-sha256,diffie-hellman-group14-sha1
conf/sshd_config:2              hybrid              X25519MLKEM768     key-exchange              sshd-algorithm-list: KexAlgorithms mlkem768x25519-sha256,curve25519-sha256,diffie-hellman-group14-sha1
src/Crypto.java:9               weakened            3DES               symmetric-cipher          java-cipher: Cipher d = Cipher.getInstance("DESede/CBC/PKCS5Padding");
src/main.go:19                  quantum-vulnerable  RSA-2048           public-key-encryption     go-rsa-generate: k, _ := rsa.GenerateKey(rand.Reader, 2048)
src/main.go:27                  post-quantum        ML-KEM-768         kem                       go-mlkem: _, _ = mlkem.GenerateKey768()
src/main.go:28                  quantum-vulnerable  X25519             key-exchange              go-tls-group: _ = tls.Config{CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519}}
src/main.go:28                  hybrid              X25519MLKEM768     key-exchange              go-tls-group: _ = tls.Config{CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519}}
```

Flags: `--format table|json|cyclonedx` (default table; `cyclonedx` writes a CycloneDX 1.6 CBOM), `--output FILE` or `-o FILE`, `--fail-on vulnerable|weakened|never` (default never), `--max-file-size SIZE` (default 5m), `--rules DIR` (extra detection rules).

Exit codes: 0 scanned and the threshold was not hit; 1 a finding is at or worse than `--fail-on`; 2 usage error; 3 the scan could not run.

**Limits.** `scan` is pattern matching on file contents, not data-flow analysis. It sees that `rsa.GenerateKey` appears on a line, not whether that code runs or what size a variable holds. It does not read compiled binaries, archives or dependency manifests. Expect false positives (a string or comment that looks like an API call, a test file) and misses (code that builds the algorithm name at run time). The classification of AES, SHA-2 and the legacy algorithms is a project judgement, not a NIST statement; each catalog entry names its basis. The full list is in [docs/scan-output.md](docs/scan-output.md).

## Documentation

- [Architecture](docs/architecture.md)
- [`check` output and JSON schema](docs/check-output.md)
- [`scan` output, JSON schema, CBOM mapping and limits](docs/scan-output.md)
- [Detection rules format](rules/README.md)
- [Scoring (stub)](docs/scoring.md)
- [Verified standards](docs/standards-verified.md)
- [Language decision](docs/adr/0001-language.md)
- [`scan` design decisions](docs/adr/0002-scan-design.md)
- [`PQ-READY` requires a trusted certificate](docs/adr/0003-pq-ready-requires-trusted-certificate.md)
- [Example config (draft)](aegis.example.yaml)
- [Security policy](SECURITY.md)

## License

Apache-2.0. See [LICENSE](LICENSE).
