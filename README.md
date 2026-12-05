# Thewizrdz-pq-aegis

`aegis` finds cryptography that a quantum computer will break, ranks it by real risk, and plans the migration. It is a command line tool with four subcommands: `check`, `scan`, `score` and `map`.

## Status

**Early release (v0.1.0). Only `aegis check` works.** `scan`, `score` and `map` print "not implemented yet" and exit with code 2. `aegis version` and `aegis --help` also work. The first tagged release is v0.1.0; it has no prebuilt binaries, so build from source.

## Milestones

| Version | Milestone | State |
|---|---|---|
| v0.1.0 | `check`: tell whether an endpoint is post-quantum ready | released |
| v0.2.0 | `scan`: build a crypto inventory (CBOM) from a path | not built yet |
| v0.3.0 | `score`: rank findings by harvest-now-decrypt-later risk | not built yet |
| v0.4.0 | `map`: turn ranked findings into a migration plan | not built yet |
| v0.5.0 | CVE rule set: match dependencies against known CVEs | not built yet |

## Build from source

Requires Go 1.25 or newer.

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
| `PQ-READY` | TLS only: a hybrid key exchange was negotiated and the leaf certificate's key and signature use ML-DSA. Never produced for SSH, and not seen on any endpoint tried so far. |
| `PARTIAL` | A hybrid key exchange works (TLS) or is offered (SSH), but the certificate or host keys are classical. This is the usual state today. |
| `NOT-READY` | The hybrid-only TLS handshake failed, or the SSH server offers no hybrid key exchange. |
| `NOT-CHECKED` | The check could not run (timeout, connection refused, DNS failure, not a TLS/SSH service). This is never a pass. |

Flags: `--format table|json` (default table), `--fail-on not-ready|partial|never` (default never), `--timeout` (default 10s, per connection attempt), `--ssh`.

Exit codes: 0 ran and the threshold was not hit; 1 verdict at or worse than `--fail-on`; 2 usage error; 3 the check could not run.

The JSON fields are documented in [docs/check-output.md](docs/check-output.md). Endpoints checked live while building this are recorded in [tests/fixtures/endpoints.md](tests/fixtures/endpoints.md). The recording at the top of this section shows three real runs; how it was made is in [docs/demo/README.md](docs/demo/README.md).

## Documentation

- [Architecture](docs/architecture.md)
- [`check` output and JSON schema](docs/check-output.md)
- [Scoring (stub)](docs/scoring.md)
- [Verified standards](docs/standards-verified.md)
- [Language decision](docs/adr/0001-language.md)
- [Example config (draft)](aegis.example.yaml)
- [Security policy](SECURITY.md)

## License

Apache-2.0. See [LICENSE](LICENSE).
