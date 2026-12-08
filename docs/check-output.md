# `aegis check` output

Later pipeline stages read the JSON form of this output, so the field names are a contract. The current `schema_version` is `"1"`. A change that removes or renames a field, or changes its meaning, bumps the version. Adding fields does not.

```
aegis check [--format table|json] [--fail-on not-ready|partial|never] [--timeout 10s] [--ssh] [--ca-file FILE] <host[:port]>
```

Targets: `host`, `host:port`, `[ipv6]:port`, `[ipv6]`. The default port is 443 (22 with `--ssh`). Port 22 selects the SSH check automatically; `--ssh` forces it for any port. Flags may come before or after the target.

`--ca-file FILE` names a PEM file of trust anchors. When given, the TLS leaf certificate chain is verified against the system roots **plus** the certificates in that file: it counts as verified if it verifies against either. It is for private or internal CAs. If the file cannot be read or holds no PEM certificate, the command exits with code 2. There is deliberately no flag that skips verification: a `PQ-READY` that anyone could earn with a self-signed certificate would mean nothing (see [ADR 0003](adr/0003-pq-ready-requires-trusted-certificate.md)). The flag has no effect on SSH checks.

Text that comes from the server (certificate names, handshake errors, SSH banner and algorithm names) is escaped before the table is printed: control characters, invalid UTF-8, bidirectional and other format characters appear as `\x1b`, `\n`, `\u202e` and so on. The JSON output is not altered beyond normal JSON string encoding.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | The check ran and the verdict did not reach the `--fail-on` threshold. |
| 1 | The verdict is at or worse than the threshold. `not-ready` trips on NOT-READY; `partial` trips on PARTIAL and NOT-READY; `never` never trips. |
| 2 | Usage error (bad flag, bad target, wrong number of arguments). |
| 3 | The check could not run: timeout, connection refused, DNS failure, or the port is not a TLS/SSH service. Overrides `--fail-on`. |

When the exit code is 3, stderr has one line starting `aegis check: not checked:`. With `--format json`, stdout also has a document with `verdict: "NOT-CHECKED"` and an `error` object.

## Verdicts

| Verdict | TLS | SSH |
|---|---|---|
| `PQ-READY` | The hybrid-only handshake negotiated a hybrid group, the leaf certificate's public key and signature both use ML-DSA, the chain verified for the target host name (`chain_verified` true) and the leaf is not expired (`expired` false). | Never produced. No post-quantum SSH host key algorithm name has been verified. |
| `PARTIAL` | Hybrid group negotiated, but the certificate is classical, mixed or not identified, or it is ML-DSA but expired or not verified for the host (the reason says which). | A hybrid key exchange is offered; host keys are classical. |
| `NOT-READY` | The handshake offering only X25519MLKEM768 failed, or completed without a hybrid group; the server supports TLS 1.2 or older only (including TLS 1.0 and 1.1, which the classical attempt accepts so that the version can be reported); the hybrid ClientHello got no answer while a classical handshake worked; or the server answered both handshakes with a TLS alert. | No hybrid key exchange is offered. |
| `NOT-CHECKED` | The check could not run (exit code 3). Never a pass. | Same. |

## JSON fields

Top level (always present unless noted):

| Field | Type | Meaning |
|---|---|---|
| `schema_version` | string | `"1"`. |
| `target.host`, `target.port` | string, number | What was checked. IPv6 hosts have no brackets. |
| `protocol` | string | `"tls"` or `"ssh"`. |
| `checked_at` | string | UTC time, RFC 3339. |
| `verdict` | string | `PQ-READY`, `PARTIAL`, `NOT-READY` or `NOT-CHECKED`. |
| `verdict_reason` | string | One sentence saying why. |
| `notes` | array of string | Caveats, for example that the chain did not verify, or that SSH results are offers. May be empty. |
| `tls` | object | Present when `protocol` is `tls` and the check ran. |
| `ssh` | object | Present when `protocol` is `ssh` and the check ran. |
| `error` | object | Present only when `verdict` is `NOT-CHECKED`: `kind` (`timeout`, `connection-refused`, `dns`, `not-a-service`, `other`) and `message`. |

`tls`:

| Field | Type | Meaning |
|---|---|---|
| `hybrid_handshake` | handshake | Attempt that offered only X25519MLKEM768. |
| `classical_handshake` | handshake | Attempt that offered x25519, secp256r1, secp384r1, secp521r1. |
| `hybrid_negotiated` | bool | True if the hybrid attempt negotiated a known ML-KEM hybrid group. |
| `ca_file` | string | Present only when `--ca-file` was used: the path given. It means extra trust anchors were used for `chain_verified`. |
| `certificate` | object or null | Leaf certificate, from the hybrid handshake if it succeeded, otherwise the classical one. `null` if neither gave a certificate: that is "not checked", not a pass. |

handshake:

| Field | Type | Meaning |
|---|---|---|
| `offered_groups` | array of string | Group names offered. |
| `succeeded` | bool | The handshake completed. |
| `negotiated_group` | string | IANA group name, or `unknown (0x....)`; `none` if the version has no group. Absent on failure. |
| `negotiated_group_id` | number | The numeric code point (4588 is X25519MLKEM768). Absent on failure. |
| `tls_version` | string | `TLS 1.0`, `TLS 1.1`, `TLS 1.2`, `TLS 1.3`. Absent on failure. The hybrid attempt requires TLS 1.2 or newer; the classical attempt accepts TLS 1.0 and newer. |
| `cipher_suite` | string | Absent on failure. |
| `error` | string | Present on failure. |

certificate:

| Field | Type | Meaning |
|---|---|---|
| `subject`, `issuer` | string | Distinguished names. |
| `signature_algorithm` | string | Go's name, `ML-DSA-44/65/87` for the verified OIDs, or `unknown (OID ...)`. |
| `signature_algorithm_oid` | string | OID read from the certificate DER. |
| `public_key_algorithm` | string | `RSA`, `ECDSA P-256` etc., `Ed25519`, `ML-DSA-...`, or `unknown (OID ...)`. |
| `public_key_algorithm_oid` | string | OID read from the DER. |
| `public_key_bits` | number | RSA modulus bits, curve size, 256 for Ed25519; 0 if unknown. |
| `not_before`, `not_after` | string | UTC, RFC 3339. |
| `expired` | bool | `not_after` is in the past at check time. |
| `chain_verified` | bool | The chain verified for the target host name against the system roots, or against the `--ca-file` certificates if that flag was given. A false value does not abort the check, but an ML-DSA leaf with `chain_verified` false cannot give `PQ-READY`. |
| `chain_error` | string | Why verification failed. Absent when verified. |
| `classification` | string | `post-quantum` (key and signature both ML-DSA), `classical` (RSA, ECDSA or Ed25519), `mixed`, or `unknown`. Only `post-quantum` can give PQ-READY, and then only with `chain_verified` true and `expired` false. |

`ssh`:

| Field | Type | Meaning |
|---|---|---|
| `banner` | string | The server's identification string. |
| `kex_algorithms` | array of string | Key exchange methods the server offers, in its order. |
| `host_key_algorithms` | array of `{name, classification}` | Host key algorithms offered. Classification is `classical` or `unknown`. |
| `hybrid_kex_offered` | bool | A known post-quantum hybrid method is in `kex_algorithms`. |
| `hybrid_kex_algorithms` | array of string | Which ones. |
| `offered_not_negotiated` | bool | Always true. SSH results are what the server offers, not what a client would negotiate. |

## Known limits

- The TLS check offers one set of groups per attempt. It does not try every cipher suite or every TLS version, and a server that picks a group by client address, SNI or load balancer path can answer differently on another run.
- The ML-DSA certificate path (`PQ-READY`) is covered by end-to-end tests against loopback servers with an ML-DSA-65 certificate from a test CA (`TestMLDSAPQReadyEndToEnd`), run on Go 1.27.5. No public endpoint with an ML-DSA certificate was found. `PQ-READY` looks at the leaf only, not at the signatures further up the chain.
- A host that resets the connection when it sees the large hybrid ClientHello is reported NOT-READY for the hybrid handshake, the same as one that returns a handshake failure alert. A host that stays silent after the hybrid ClientHello is also NOT-READY if a classical handshake works, with a reason that says so.
- If both handshakes fail without a TLS alert (timeout, reset, or something that is not TLS), the result is NOT-CHECKED, not NOT-READY: nothing was learned about the endpoint. If the server answers both with a TLS alert, it speaks TLS, and the result is NOT-READY.
- The hybrid attempt offers only X25519MLKEM768, so a server that supports only SecP256r1MLKEM768 or SecP384r1MLKEM1024 is reported NOT-READY.
- The two handshakes resolve and connect separately and can reach different servers behind DNS round robin; the address is not reported.
- `--timeout` applies to each connection attempt, so a TLS check can take up to twice that. There is no cancellation API.
- The SSH check reads the server's first KEXINIT only. It does not authenticate and does not negotiate.
- SSH identification strings and algorithm names are validated as RFC 4253 section 4.2 and RFC 4251 section 6 require (printable US-ASCII, at most 255 bytes with CR LF, names at most 64 characters, no comma or whitespace). A reply that breaks them is not an SSH server for this tool: NOT-CHECKED with kind `not-a-service`. A server whose protocol version is 1.x but not 1.99 sends no key exchange init; it is reported NOT-READY with the reason "server speaks only SSH protocol 1.x". `1.99` is treated as 2.0, as RFC 4253 section 5.1 says.
