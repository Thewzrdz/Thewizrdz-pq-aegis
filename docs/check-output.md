# `aegis check` output

Later pipeline stages read the JSON form of this output, so the field names are a contract. The current `schema_version` is `"1"`. A change that removes or renames a field, or changes its meaning, bumps the version. Adding fields does not.

```
aegis check [--format table|json] [--fail-on not-ready|partial|never] [--timeout 10s] [--ssh] <host[:port]>
```

Targets: `host`, `host:port`, `[ipv6]:port`, `[ipv6]`. The default port is 443 (22 with `--ssh`). Port 22 selects the SSH check automatically; `--ssh` forces it for any port. Flags may come before or after the target.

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
| `PQ-READY` | The hybrid-only handshake negotiated a hybrid group and the leaf certificate's public key and signature both use ML-DSA. | Never produced. No post-quantum SSH host key algorithm name has been verified. |
| `PARTIAL` | Hybrid group negotiated, certificate classical, mixed, or not identified. | A hybrid key exchange is offered; host keys are classical. |
| `NOT-READY` | The handshake offering only X25519MLKEM768 failed, or completed without a hybrid group. | No hybrid key exchange is offered. |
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
| `certificate` | object or null | Leaf certificate, from the hybrid handshake if it succeeded, otherwise the classical one. `null` if neither gave a certificate: that is "not checked", not a pass. |

handshake:

| Field | Type | Meaning |
|---|---|---|
| `offered_groups` | array of string | Group names offered. |
| `succeeded` | bool | The handshake completed. |
| `negotiated_group` | string | IANA group name, or `unknown (0x....)`; `none` if the version has no group. Absent on failure. |
| `negotiated_group_id` | number | The numeric code point (4588 is X25519MLKEM768). Absent on failure. |
| `tls_version` | string | `TLS 1.2`, `TLS 1.3`. Absent on failure. |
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
| `chain_verified` | bool | The chain verified against the system roots for the target host name. A false value does not abort the check. |
| `chain_error` | string | Why verification failed. Absent when verified. |
| `classification` | string | `post-quantum` (key and signature both ML-DSA), `classical` (RSA, ECDSA or Ed25519), `mixed`, or `unknown`. Only `post-quantum` can give PQ-READY. |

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
- The ML-DSA certificate path (`PQ-READY`) is covered by unit tests of the classification rule only. No public endpoint with an ML-DSA certificate was found, and it is not known whether Go's TLS client can complete a handshake with one. If both handshakes fail the result is NOT-CHECKED.
- A host that resets the connection when it sees the large hybrid ClientHello is reported NOT-READY for the hybrid handshake, the same as one that returns a handshake failure alert.
- If both handshakes fail, the result is NOT-CHECKED, not NOT-READY: nothing was learned about the endpoint.
- `--timeout` applies to each connection attempt, so a TLS check can take up to twice that.
- The SSH check reads the server's first KEXINIT only. It does not authenticate and does not negotiate.
