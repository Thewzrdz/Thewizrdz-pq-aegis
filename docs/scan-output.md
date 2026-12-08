# `aegis scan` output

Later pipeline stages read the JSON form of this output, so the field names are a contract. The current `schema_version` is `"1"`. A change that removes or renames a field, or changes its meaning, bumps the version. Adding fields does not.

```
aegis scan [--format table|json|cyclonedx] [--output FILE] [--fail-on vulnerable|weakened|never] [--max-file-size SIZE] [--rules DIR] <path>
```

`<path>` is a directory or a single file. Flags may come before or after the path. `--output FILE` (or `-o`) writes the report to FILE instead of stdout. The report is built in memory, written to a temporary file in the same directory with mode 0600 (it quotes source lines) and renamed over FILE, so FILE holds either its old content or the whole report. An `--output` that is an existing directory, sits in a directory that does not exist, or is the file being scanned is refused before the scan starts (exit code 3).

`--rules DIR` reads every `*.json` file in DIR as an extra rule file. Each must be a regular file of at most 1 MiB holding exactly one JSON object; a bad regular expression, a duplicate rule id, an unknown field or anything else wrong is exit code 3.

## What is scanned

| Input | How | Recorded |
|---|---|---|
| X.509 certificates in PEM (`CERTIFICATE`) or DER | Parsed with `crypto/x509`. | Subject, issuer, public key algorithm and size or curve, signature algorithm, validity dates, expired flag, SHA-256 fingerprint. |
| Certificate requests, public keys (`PUBLIC KEY`, `RSA PUBLIC KEY`) | Parsed. | Type, algorithm, size or curve. |
| Private keys (PKCS#1, PKCS#8, SEC1, OpenSSH, DER) | Parsed only far enough to learn the type; the key is dropped. | Type `private-key`, algorithm, size or curve. **Never key material.** Encrypted keys are reported with the algorithm `unknown`; they are never decrypted. |
| Source and config text | Pattern rules from `rules/`. | Rule id, line number, matched algorithm and parameter, and the source line as evidence (see `evidence` below). |

DER is tried for files with the extensions `.der .cer .crt .key .p8 .pk8 .pub .csr` that contain no PEM header. Other binary files are skipped.

Source languages with rules: Go, Python, Java and Kotlin, C and C++ (OpenSSL), JavaScript and TypeScript (Node and WebCrypto), shell, Makefile, Dockerfile and YAML (`openssl` and `ssh-keygen` commands). Config: nginx and Apache (`ssl_ciphers`, `SSLCipherSuite`, `ssl_ecdh_curve`), OpenSSH (`KexAlgorithms`, `HostKeyAlgorithms`, `Ciphers`, and related), OpenSSL (`CipherString`, `Groups`, `default_bits`, `default_md`).

## What is skipped

`.git`, `node_modules` and `vendor` directories; symbolic links and Windows junctions (never followed, so a link cannot lead the scan out of the tree); files that are not regular files, such as FIFOs and devices; files larger than `--max-file-size` (default 5 MiB); files with a NUL byte in the first 8000 bytes that are not DER fixtures. Each skipped file is counted in `summary.files_skipped`.

The size cap is enforced while reading, so a file that grows after it was listed is never read past the cap, and a file that is replaced by another file, a link or a FIFO between listing and reading is not read (a warning names it). The path given on the command line must itself be a directory or a regular file: a symbolic link, junction, FIFO or device as the root is an error (exit code 3), because following it would break the rule above and reading a FIFO could block.

In the table, and in warnings on stderr, every string taken from the scanned files (paths, evidence, certificate names) has control characters (including CR, LF, TAB and ESC), DEL, C1 controls, Unicode format and bidi characters and invalid UTF-8 shown as visible escapes such as `\x1b` or `\u202e`, so a file cannot rewrite the terminal or forge rows. JSON and CBOM output are escaped by `encoding/json`.

Lines longer than 4000 bytes (usually minified code or data) are not run through the pattern rules. Certificates and keys in the same file are still found. The scan adds a warning such as `app.min.js: 3 line(s) longer than 4000 bytes not scanned by the pattern rules (first at line 1)`, so the gap is visible.

## Classification

| Value | Meaning |
|---|---|
| `quantum-vulnerable` | Broken by a large quantum computer (Shor): RSA, DSA, DH, ECDSA, ECDH, EdDSA, X25519 and the like. NIST IR 8547 deprecates then disallows these; see `docs/standards-verified.md`. |
| `weakened` | Broken or discouraged today, whether or not quantum computers exist: MD5, SHA-1, DES, 3DES, RC4. Project judgement. |
| `unknown` | The algorithm is not in the catalog, or the pattern does not show the size (for example AES without a key size). Never a pass. |
| `hybrid` | A classical and a post-quantum algorithm combined (X25519MLKEM768 and similar). |
| `quantum-resistant` | Not broken by known quantum attacks at the size seen: AES-192, AES-256, SHA-256 and larger, ChaCha20-Poly1305. Project judgement based on the generic Grover bound, not a NIST statement. AES-128 is `weakened` under the same reasoning. |
| `post-quantum` | A NIST post-quantum standard: ML-KEM (FIPS 203), ML-DSA (FIPS 204), SLH-DSA (FIPS 205). |

`check` says `classical` for what `scan` calls `quantum-vulnerable`; the names differ because `check` classifies one certificate and `scan` also covers symmetric algorithms and hashes. A certificate is classified by the worse of its public key and its signature algorithm.

The reason for each classification is the `basis` field of its entry in `rules/algorithms.json`.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | The scan ran and no finding reached the `--fail-on` threshold. |
| 1 | A finding is at or worse than the threshold. `vulnerable` trips on `quantum-vulnerable`; `weakened` trips on `quantum-vulnerable` and `weakened`; `never` never trips. `unknown` findings never trip. |
| 2 | Usage error (bad flag or value, missing or extra path). |
| 3 | The scan could not run: path missing, the path is a link, junction or special file, rule files invalid, output file refused (a directory, a missing directory, the scanned file) or not writable. stderr has one line starting `aegis scan: not scanned:`. Overrides `--fail-on`. |

Problems with one file (an unreadable file, a PEM block that does not parse) do not stop the scan; they appear in `warnings`.

## JSON fields

Top level:

| Field | Type | Meaning |
|---|---|---|
| `schema_version` | string | `"1"`. |
| `tool` | string | `aegis <version>`. |
| `scanned_at` | string | UTC time, RFC 3339. The only field that differs between two runs on an unchanged tree. |
| `root` | string | The path argument as given. |
| `rules_loaded` | number | Detection rules in use. |
| `summary` | object | `files_scanned`, `files_skipped` (object: reason to count), `findings`, `by_classification` (object: classification to count). |
| `findings` | array | Sorted by `path`, `line`, `algorithm`, `parameter`. May be empty. |
| `warnings` | array of string | Sorted. May be empty. |

Finding:

| Field | Type | Meaning |
|---|---|---|
| `kind` | string | `certificate`, `key`, `code` or `config`. |
| `path` | string | Relative to `root`, always with `/`. When `root` is a file, the file's base name. |
| `line` | number | 1-based. Absent for DER files. |
| `algorithm` | string | Catalog family: `RSA`, `ECDSA`, `ECDH`, `EC` (elliptic curve, use not known), `DH`, `Ed25519`, `X25519`, `AES`, `SHA-1`, `ML-KEM`, `X25519MLKEM768`, and so on; `unknown`. |
| `parameter` | string | Key size, curve or parameter set (`2048`, `P-256`, `768`). Absent when not known. |
| `primitive` | string | `signature`, `key-exchange`, `public-key-encryption`, `kem`, `hash`, `symmetric-cipher`, `stream-cipher`, `authenticated-encryption`, `unknown`. For a certificate it is `signature`. |
| `classification` | string | See above. |
| `rule` | string | Rule id for `code` and `config` findings. |
| `evidence` | string | The source line that matched, with leading and trailing whitespace removed and runs of whitespace collapsed to one space. Runs of 40 or more base64 or hex characters are replaced by `[redacted]`, so a key, token or hash on the same line is not copied. A line longer than 120 characters is cut to a window around the match, at character (never mid-UTF-8) and, where possible, word boundaries, with `...` on each cut side. Never present for keys or certificates. |
| `note` | string | A caveat, for example that a key is encrypted. |
| `certificate` | object | For `kind` `certificate`: `subject`, `issuer`, `signature_algorithm`, `signature_family`, `signature_classification`, `public_key_algorithm`, `public_key_classification`, `public_key_bits`, `public_key_curve`, `not_before`, `not_after`, `expired`, `sha256_fingerprint`. |
| `key` | object | For `kind` `key`: `type` (`private-key`, `public-key`, `certificate-request`) and `format` (PEM label or `DER`). |

## CycloneDX 1.6 CBOM

`--format cyclonedx` writes a CycloneDX 1.6 JSON document in which every component has type `cryptographic-asset`.

| aegis | CycloneDX |
|---|---|
| Algorithm seen in code, config, a key or a certificate | `cryptoProperties.assetType` `algorithm`, one component per algorithm and parameter, `bom-ref` `alg:<name>`. `primitive` mapped to the CycloneDX enum (key exchange is `key-agree`, symmetric cipher is `block-cipher`). `parameterSetIdentifier` for sizes, `curve` for curves. |
| Each place it was seen | `evidence.occurrences` with `location` (relative path), `line`, and `additionalContext` (rule id and evidence). |
| Certificate | `assetType` `certificate` with subject, issuer, validity dates, and `signatureAlgorithmRef` and `subjectPublicKeyRef` pointing at algorithm components. |
| Key, public key or request | `assetType` `related-crypto-material`, with `type`, `algorithmRef`, `size` and `format`. `size` is set only for RSA, DSA and DH, where the parameter is a key length in bits; the `65` of ML-DSA-65 is not a bit length. Never the key value. |
| aegis classification | A `properties` entry `aegis:classification` (CycloneDX has no such field). |
| `nistQuantumSecurityLevel` | `0` for `quantum-vulnerable` algorithms, which CycloneDX defines as "none of the categories are met". 2, 3 and 5 for ML-DSA-44, -65 and -87 (FIPS 204 table 1) and 1, 3 and 5 for ML-KEM-512, -768 and -1024 (NIST IR 8547 table 5); sources in `docs/standards-verified.md`. Left out otherwise, because the scanner cannot know it. |

The serial number is a UUID derived from the components, so an unchanged tree gives the same number. `metadata.timestamp` is the scan time.

The tests check every CBOM they produce against the published schema (`tests/fixtures/cyclonedx/bom-1.6.schema.json`).

## Limits

- **Pattern matching, not data-flow analysis.** A rule sees text on one line. It cannot tell whether code runs, whether a call is in a test, a comment or a string, or what a variable holds. `rsa.GenerateKey(rand.Reader, bits)` is reported as `RSA` with no size.
- **False positives.** Comments and strings in source files that look like API calls; test and example files; documentation inside code files; rule names that appear as part of a longer identifier. The fixtures of this repo are found when it scans itself.
- **Misses.** Code that builds an algorithm name at run time; algorithms reached through a wrapper library the rules do not know; languages with no rules (Rust, C#, PHP, Ruby, Swift and others); compiled binaries, archives, Java keystores, PKCS#12 and PKCS#7 files, JWK files and dependency manifests; multi-line statements, where the algorithm and the size are on different lines.
- **Cipher strings** are matched by name fragments. `HIGH`, `DEFAULT` and other group names expand to algorithms the scanner does not list; they produce no findings. Names starting with `!` or `-` are treated as exclusions and skipped.
- **Certificates** with a post-quantum signature are recognised for ML-DSA only (the three OIDs `check` also uses). SLH-DSA and composite certificates are reported with `unknown (OID ...)`.
- **DSA** is classified quantum-vulnerable by inference (it relies on the discrete logarithm problem); it is not in the NIST IR 8547 tables read for this project.
- **Single-file scans** record `path` as the file's base name.
- **Windows** paths are reported with `/`.
- **Not a verdict.** A finding says cryptography is present, not that it is wrongly configured or reachable. Ranking by risk is the job of `score` (not built yet).
