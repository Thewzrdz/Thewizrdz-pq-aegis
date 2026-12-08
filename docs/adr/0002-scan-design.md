# ADR 0002: Design of `aegis scan`

Status: PROPOSED (written with the v0.2.0 implementation; not yet reviewed)
Date: 2026-12-08

The README, `docs/architecture.md` and `rules/README.md` fix that `scan` builds a crypto inventory (CBOM) from a path, that rules are data files in `rules/`, that stages read the previous stage's output file, and (ADR 0001) that dependencies stay small and the standard library is preferred. They do not fix the points below. Each is the smallest choice that lets the milestone ship; any can be changed before v0.2.0 is tagged.

## Decisions

| # | Question the docs left open | Choice | Why |
|---|---|---|---|
| 1 | CBOM format | CycloneDX 1.6 JSON, written directly with `encoding/json`. | ADR 0001 left "whether a Go CycloneDX library covers the fields" to this milestone, with writing the JSON as the fallback. The library (`CycloneDX/cyclonedx-go`) would be the repo's first third-party dependency for a few structs. The tests check the output against the real schema, which is what guards correctness. |
| 2 | Name of the CBOM flag | `--format cyclonedx` beside `table` and `json`. | Same flag style as `check`. |
| 3 | Stage output file | `--output FILE` / `-o FILE`; stdout by default. No fixed file name. The report is written to a temporary file (mode 0600) and renamed into place; a directory, a missing directory or the scanned file as `--output` is refused. | The docs name no file. Shell redirection already works, and a default file would surprise users who only want a report. The JSON form (`schema_version` `"1"`) is the machine contract for the next stage; the CBOM is the interchange form. |
| 4 | Rule format | JSON, `schema_version` `"1"`: `algorithms.json` (catalog) plus `code.json` and `config.json` (regex rules). Documented in `rules/README.md`. | `rules/README.md` defined none. JSON is in the standard library; the aegis YAML config is still a draft and a YAML parser would be a dependency. Regexes are RE2 (Go's engine), so a rule cannot cause catastrophic backtracking. Rules are embedded with `go:embed` so a single binary works anywhere; `--rules DIR` adds more; each extra file must be a regular file of at most 1 MiB. |
| 5 | Classification names | `quantum-vulnerable`, `weakened`, `unknown`, `hybrid`, `quantum-resistant`, `post-quantum`. | `check` reports `classical`, `hybrid`, `post-quantum` for one certificate. `scan` also covers hashes and symmetric ciphers, so it needs "weakened" and "quantum-resistant". `quantum-vulnerable` is used instead of `classical` for algorithms the standards call vulnerable. `hybrid` and `post-quantum` mean the same as in `check`. |
| 6 | Treatment of AES, SHA-2 and legacy algorithms | AES-128 `weakened`; AES-192, AES-256, SHA-256 and up, ChaCha20-Poly1305 `quantum-resistant`; MD5, SHA-1, DES, 3DES, RC4 `weakened`. Each catalog entry says it is a project judgement. | `docs/standards-verified.md` has no source for these. Grover's algorithm halves the effective key length of a generic search; that reasoning is stated, not cited to NIST. They are not added to the verified table. |
| 7 | `--fail-on` values | `vulnerable`, `weakened`, `never` (default `never`); `unknown` never trips. | Same shape as `check` (`not-ready`, `partial`, `never`). Failing a build on "we could not tell" would make the flag unusable on real trees. |
| 8 | Exit codes | 0 / 1 / 2 / 3, same meaning as `check`. 3 is "the scan could not run" (bad path, bad rules, unwritable output). One unreadable file is a warning, not exit 3. | Consistency. |
| 9 | What counts as a certificate's classification | The worse of the public key and the signature algorithm. | A classical signature on a post-quantum key (or the reverse) is not post-quantum ready. `check` treats it the same way. |
| 10 | Walk defaults | Skip `.git`, `node_modules`, `vendor`; never follow symlinks or junctions, and refuse a link, junction, FIFO or device given as the root (exit 3); read only regular files; 5 MiB file cap (`--max-file-size`) enforced while reading with a limited reader, so a file that grows after it was listed is not read past the cap; skip files with a NUL byte; lines over 4000 bytes are not run through the pattern rules and a warning names the file. Evidence is the trimmed source line, capped at a rune boundary with `...`, with long base64 or hex runs replaced by `[redacted]`. | Required by the task; the numbers are arbitrary and tunable. |
| 11 | Private keys | Parsed only to learn type and size, then dropped. Encrypted keys are reported as `unknown` and never decrypted. A test generates throwaway keys and checks that no part of their base64 appears in table, JSON or CBOM output. | Safety. No private key is committed to the repo. |
| 12 | Version string | `Version` in `cmd/aegis/internal/cli` stays `0.1.0`. | Bumping and tagging is a release step, not part of this branch. |
| 13 | JSON schema validator | A small validator in `src/scan/cyclonedx_test.go` for the keywords the 1.6 schema uses (including `format: date-time`, `maxLength` and `maxItems`), run against the vendored schema. An unresolved `$ref` or a pattern Go cannot compile fails the test instead of being skipped. | No third-party dependency; a negative test proves it rejects bad documents. SPDX and JSF sub-schemas are not vendored; `aegis` writes neither. |
| 14 | `x/crypto` and others | Not used. | Everything needed is in the standard library. |

## Consequences

- `go.mod` is unchanged: no new dependency.
- The rule and catalog format is a contract for people who write rules. It carries `schema_version` so it can change.
- The classification of non-NIST items (decision 6) is the part most likely to be disputed. It is isolated in `rules/algorithms.json` and can be changed there without touching Go code.
- Findings are per line and per algorithm, so one cipher string gives several findings.
