# Rules

Detection and classification rules live here as JSON data files, so they can be edited without knowing Go. The files are embedded into the `aegis` binary at build time (`rules.go`). `aegis scan --rules DIR` loads extra rule files from a directory on top of the built-in set.

| File | Holds |
|---|---|
| `algorithms.json` | The algorithm catalog: every algorithm `aegis scan` can name, its primitive, its quantum classification and the basis for it, and the spellings it is known by. |
| `code.json` | Rules for source code (`"kind": "code"`). |
| `config.json` | Rules for configuration files (`"kind": "config"`). |

All files carry `"schema_version": "1"`. Unknown fields are rejected, so a typo fails loudly instead of silently disabling a rule. Any other `*.json` file in the directory is read as a rule file.

## Algorithm catalog (`algorithms.json`)

```json
{
  "schema_version": "1",
  "curves": { "SECP256R1": "P-256" },
  "algorithms": [
    {
      "family": "AES",
      "primitive": "symmetric-cipher",
      "classification": "unknown",
      "basis": "Why this classification, with a source or an honest label.",
      "param_classification": { "128": "weakened", "256": "quantum-resistant" },
      "aliases": { "AES": "", "AES128": "128", "AES256": "256" }
    }
  ]
}
```

- `classification` is one of `quantum-vulnerable`, `weakened`, `unknown`, `hybrid`, `quantum-resistant`, `post-quantum`.
- `param_classification` overrides the classification for one parameter (a key size, a curve or a parameter set).
- `aliases` maps a name to the parameter it implies (`""` for none). An alias is upper case with every character that is not a letter or digit removed, so `ECDHE-RSA`, `ecdhe_rsa` and `EcdheRsa` all look up `ECDHERSA`. An alias may belong to one family only.
- `curves` maps normalised curve names to the canonical name used in findings.
- Every entry needs a `basis`. Claims from a standard must name it and be listed in `docs/standards-verified.md`; anything else must say it is a project judgement.

An unknown family is reported as `unknown`, never as safe.

## Detection rules (`code.json`, `config.json`)

```json
{
  "schema_version": "1",
  "rules": [
    {
      "id": "go-rsa-generate",
      "description": "Go crypto/rsa key generation",
      "kind": "code",
      "files": ["*.go"],
      "pattern": "\\brsa\\.GenerateKey\\((?:\\s*[\\w.]+\\s*,\\s*(\\d+))?",
      "algorithm": "RSA",
      "param_group": 1
    }
  ]
}
```

| Field | Meaning |
|---|---|
| `id` | Unique, stable name. Shown in the output as `rule`. |
| `description` | One line for people. |
| `kind` | `code` or `config`. Becomes the finding's `kind`. |
| `files` | Glob patterns (Go `path.Match` syntax) matched case-insensitively against the file's base name, or against its relative path if the glob contains `/`. |
| `pattern` | A Go (RE2) regular expression, run on each line separately. Lines longer than 4000 bytes are skipped. For config rules, anchor with `^\s*` so a commented-out line does not match. |
| `algorithm` | Report this catalog family for every match. Set this or `name_group`, not both. |
| `name_group` | Capture group holding a name or a list of names (a cipher string, an SSH algorithm list, a Java transformation). Each recognised name becomes a finding; names that start with `!` or `-` are exclusions and are skipped. An OpenSSH list that starts with `-` removes every name in it, so the `sshd-algorithm-list` pattern does not match such a list at all. |
| `param` | A fixed parameter, such as `"2048"`. |
| `param_group` | Capture group holding the parameter. A number is kept; a curve name is made canonical; anything else (a variable name) is dropped so it is never reported as a size. |

To add a rule: add it to `code.json` or `config.json`, add one matching sample line to `samples` in `src/scan/rules_test.go` (a test fails if a rule has no sample), add lines it must not match to `negativeSamples` in `src/scan/rules_negative_test.go`, and run `go test ./...`.

Private key files and certificates are not rule-driven: they are parsed by `src/scan/certs.go`.

## Limits

Rules match text. They cannot tell code from a comment or a string in a source file, and they cannot follow a value from where it is set to where it is used. See `docs/scan-output.md`.
