# Thewizrdz-pq-aegis

`aegis` finds cryptography that a quantum computer will break, ranks it by real risk, and plans the migration. It is a command line tool with four subcommands: `check`, `scan`, `score` and `map`.

## Status

**Pre-release. No command works yet.** `check`, `scan`, `score` and `map` print "not implemented yet" and exit with code 2. Only `aegis version` and `aegis --help` do anything. The repository currently holds the project layout, documentation and CI.

## Milestones

| Version | Milestone | State |
|---|---|---|
| v0.1.0 | `check`: tell whether an endpoint is post-quantum ready | not built yet |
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
./aegis check example.com    # prints "not implemented yet", exit code 2
go test ./...
```

On Windows the binary is `aegis.exe`.

## Documentation

- [Architecture](docs/architecture.md)
- [Scoring (stub)](docs/scoring.md)
- [Verified standards](docs/standards-verified.md)
- [Language decision](docs/adr/0001-language.md)
- [Example config (draft)](aegis.example.yaml)
- [Security policy](SECURITY.md)

## License

Apache-2.0. See [LICENSE](LICENSE).
