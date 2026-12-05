# Changelog

All notable changes are recorded here.

## Unreleased

Nothing yet.

## v0.1.0 - 2026-12-04

- Docs: README now shows a recorded run of `aegis check` (`docs/demo/aegis-check.gif`, with the asciicast source and a manifest in `docs/demo/`).
- `aegis check <host[:port]>`: reports whether a TLS or SSH endpoint is post-quantum ready. TLS: one handshake offering only X25519MLKEM768 and one offering classical groups, with negotiated group, version, cipher suite and leaf certificate facts. SSH: reads the server's key exchange init and lists the offered key exchange and host key algorithms. Verdicts `PQ-READY`, `PARTIAL`, `NOT-READY`, `NOT-CHECKED`; `--format table|json`, `--fail-on`, `--timeout`, `--ssh`; exit codes 0/1/2/3. JSON schema is documented in `docs/check-output.md`. No new dependencies.
- Live-checked endpoints recorded in `tests/fixtures/endpoints.md`; verified standards added to `docs/standards-verified.md`.
- Milestone 0 scaffold: Go module, `aegis` command skeleton (all four subcommands are stubs), package layout, docs, and CI.
