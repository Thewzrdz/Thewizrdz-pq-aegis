# CycloneDX schema (vendored)

`bom-1.6.schema.json` is the CycloneDX 1.6 JSON schema, copied unmodified from
https://raw.githubusercontent.com/CycloneDX/specification/master/schema/bom-1.6.schema.json
on 2026-12-08. The CycloneDX specification is licensed under Apache-2.0
(https://github.com/CycloneDX/specification/blob/master/LICENSE), the same
licence as this repo.

It is used only by the tests in `src/scan`, which check every CycloneDX document
`aegis scan --format cyclonedx` can produce. The repo has no third-party
dependencies, so the test carries a small validator for the schema keywords the
file uses (`src/scan/cyclonedx_test.go`). Two sub-schemas it references by file
name (SPDX licences and JSON signatures) are not vendored; `aegis` writes
neither, so the validator accepts those references unchecked.
