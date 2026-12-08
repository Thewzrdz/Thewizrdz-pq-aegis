# Architecture

`aegis` is built as a seven-stage pipeline. Each stage reads the previous stage's output file and writes its own, so the stages are loosely coupled and each can run alone.

| # | Stage | Module | Repo | State |
|---|---|---|---|---|
| 1 | Discovery | crypto inventory scanner (`scan`) | this repo | built for v0.2.0, not yet released |
| 2 | Correlation | classifier (part of `scan`) | this repo | built for v0.2.0, not yet released |
| 3 | Validation | PQ readiness checker (`check`) | this repo | released in v0.1.0 |
| 4 | Prioritization | harvest-now-decrypt-later scorer (`score`) | this repo | not built yet |
| 5 | Remediation | migration mapper (`map`) plus patch drafter | `map` in this repo; patch drafter in the private repo | not built yet |
| 6 | Approval gate | approval service | private repo | not in this repo |
| 7 | Overseer | policy and audit layer | private repo | not in this repo |

This repo holds stages 1 to 4 and the mapper from stage 5.

```mermaid
flowchart LR
    S1[1 Discovery<br/>scan] --> S2[2 Correlation<br/>classifier]
    S2 --> S3[3 Validation<br/>check]
    S3 --> S4[4 Prioritization<br/>score]
    S4 --> S5[5 Remediation<br/>map + patch drafter]
    S5 --> S6[6 Approval gate]
    S6 --> S7[7 Overseer]
    subgraph public [This repo]
      S1
      S2
      S3
      S4
      S5
    end
    subgraph private [Private repo]
      S6
      S7
    end
```

The patch drafter in stage 5 is in the private repo; only the mapper is here.

## Package layout

| CLI subcommand | Go package |
|---|---|
| `aegis check` | `src/check` |
| `aegis scan` | `src/scan` |
| `aegis score` | `src/score` |
| `aegis map` | `src/mapper` |

The directory is `mapper` and not `map` because `map` is a Go keyword and cannot be a package name. The CLI subcommand is still `aegis map`.

`aegis scan` writes its stage output with `--output FILE`: the JSON form (`--format json`, documented in [scan-output.md](scan-output.md)) or the CycloneDX 1.6 CBOM (`--format cyclonedx`). The next stage reads that file. Stages 1 and 2 are one command: the classifier runs inside `scan` and its answer is part of each finding.

Command dispatch lives in `cmd/aegis/internal/cli` so it can be tested without running a process.
