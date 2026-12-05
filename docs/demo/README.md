# Demo recording: `aegis check`

`aegis-check.gif` is a replay of `aegis-check.cast` (asciicast v2). The cast holds the bytes the terminal really printed, with timestamps. Nothing in it was typed in afterwards or edited.

- Recorded: 2026-12-04 (local time); the tool's own `Checked:` stamps read 2026-12-05T00:56:42Z, 00:56:50Z and 00:57:01Z (UTC).
- Tool: built from commit `759c65a` of `main` (`go build ./cmd/aegis`), Go 1.27.4 (windows/amd64).
- Terminal: 100 columns x 30 rows, git-bash (`--noprofile --norc`) with the prompt set to `$ `, run in a Windows ConPTY. The screen was cleared with Ctrl-L between commands.
- Commands typed, in order, one character at a time at about 18 characters per second:
  1. `aegis check cloudflare.com`
  2. `aegis check www.wikipedia.org`
  3. `aegis check --fail-on not-ready www.wikipedia.org; echo "exit code: $?"`
- Verdicts recorded: cloudflare.com `PARTIAL`; www.wikipedia.org `NOT-READY` (both times); exit code `1` for the third command.
- Hosts contacted while making this: cloudflare.com once, www.wikipedia.org twice (one invocation each in the recording; no extra rehearsal runs). Each invocation makes two TLS handshakes.

## What was changed between the cast and the GIF

- Speed-up: none. The GIF plays at real time (12 frames per second, 932x778 px).
- Trimmed pauses: none shortened. The recorded 5 second pauses after each result are kept.
- Cut at the end: the GIF stops 3 seconds after the last output. The cast also contains the final Ctrl-L, a 1 second wait and `exit`, which are not in the GIF.
- Renderer: the cast is replayed in xterm.js 5.5 (canvas renderer, JetBrains Mono 16 px) in headless Chrome. Each frame is a screenshot; ffmpeg builds a 64-colour palette (`palettegen`/`paletteuse`).

## Caveat

Results for public hosts can change over time. A server that rejects the hybrid-only handshake today may accept it later, and the other way round. This recording shows what those two hosts returned when it was made.
