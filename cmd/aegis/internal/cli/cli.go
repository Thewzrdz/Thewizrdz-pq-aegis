// Package cli holds the dispatch logic for the aegis command so that it can
// be tested without starting a process.
package cli

import (
	"fmt"
	"io"
)

// Version is the version string printed by "aegis version".
// There is no release yet.
const Version = "0.2.0"

// Exit codes returned by Run.
const (
	ExitOK       = 0
	ExitNotReady = 2 // subcommand not implemented, or bad usage
)

const usage = `aegis finds quantum-vulnerable cryptography, ranks it by risk and plans migration.

Status: pre-release. "check" and "scan" are implemented.

Usage:
  aegis <command> [arguments]

Commands:
  check     Report whether a TLS or SSH endpoint is post-quantum ready
  scan      Build a crypto inventory (CBOM) from a path
  score     Rank findings by harvest-now-decrypt-later risk (not built yet)
  map       Plan the migration for ranked findings (not built yet)
  version   Print the version
  help      Print this help

Use only on systems you are authorized to assess.
`

var stubs = map[string]bool{"score": true, "map": true}

// Run executes the aegis command with args (excluding the program name),
// writing to stdout and stderr, and returns the process exit code.
func Run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return ExitNotReady
	}
	cmd := args[0]
	switch {
	case cmd == "--help" || cmd == "-h" || cmd == "help":
		fmt.Fprint(stdout, usage)
		return ExitOK
	case cmd == "version" || cmd == "--version":
		fmt.Fprintf(stdout, "aegis %s\n", Version)
		return ExitOK
	case cmd == "check":
		return runCheck(args[1:], stdout, stderr)
	case cmd == "scan":
		return runScan(args[1:], stdout, stderr)
	case stubs[cmd]:
		fmt.Fprintf(stderr, "aegis %s: not implemented yet\n", cmd)
		return ExitNotReady
	default:
		fmt.Fprintf(stderr, "aegis: unknown command %q\n\n", cmd)
		fmt.Fprint(stderr, usage)
		return ExitNotReady
	}
}
