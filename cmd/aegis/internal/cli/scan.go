package cli

import (
	"flag"
	"fmt"
	"io"
	"math"
	"os"
	"strconv"
	"strings"

	"github.com/Thewzrdz/Thewizrdz-pq-aegis/src/scan"
)

const scanUsage = `Usage: aegis scan [flags] <path>

Walks a directory (or reads one file) and builds an inventory of the
cryptography it finds: X.509 certificates and keys in PEM or DER files, and
crypto API use and settings in source and config files. Each finding is
classified as quantum-vulnerable, weakened, unknown, hybrid, quantum-resistant
or post-quantum. It reads files only. It skips .git, node_modules and vendor,
binary files, files over the size cap, and symbolic links.
Private key bytes are never written to the output.

Flags:
  --format table|json|cyclonedx  output format (default table); cyclonedx is a
                                 CycloneDX 1.6 CBOM
  --output, -o FILE              write the report to FILE instead of stdout
  --fail-on vulnerable|weakened|never
                                 exit 1 if a finding is at or worse than this (default never)
  --max-file-size SIZE           skip files larger than SIZE bytes; k, m and g suffixes
                                 are allowed (default 5m)
  --rules DIR                    also load detection rules (*.json) from DIR

Exit codes: 0 scanned, threshold not hit; 1 threshold hit; 2 usage error; 3 the scan could not run.
`

// parseSize reads a byte count with an optional k, m or g suffix.
func parseSize(s string) (int64, error) {
	mult := int64(1)
	t := strings.ToLower(strings.TrimSpace(s))
	switch {
	case strings.HasSuffix(t, "k"):
		mult, t = 1<<10, t[:len(t)-1]
	case strings.HasSuffix(t, "m"):
		mult, t = 1<<20, t[:len(t)-1]
	case strings.HasSuffix(t, "g"):
		mult, t = 1<<30, t[:len(t)-1]
	}
	n, err := strconv.ParseInt(t, 10, 64)
	if err != nil || n <= 0 || n > math.MaxInt64/mult {
		// The last check catches overflow: 99999999999g used to wrap to a
		// negative number, which Run silently replaced with the default.
		return 0, fmt.Errorf("invalid --max-file-size %q (want a positive number of bytes, optionally with k, m or g, below 8 EiB)", s)
	}
	return n * mult, nil
}

func runScan(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("aegis scan", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	format := fs.String("format", "table", "")
	failOn := fs.String("fail-on", "never", "")
	maxSize := fs.String("max-file-size", "5m", "")
	rulesDir := fs.String("rules", "", "")
	output := fs.String("output", "", "")
	fs.StringVar(output, "o", "", "")

	for _, a := range args {
		if a == "-h" || a == "--help" {
			fmt.Fprint(stdout, scanUsage)
			return ExitOK
		}
	}
	pos, err := parseCheckArgs(fs, args)
	if err != nil {
		fmt.Fprintf(stderr, "aegis scan: %s\n\n%s", scan.Printable(oneLineErr(err)), scanUsage)
		return ExitUsage
	}
	if len(pos) != 1 {
		fmt.Fprintf(stderr, "aegis scan: expected exactly one path, got %d\n\n%s", len(pos), scanUsage)
		return ExitUsage
	}
	if *format != "table" && *format != "json" && *format != "cyclonedx" {
		fmt.Fprintf(stderr, "aegis scan: invalid --format %s (want table, json or cyclonedx)\n", scan.Printable(strconv.Quote(*format)))
		return ExitUsage
	}
	threshold, err := scan.ParseFailOn(*failOn)
	if err != nil {
		fmt.Fprintf(stderr, "aegis scan: %s\n", scan.Printable(oneLineErr(err)))
		return ExitUsage
	}
	size, err := parseSize(*maxSize)
	if err != nil {
		fmt.Fprintf(stderr, "aegis scan: %s\n", scan.Printable(oneLineErr(err)))
		return ExitUsage
	}

	res, err := scan.Run(pos[0], scan.Options{MaxFileSize: size, RulesDir: *rulesDir, DisplayRoot: pos[0], ToolVersion: Version})
	if err != nil {
		fmt.Fprintf(stderr, "aegis scan: not scanned: %s\n", scan.Printable(oneLineErr(err)))
		return ExitNotRun
	}

	out := stdout
	var f *os.File
	if *output != "" {
		f, err = os.Create(*output)
		if err != nil {
			fmt.Fprintf(stderr, "aegis scan: not scanned: cannot write %s\n", scan.Printable(oneLineErr(err)))
			return ExitNotRun
		}
		out = f
	}
	switch *format {
	case "json":
		err = scan.WriteJSON(out, res)
	case "cyclonedx":
		err = scan.WriteCycloneDX(out, res, Version)
	default:
		err = scan.WriteTable(out, res)
	}
	if f != nil {
		if cerr := f.Close(); err == nil {
			err = cerr
		}
	}
	if err != nil {
		fmt.Fprintf(stderr, "aegis scan: cannot write output: %s\n", scan.Printable(oneLineErr(err)))
		return ExitNotRun
	}
	if threshold.Exceeds(res) {
		return ExitThreshold
	}
	return ExitOK
}

func oneLineErr(err error) string { return strings.Join(strings.Fields(err.Error()), " ") }
