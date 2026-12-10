package cli

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"math"
	"os"
	"path/filepath"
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

	if *output != "" {
		if err := checkOutputPath(*output, pos[0]); err != nil {
			fmt.Fprintf(stderr, "aegis scan: not scanned: %s\n", scan.Printable(oneLineErr(err)))
			return ExitNotRun
		}
	}

	res, err := scan.Run(pos[0], scan.Options{MaxFileSize: size, RulesDir: *rulesDir, DisplayRoot: pos[0], ToolVersion: Version})
	if err != nil {
		fmt.Fprintf(stderr, "aegis scan: not scanned: %s\n", scan.Printable(oneLineErr(err)))
		return ExitNotRun
	}

	// Render the whole report first: with -o, a failed write must not leave
	// a truncated file where an older complete report used to be.
	var buf bytes.Buffer
	switch *format {
	case "json":
		err = scan.WriteJSON(&buf, res)
	case "cyclonedx":
		err = scan.WriteCycloneDX(&buf, res, Version)
	default:
		err = scan.WriteTable(&buf, res)
	}
	if err == nil {
		if *output != "" {
			err = writeFileAtomic(*output, buf.Bytes())
		} else {
			_, err = stdout.Write(buf.Bytes())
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

// checkOutputPath refuses an --output that cannot be a report file: an
// existing directory, or the very file being scanned (which the report
// would overwrite). It runs before the scan so a large tree is not walked
// for nothing.
func checkOutputPath(output, root string) error {
	st, err := os.Stat(output)
	if errors.Is(err, fs.ErrNotExist) {
		dir := filepath.Dir(output)
		if dst, derr := os.Stat(dir); derr != nil || !dst.IsDir() {
			return fmt.Errorf("cannot write %s: directory %s does not exist", output, dir)
		}
		return nil
	}
	if err != nil {
		return fmt.Errorf("cannot write %s: %w", output, err)
	}
	if st.IsDir() {
		return fmt.Errorf("cannot write %s: it is a directory", output)
	}
	if rst, err := os.Stat(root); err == nil && os.SameFile(st, rst) {
		return fmt.Errorf("cannot write %s: it is the file being scanned", output)
	}
	return nil
}

// writeFileAtomic writes data to a temporary file next to name and renames
// it over name, so name holds either the old content or the whole report.
// The file is created with mode 0600: the report quotes source lines.
func writeFileAtomic(name string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(name), "."+filepath.Base(name)+".*.tmp")
	if err != nil {
		return err
	}
	_, err = tmp.Write(data)
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp.Name(), name)
	}
	if err != nil {
		_ = os.Remove(tmp.Name()) // best effort; the write or rename error is returned
	}
	return err
}
