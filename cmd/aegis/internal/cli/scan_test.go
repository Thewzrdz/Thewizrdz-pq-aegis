package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const fixtureTree = "../../../../tests/fixtures/scan/testdata/tree"

func TestScanTable(t *testing.T) {
	code, out, errs := run("scan", fixtureTree)
	if code != 0 || errs != "" {
		t.Fatalf("exit %d, stderr %q", code, errs)
	}
	for _, want := range []string{"Findings:", "src/main.go:19", "RSA-2048", "quantum-vulnerable", "certs/ed25519.der"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q", want)
		}
	}
}

func TestScanJSON(t *testing.T) {
	code, out, _ := run("scan", "--format", "json", fixtureTree)
	if code != 0 {
		t.Fatalf("exit %d", code)
	}
	var doc struct {
		SchemaVersion string `json:"schema_version"`
		Findings      []struct {
			Path string `json:"path"`
		} `json:"findings"`
	}
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatal(err)
	}
	if doc.SchemaVersion != "1" || len(doc.Findings) == 0 {
		t.Errorf("doc = %+v", doc)
	}
}

func TestScanCycloneDX(t *testing.T) {
	code, out, _ := run("scan", "--format=cyclonedx", fixtureTree)
	if code != 0 {
		t.Fatalf("exit %d", code)
	}
	if !strings.Contains(out, `"specVersion": "1.6"`) || !strings.Contains(out, "cryptographic-asset") {
		t.Errorf("not a CBOM: %.200s", out)
	}
}

func TestScanFlagsAfterPath(t *testing.T) {
	code, out, _ := run("scan", fixtureTree, "--format", "json")
	if code != 0 || !strings.HasPrefix(out, "{") {
		t.Errorf("exit %d, out %.60q", code, out)
	}
}

func TestScanFailOn(t *testing.T) {
	if code, _, _ := run("scan", "--fail-on", "vulnerable", fixtureTree); code != 1 {
		t.Errorf("vulnerable: exit %d, want 1", code)
	}
	if code, _, _ := run("scan", "--fail-on", "weakened", fixtureTree); code != 1 {
		t.Errorf("weakened: exit %d, want 1", code)
	}
	if code, _, _ := run("scan", "--fail-on", "never", fixtureTree); code != 0 {
		t.Errorf("never: exit %d, want 0", code)
	}
	empty := t.TempDir()
	if code, _, _ := run("scan", "--fail-on", "weakened", empty); code != 0 {
		t.Errorf("empty dir: exit %d, want 0", code)
	}
}

func TestScanUsageErrors(t *testing.T) {
	cases := [][]string{
		{"scan"},
		{"scan", "a", "b"},
		{"scan", "--format", "xml", "."},
		{"scan", "--fail-on", "high", "."},
		{"scan", "--max-file-size", "0", "."},
		{"scan", "--max-file-size", "big", "."},
		{"scan", "--bogus", "."},
	}
	for _, c := range cases {
		code, out, errs := run(c...)
		if code != 2 {
			t.Errorf("%v: exit %d, want 2", c, code)
		}
		if out != "" || !strings.Contains(errs, "aegis scan:") {
			t.Errorf("%v: stdout %q stderr %q", c, out, errs)
		}
	}
}

func TestScanCannotRun(t *testing.T) {
	code, out, errs := run("scan", filepath.Join(t.TempDir(), "missing"))
	if code != 3 || out != "" || !strings.HasPrefix(errs, "aegis scan: not scanned:") {
		t.Errorf("exit %d, stdout %q, stderr %q", code, out, errs)
	}
	code, _, errs = run("scan", "--rules", filepath.Join(t.TempDir(), "nope"), fixtureTree)
	if code != 3 || !strings.Contains(errs, "rules") {
		t.Errorf("bad rules dir: exit %d, stderr %q", code, errs)
	}
}

func TestScanHelp(t *testing.T) {
	code, out, _ := run("scan", "--help")
	if code != 0 || !strings.Contains(out, "Usage: aegis scan") || !strings.Contains(out, "Exit codes:") {
		t.Errorf("exit %d, out %q", code, out)
	}
}

func TestScanOutputFile(t *testing.T) {
	dst := filepath.Join(t.TempDir(), "scan.json")
	code, out, errs := run("scan", "--format", "json", "-o", dst, fixtureTree)
	if code != 0 || out != "" || errs != "" {
		t.Fatalf("exit %d, stdout %q, stderr %q", code, out, errs)
	}
	b, err := os.ReadFile(dst)
	if err != nil || !json.Valid(b) {
		t.Errorf("output file: %v, valid=%v", err, json.Valid(b))
	}
	if code, _, _ := run("scan", "--output", filepath.Join(t.TempDir(), "no", "dir", "x"), fixtureTree); code != 3 {
		t.Errorf("unwritable output: exit %d, want 3", code)
	}
}

func TestParseSize(t *testing.T) {
	for in, want := range map[string]int64{"100": 100, "2k": 2048, "5m": 5 << 20, "1G": 1 << 30} {
		if got, err := parseSize(in); err != nil || got != want {
			t.Errorf("%s: %d, %v", in, got, err)
		}
	}
}

// Sizes that are not a positive count of bytes, or that overflow int64, are
// usage errors. On main 99999999999g wrapped to a negative number and
// 17179869184g to 0, and the scan silently used the 5 MiB default.
func TestParseSizeRejectsBadAndOverflowingSizes(t *testing.T) {
	for _, in := range []string{"", "0", "-1", "1.5m", "k", "99999999999g", "17179869184g", "9223372036854775807k", "9223372036854775808"} {
		if got, err := parseSize(in); err == nil {
			t.Errorf("parseSize(%q) = %d, want an error", in, got)
		}
	}
	if got, err := parseSize("8589934591g"); err != nil || got != 8589934591<<30 {
		t.Errorf("largest g value: %d, %v", got, err)
	}
	if code, _, _ := run("scan", "--max-file-size", "99999999999g", fixtureTree); code != 2 {
		t.Errorf("overflowing --max-file-size: exit %d, want 2", code)
	}
}

// --output must never destroy the input: pointing it at the file being
// scanned is refused and the file is left as it was. On main the report
// silently replaced the scanned file.
func TestScanOutputRefusesTheScannedFile(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "a.go")
	const body = "package a\n\nvar h = md5.New()\n"
	if err := os.WriteFile(src, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, _ := run("scan", "-o", src, src); code != 3 {
		t.Errorf("exit %d, want 3", code)
	}
	if b, _ := os.ReadFile(src); string(b) != body {
		t.Errorf("scanned file was overwritten: %q", b)
	}
}

// An --output that is a directory, or in a directory that does not exist,
// is refused before the scan runs, and nothing is written.
func TestScanOutputBadPaths(t *testing.T) {
	dir := t.TempDir()
	for _, o := range []string{dir, filepath.Join(dir, "missing", "x.json")} {
		code, out, errs := run("scan", "-o", o, fixtureTree)
		if code != 3 || out != "" || !strings.Contains(errs, "not scanned") {
			t.Errorf("-o %s: exit %d, stdout %q, stderr %q", o, code, out, errs)
		}
	}
	if ents, _ := os.ReadDir(dir); len(ents) != 0 {
		t.Errorf("left files behind: %v", ents)
	}
}

// Rewriting an existing report replaces it whole and leaves no temporary
// file behind.
func TestScanOutputReplacesAtomically(t *testing.T) {
	dir := t.TempDir()
	dst := filepath.Join(dir, "r.json")
	if err := os.WriteFile(dst, []byte(strings.Repeat("x", 1<<20)), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, errs := run("scan", "--format", "json", "-o", dst, fixtureTree); code != 0 {
		t.Fatalf("exit %d: %s", code, errs)
	}
	b, _ := os.ReadFile(dst)
	if !json.Valid(b) {
		t.Errorf("report is not valid JSON (%d bytes)", len(b))
	}
	if ents, _ := os.ReadDir(dir); len(ents) != 1 {
		t.Errorf("directory holds %d entries, want only the report", len(ents))
	}
}
