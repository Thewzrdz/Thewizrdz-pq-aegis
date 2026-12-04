package cli

import (
	"bytes"
	"strings"
	"testing"
)

func run(args ...string) (int, string, string) {
	var out, errb bytes.Buffer
	code := Run(args, &out, &errb)
	return code, out.String(), errb.String()
}

func TestHelp(t *testing.T) {
	for _, a := range []string{"--help", "-h", "help"} {
		code, out, _ := run(a)
		if code != 0 {
			t.Errorf("%s: exit %d, want 0", a, code)
		}
		if !strings.Contains(out, "Usage:") {
			t.Errorf("%s: usage missing from stdout: %q", a, out)
		}
	}
}

func TestVersion(t *testing.T) {
	code, out, _ := run("version")
	if code != 0 {
		t.Fatalf("exit %d, want 0", code)
	}
	if !strings.Contains(out, Version) {
		t.Errorf("version output %q lacks %q", out, Version)
	}
}

func TestStubsNotImplemented(t *testing.T) {
	for _, c := range []string{"check", "scan", "score", "map"} {
		code, out, errs := run(c, "example.com")
		if code != 2 {
			t.Errorf("%s: exit %d, want 2", c, code)
		}
		if out != "" {
			t.Errorf("%s: unexpected stdout %q", c, out)
		}
		if !strings.Contains(errs, "not implemented yet") {
			t.Errorf("%s: stderr %q lacks not-implemented message", c, errs)
		}
	}
}

func TestUnknownCommand(t *testing.T) {
	code, _, errs := run("bogus")
	if code != 2 {
		t.Errorf("exit %d, want 2", code)
	}
	if !strings.Contains(errs, "unknown command") || !strings.Contains(errs, "Usage:") {
		t.Errorf("stderr %q lacks unknown-command message and usage", errs)
	}
}

func TestNoArgs(t *testing.T) {
	code, _, errs := run()
	if code != 2 || !strings.Contains(errs, "Usage:") {
		t.Errorf("exit %d, stderr %q", code, errs)
	}
}
