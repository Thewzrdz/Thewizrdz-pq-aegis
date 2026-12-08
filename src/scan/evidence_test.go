package scan

import (
	"strings"
	"testing"
	"unicode/utf8"
)

func findingsFor(t *testing.T, name, content string) *Result {
	t.Helper()
	root := t.TempDir()
	put(t, root, name, content)
	res, err := Run(root, Options{Now: fixedNow})
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func evidenceOf(t *testing.T, res *Result, rule string) string {
	t.Helper()
	for _, f := range res.Findings {
		if f.Rule == rule {
			return f.Evidence
		}
	}
	t.Fatalf("no %s finding in %+v", rule, res.Findings)
	return ""
}

// Evidence is the trimmed source line, not a regex match that stops in the
// middle of a call. On main it was "rsa.GenerateKey(rand.Reader, 2048", and
// for list rules it was only the algorithm name ("AES").
func TestEvidenceIsTheTrimmedSourceLine(t *testing.T) {
	res := findingsFor(t, "main.go", "package main\n\n\tkey, err := rsa.GenerateKey(rand.Reader,   2048)  \n")
	if got, want := evidenceOf(t, res, "go-rsa-generate"), "key, err := rsa.GenerateKey(rand.Reader, 2048)"; got != want {
		t.Errorf("evidence %q, want %q", got, want)
	}
	res = findingsFor(t, "nginx.conf", "  ssl_ciphers ECDHE-RSA-AES128-GCM-SHA256;\n")
	if got, want := evidenceOf(t, res, "nginx-ssl-ciphers"), "ssl_ciphers ECDHE-RSA-AES128-GCM-SHA256;"; got != want {
		t.Errorf("evidence %q, want %q", got, want)
	}
}

// A long line is cut at rune boundaries around the match, with a visible
// ellipsis on each cut side, and never splits a multi-byte character.
func TestEvidenceLongLineKeepsTheMatchAndValidUTF8(t *testing.T) {
	line := strings.Repeat("\u00e9\u4e16 ", 200) + "h := md5.New() " + strings.Repeat("\u00e9\u4e16 ", 200)
	ev := evidenceOf(t, findingsFor(t, "a.go", line+"\n"), "go-md5")
	if !utf8.ValidString(ev) {
		t.Errorf("evidence is not valid UTF-8: %q", ev)
	}
	if !strings.Contains(ev, "md5.New()") {
		t.Errorf("evidence lost the match: %q", ev)
	}
	if !strings.HasPrefix(ev, "...") || !strings.HasSuffix(ev, "...") {
		t.Errorf("cut evidence is not marked with ellipses: %q", ev)
	}
	if n := utf8.RuneCountInString(ev); n > 120+6 {
		t.Errorf("evidence is %d runes", n)
	}
}

// Long base64 or hex runs on a matching line are not copied into findings.
func TestEvidenceRedactsKeyMaterial(t *testing.T) {
	secret := strings.Repeat("QUJDREVGR0hJSktMTU5PUFFSU1RVVldY", 3)
	ev := evidenceOf(t, findingsFor(t, "a.go", `k := aes.NewCipher(decode("`+secret+`"))`+"\n"), "go-aes")
	if strings.Contains(ev, secret[:40]) || !strings.Contains(ev, "[redacted]") {
		t.Errorf("evidence carries the secret: %q", ev)
	}
}

// Lines over the line cap are not scanned, but that is reported. On main
// they were skipped silently.
func TestLongLineSkipIsReported(t *testing.T) {
	text := "h := md5.New()\n" + strings.Repeat("x", 5000) + "\nsha1.New()\n" + strings.Repeat("y", 5000) + "\n"
	res := findingsFor(t, "a.go", text)
	if len(res.Findings) != 2 {
		t.Errorf("findings %+v, want md5 and sha1", res.Findings)
	}
	found := false
	for _, w := range res.Warnings {
		if strings.Contains(w, "a.go") && strings.Contains(w, "2 line(s)") && strings.Contains(w, "line 2") {
			found = true
		}
	}
	if !found {
		t.Errorf("no warning about the long lines: %q", res.Warnings)
	}
}
