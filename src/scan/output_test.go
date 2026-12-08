package scan

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"runtime"
	"strings"
	"testing"
	"time"
)

// hostile is text an attacker can place in a scanned file: an OSC title
// change, a screen clear, a carriage return that would let the rest of the
// line overwrite the start of a table row, and a right-to-left override.
const hostile = "\x1b]0;owned\x07\x1b[2J\rFORGED\u202e"

// hostileTree writes files whose names, contents, PEM labels and certificate
// subjects carry terminal control sequences. Keys are generated at run time.
func hostileTree(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	put(t, root, "gen.sh", "openssl genrsa "+hostile+" 2048\n")
	// A PEM label is attacker-chosen; it ends in "PRIVATE KEY" so the key
	// finding reports it as the key format. The body is junk, not a key.
	put(t, root, "label.pem", "-----BEGIN "+hostile+" PRIVATE"+" KEY-----\nAAAA\n-----END "+hostile+" PRIVATE"+" KEY-----\n")
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "evil" + hostile},
		NotBefore:    fixedNow.Add(-time.Hour), NotAfter: fixedNow.Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	put(t, root, "cert.pem", string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})))
	if runtime.GOOS != "windows" {
		// Windows forbids control characters in file names.
		put(t, root, "x"+hostile+"\n.go", "h := md5.New()\n")
	}
	return root
}

func TestTableEscapesHostileStrings(t *testing.T) {
	res, err := Run(hostileTree(t), Options{Now: fixedNow, DisplayRoot: "root" + hostile})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Findings) < 3 {
		t.Fatalf("expected findings from every hostile file, got %+v", res.Findings)
	}
	var b bytes.Buffer
	if err := WriteTable(&b, res); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	for _, bad := range []string{"\x1b", "\x07", "\r", "\u202e"} {
		if strings.Contains(out, bad) {
			t.Errorf("table output contains raw %q:\n%s", bad, out)
		}
	}
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(line, "FORGED") {
			t.Errorf("hostile text started its own output line: %q", line)
		}
	}
	if !strings.Contains(out, `\x1b`) || !strings.Contains(out, `\u202e`) {
		t.Errorf("escapes are not visible in the table:\n%s", out)
	}
}

func TestJSONHasNoRawControlCharacters(t *testing.T) {
	res, err := Run(hostileTree(t), Options{Now: fixedNow})
	if err != nil {
		t.Fatal(err)
	}
	for name, write := range map[string]func(*bytes.Buffer) error{
		"json":      func(b *bytes.Buffer) error { return WriteJSON(b, res) },
		"cyclonedx": func(b *bytes.Buffer) error { return WriteCycloneDX(b, res, "test") },
	} {
		var b bytes.Buffer
		if err := write(&b); err != nil {
			t.Fatal(err)
		}
		for _, c := range b.Bytes() {
			if c < 0x20 && c != '\n' {
				t.Errorf("%s output has raw control byte %#x", name, c)
				break
			}
		}
		if !strings.Contains(b.String(), `\u001b`) {
			t.Errorf("%s output does not carry the escaped ESC", name)
		}
	}
}
