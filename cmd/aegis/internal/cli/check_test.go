package cli

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func tlsServer(t *testing.T, curves []tls.CurveID) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "aegis test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}, CurvePreferences: curves}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(5 * time.Second))
				_ = tls.Server(c, cfg).Handshake()
			}()
		}
	}()
	return ln.Addr().String()
}

func TestCheckExitCodes(t *testing.T) {
	hybrid := tlsServer(t, []tls.CurveID{tls.X25519MLKEM768, tls.X25519})
	classical := tlsServer(t, []tls.CurveID{tls.X25519, tls.CurveP256})
	cases := []struct {
		name string
		addr string
		args []string
		want int
	}{
		{"hybrid never", hybrid, nil, 0},
		{"hybrid not-ready", hybrid, []string{"--fail-on", "not-ready"}, 0},
		{"hybrid partial", hybrid, []string{"--fail-on=partial"}, 1}, // classical cert => PARTIAL
		{"classical never", classical, nil, 0},
		{"classical not-ready", classical, []string{"--fail-on", "not-ready"}, 1},
		{"classical partial", classical, []string{"--fail-on", "partial"}, 1},
		{"classical never explicit", classical, []string{"--fail-on", "never"}, 0},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			// flags after the target must work too
			code, out, errs := run(append([]string{"check", c.addr}, c.args...)...)
			if code != c.want {
				t.Errorf("exit %d, want %d; stdout %q stderr %q", code, c.want, out, errs)
			}
			if !strings.Contains(out, "Verdict:") {
				t.Errorf("no verdict in table output: %q", out)
			}
		})
	}
}

func TestCheckJSON(t *testing.T) {
	addr := tlsServer(t, []tls.CurveID{tls.X25519MLKEM768, tls.X25519})
	code, out, errs := run("check", "--format", "json", addr)
	if code != 0 || errs != "" {
		t.Fatalf("exit %d stderr %q", code, errs)
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(out), &m); err != nil {
		t.Fatalf("invalid JSON: %v\n%s", err, out)
	}
	if m["schema_version"] != "1" || m["verdict"] != "PARTIAL" || m["protocol"] != "tls" {
		t.Errorf("unexpected JSON: %v", m)
	}
	tl := m["tls"].(map[string]any)
	h := tl["hybrid_handshake"].(map[string]any)
	if h["negotiated_group"] != "X25519MLKEM768" || h["tls_version"] != "TLS 1.3" || tl["hybrid_negotiated"] != true {
		t.Errorf("hybrid_handshake: %v", h)
	}
	cert := tl["certificate"].(map[string]any)
	for _, k := range []string{"signature_algorithm", "public_key_algorithm", "public_key_bits", "not_after", "chain_verified", "classification"} {
		if _, ok := cert[k]; !ok {
			t.Errorf("certificate lacks %q", k)
		}
	}
}

func TestCheckSSHFlag(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "..", "..", "tests", "fixtures", "ssh", "github-no-hybrid-derived.bin"))
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(5 * time.Second))
				_, _ = bufio.NewReader(c).ReadString('\n')
				_, _ = c.Write(data)
			}()
		}
	}()
	code, out, errs := run("check", "--ssh", "--fail-on", "not-ready", ln.Addr().String())
	if code != 1 {
		t.Fatalf("exit %d stderr %q", code, errs)
	}
	for _, want := range []string{"NOT-READY", "SSH", "OFFERS", "curve25519-sha256"} {
		if !strings.Contains(out, want) {
			t.Errorf("table output lacks %q:\n%s", want, out)
		}
	}
}

func TestCheckCannotRun(t *testing.T) {
	// refused
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := ln.Addr().String()
	ln.Close()
	code, out, errs := run("check", addr)
	if code != 3 || out != "" || !strings.Contains(errs, "not checked") || !strings.Contains(errs, "refused") || strings.Count(strings.TrimSpace(errs), "\n") != 0 {
		t.Errorf("refused: exit %d stdout %q stderr %q", code, out, errs)
	}
	// bad hostname
	code, _, errs = run("check", "--fail-on", "partial", "nonexistent.invalid")
	if code != 3 || !strings.Contains(errs, "cannot resolve host") {
		t.Errorf("bad host: exit %d stderr %q", code, errs)
	}
	// timeout
	sl, _ := net.Listen("tcp", "127.0.0.1:0")
	defer sl.Close()
	go func() {
		for {
			c, err := sl.Accept()
			if err != nil {
				return
			}
			defer c.Close()
		}
	}()
	code, _, errs = run("check", "--timeout", "300ms", sl.Addr().String())
	if code != 3 || !strings.Contains(errs, "timed out") {
		t.Errorf("timeout: exit %d stderr %q", code, errs)
	}
	// JSON mode still emits a NOT-CHECKED document
	code, out, _ = run("check", "--format", "json", "nonexistent.invalid")
	var m map[string]any
	if code != 3 || json.Unmarshal([]byte(out), &m) != nil || m["verdict"] != "NOT-CHECKED" {
		t.Errorf("json not-checked: exit %d out %q", code, out)
	}
}

func TestCheckUsageErrors(t *testing.T) {
	for _, args := range [][]string{
		{"check"},
		{"check", "a", "b"},
		{"check", "--format", "xml", "a"},
		{"check", "--fail-on", "sometimes", "a"},
		{"check", "--bogus", "a"},
		{"check", "--timeout", "0s", "a"},
		{"check", "--timeout", "soon", "a"},
		{"check", "https://example.com"},
		{"check", "example.com:99999"},
	} {
		code, out, errs := run(args...)
		if code != 2 || out != "" || errs == "" {
			t.Errorf("%v: exit %d stdout %q stderr %q", args, code, out, errs)
		}
	}
	if code, out, _ := run("check", "--help"); code != 0 || !strings.Contains(out, "--fail-on") {
		t.Errorf("check --help: %d %q", code, out)
	}
}
