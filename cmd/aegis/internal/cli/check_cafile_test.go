package cli

import (
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// mldsaPKI returns the address of a loopback TLS 1.3 server (hybrid group
// enabled) with an ML-DSA-65 leaf for 127.0.0.1, and the PEM of the test CA
// that issued it. Keys are generated here and never written out; only the
// CA certificate is.
func mldsaPKI(t *testing.T, notBefore, notAfter time.Time, selfSigned bool) (addr string, caPEM []byte) {
	t.Helper()
	caKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "aegis cli test CA"},
		NotBefore: time.Now().Add(-48 * time.Hour), NotAfter: time.Now().Add(48 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, caKey.PublicKey(), caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, _ := x509.ParseCertificate(caDER)
	leafKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "aegis cli test leaf"},
		NotBefore: notBefore, NotAfter: notAfter,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
	}
	parent, signer := caCert, any(caKey)
	if selfSigned {
		parent, signer = leafTmpl, any(leafKey)
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, parent, leafKey.PublicKey(), signer)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &tls.Config{
		Certificates:     []tls.Certificate{{Certificate: [][]byte{leafDER}, PrivateKey: leafKey}},
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519},
	}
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
	return ln.Addr().String(), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
}

// H1 through the command: an ML-DSA leaf that no client would trust must not
// give PQ-READY, so --fail-on partial must trip. On the old tree this exits 0.
func TestCheckUntrustedMLDSAIsNotPQReady(t *testing.T) {
	now := time.Now()
	for name, c := range map[string]struct {
		notAfter   time.Time
		selfSigned bool
	}{
		"self-signed":         {now.Add(24 * time.Hour), true},
		"self-signed expired": {now.Add(-time.Hour), true},
		"unknown CA":          {now.Add(24 * time.Hour), false},
	} {
		t.Run(name, func(t *testing.T) {
			addr, _ := mldsaPKI(t, now.Add(-48*time.Hour), c.notAfter, c.selfSigned)
			code, out, errs := run("check", "--fail-on", "partial", addr)
			if code != 1 || !strings.Contains(out, "Verdict:  PARTIAL") {
				t.Errorf("exit %d, want 1 with PARTIAL; stdout %q stderr %q", code, out, errs)
			}
		})
	}
}

func TestCheckCAFile(t *testing.T) {
	now := time.Now()
	addr, caPEM := mldsaPKI(t, now.Add(-time.Hour), now.Add(24*time.Hour), false)
	dir := t.TempDir()
	caFile := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(caFile, caPEM, 0o600); err != nil {
		t.Fatal(err)
	}

	code, out, errs := run("check", "--fail-on", "partial", "--ca-file", caFile, addr)
	if code != 0 || !strings.Contains(out, "Verdict:  PQ-READY") {
		t.Fatalf("with --ca-file: exit %d stdout %q stderr %q", code, out, errs)
	}
	if !strings.Contains(out, "trust: system roots + --ca-file "+caFile) {
		t.Errorf("table does not show the extra trust:\n%s", out)
	}

	code, out, _ = run("check", "--format", "json", addr, "--ca-file", caFile)
	var m struct {
		Verdict string `json:"verdict"`
		TLS     struct {
			CAFile      string `json:"ca_file"`
			Certificate struct {
				ChainVerified bool `json:"chain_verified"`
				Expired       bool `json:"expired"`
			} `json:"certificate"`
		} `json:"tls"`
	}
	if err := json.Unmarshal([]byte(out), &m); err != nil || code != 0 {
		t.Fatalf("json: exit %d %v\n%s", code, err, out)
	}
	if m.Verdict != "PQ-READY" || m.TLS.CAFile != caFile || !m.TLS.Certificate.ChainVerified || m.TLS.Certificate.Expired {
		t.Errorf("json: %+v", m)
	}

	// Without the flag the same server is only PARTIAL, and no ca_file is reported.
	code, out, _ = run("check", "--format", "json", "--fail-on", "partial", addr)
	if code != 1 || strings.Contains(out, "ca_file") || !strings.Contains(out, `"verdict": "PARTIAL"`) {
		t.Errorf("without --ca-file: exit %d\n%s", code, out)
	}
}

func TestCheckCAFileUsageErrors(t *testing.T) {
	dir := t.TempDir()
	empty := filepath.Join(dir, "empty.pem")
	notPEM := filepath.Join(dir, "garbage.pem")
	if err := os.WriteFile(empty, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(notPEM, []byte("not a certificate\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, path := range map[string]string{
		"missing file": filepath.Join(dir, "nope.pem"),
		"empty file":   empty,
		"no PEM":       notPEM,
		"empty name":   "",
		"a directory":  dir,
	} {
		code, out, errs := run("check", "--ca-file", path, "127.0.0.1:1")
		if code != 2 || out != "" || !strings.Contains(errs, "--ca-file") {
			t.Errorf("%s: exit %d stdout %q stderr %q, want exit 2 and a --ca-file message", name, code, out, errs)
		}
	}
}
