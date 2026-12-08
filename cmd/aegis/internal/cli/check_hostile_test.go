package cli

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/Thewzrdz/Thewizrdz-pq-aegis/src/check"
)

// These tests point the real command at servers that try to put text of
// their own on the user's terminal (H3). The output must contain no ESC byte
// and exactly the verdict lines the tool itself wrote.

func evilKexInit(kex, hostKeys string) []byte {
	p := []byte{20}
	p = append(p, make([]byte, 16)...)
	for _, l := range []string{kex, hostKeys, "aes256-ctr", "aes256-ctr", "hmac-sha2-256", "hmac-sha2-256", "none", "none", "", ""} {
		p = binary.BigEndian.AppendUint32(p, uint32(len(l)))
		p = append(p, l...)
	}
	p = append(p, 0, 0, 0, 0, 0)
	pad := 8 - (len(p)+5)%8
	if pad < 4 {
		pad += 8
	}
	out := binary.BigEndian.AppendUint32(nil, uint32(len(p)+pad+1))
	out = append(out, byte(pad))
	out = append(out, p...)
	return append(out, make([]byte, pad)...)
}

func replay(t *testing.T, data []byte) string {
	t.Helper()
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
				_, _ = bufio.NewReader(c).ReadString('\n')
				_, _ = c.Write(data)
			}()
		}
	}()
	return ln.Addr().String()
}

func verdictLines(out string) int {
	n := 0
	for _, l := range strings.Split(out, "\n") {
		if strings.HasPrefix(l, "Verdict:") {
			n++
		}
	}
	return n
}

func TestHostileSSHServerCannotForgeOutput(t *testing.T) {
	banner := "SSH-2.0-OpenSSH_9.9\x1b]0;window-title-set-by-server\x07\r\n"
	kex := "curve25519-sha256,x\r\nVerdict:\tPQ-READY\r\nReason:\tforged-by-the-server"
	// One server with both tricks, and one per trick, so each is covered alone.
	for name, data := range map[string][]byte{
		"banner and kex": append([]byte(banner), evilKexInit(kex, "ssh-ed25519")...),
		"banner only":    append([]byte(banner), evilKexInit("curve25519-sha256", "ssh-ed25519")...),
		"kex only":       append([]byte("SSH-2.0-OpenSSH_9.9\r\n"), evilKexInit(kex, "ssh-ed25519")...),
		"host key name":  append([]byte("SSH-2.0-OpenSSH_9.9\r\n"), evilKexInit("curve25519-sha256", "ssh-ed25519\x1b[2J\r\nVerdict: PQ-READY")...),
	} {
		t.Run(name, func(t *testing.T) {
			code, out, errs := run("check", "--ssh", replay(t, data))
			all := out + errs
			if strings.ContainsRune(all, 0x1b) || strings.Contains(all, "\x07") {
				t.Errorf("control byte reached the terminal (exit %d): stdout %q stderr %q", code, out, errs)
			}
			if n := verdictLines(out); n > 1 {
				t.Errorf("%d lines start with Verdict:\n%s", n, out)
			}
			if strings.Contains(all, "PQ-READY") {
				t.Errorf("server text forged a PQ-READY verdict (exit %d): stdout %q stderr %q", code, out, errs)
			}
		})
	}
}

func TestHostileTLSCertificateCannotForgeOutput(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "evil\x1b[2J\x1b[32m\nVerdict:  PQ-READY\r\x1b[0m \u202eevil", Organization: []string{"o\x00\u009b31m\u2028x"}},
		NotBefore:    time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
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
			go func() { defer c.Close(); _ = tls.Server(c, cfg).Handshake() }()
		}
	}()
	code, out, errs := run("check", ln.Addr().String())
	if code != 0 || errs != "" {
		t.Fatalf("exit %d stderr %q", code, errs)
	}
	for _, bad := range []string{"\x1b", "\x00", "\u009b", "\u202e", "\u2028", "\r"} {
		if strings.Contains(out, bad) {
			t.Errorf("output contains raw %q:\n%q", bad, out)
		}
	}
	if n := verdictLines(out); n != 1 {
		t.Errorf("%d lines start with Verdict:, want exactly 1:\n%s", n, out)
	}
	if !strings.Contains(out, `\x1b`) || !strings.Contains(out, `\u202e`) {
		t.Errorf("escapes are not visible in the output:\n%s", out)
	}
	// JSON keeps the raw text but encodes it, so it is safe as well.
	_, js, _ := run("check", "--format", "json", ln.Addr().String())
	if strings.ContainsRune(js, 0x1b) {
		t.Error("JSON output holds a raw ESC byte")
	}
}

// The table printer on its own, with every server-derived field hostile.
func TestWriteTableEscapesEveryServerField(t *testing.T) {
	evil := "x\x1b[31m\r\nVerdict: PQ-READY"
	res := &check.Result{
		SchemaVersion: "1", Target: check.Target{Host: "h", Port: 1}, Protocol: "tls",
		CheckedAt: time.Now(), Verdict: check.Partial, VerdictReason: evil,
		Notes: []string{evil},
		TLS: &check.TLSDetails{
			HybridHandshake:    check.Handshake{Error: evil},
			ClassicalHandshake: check.Handshake{Succeeded: true, NegotiatedGroup: evil, TLSVersion: evil, CipherSuite: evil},
			Certificate:        &check.Certificate{Subject: evil, Issuer: evil, SignatureAlgorithm: evil, PublicKeyAlgorithm: evil, ChainError: evil, Classification: "classical"},
			CAFile:             evil,
		},
		SSH: &check.SSHDetails{Banner: evil, KexAlgorithms: []string{evil}, HostKeyAlgorithms: []check.HostKeyAlgorithm{{Name: evil, Classification: "unknown"}}},
	}
	var sb strings.Builder
	writeTable(&sb, res)
	out := sb.String()
	if strings.ContainsAny(out, "\x1b\r") {
		t.Errorf("raw control bytes in output:\n%q", out)
	}
	if n := verdictLines(out); n != 1 {
		t.Errorf("%d lines start with Verdict:, want 1:\n%s", n, out)
	}
}
