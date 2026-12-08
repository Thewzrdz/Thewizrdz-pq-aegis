package check

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"strconv"
	"testing"
	"time"
)

// selfSigned makes an in-memory ECDSA P-256 certificate for 127.0.0.1.
// The private key never leaves memory.
func selfSigned(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "aegis test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(48 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// tlsServer starts a loopback TLS server and returns its target.
func tlsServer(t *testing.T, cfg *tls.Config) Target {
	t.Helper()
	cfg.Certificates = []tls.Certificate{selfSigned(t)}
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
	return addrTarget(t, ln.Addr())
}

func addrTarget(t *testing.T, a net.Addr) Target {
	t.Helper()
	host, port, _ := net.SplitHostPort(a.String())
	p, _ := strconv.Atoi(port)
	return Target{Host: host, Port: p}
}

var testOpts = Options{Timeout: 5 * time.Second}

func TestTLSHybridCapableServer(t *testing.T) {
	tg := tlsServer(t, &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519}})
	res, err := CheckTLS(tg, testOpts)
	if err != nil {
		t.Fatal(err)
	}
	d := res.TLS
	if res.Verdict != Partial {
		t.Errorf("verdict %s, want PARTIAL (%s)", res.Verdict, res.VerdictReason)
	}
	if !d.HybridNegotiated || !d.HybridHandshake.Succeeded || d.HybridHandshake.NegotiatedGroup != "X25519MLKEM768" {
		t.Errorf("hybrid handshake: %+v", d.HybridHandshake)
	}
	if d.HybridHandshake.TLSVersion != "TLS 1.3" || d.HybridHandshake.CipherSuite == "" {
		t.Errorf("version/cipher: %+v", d.HybridHandshake)
	}
	if !d.ClassicalHandshake.Succeeded || d.ClassicalHandshake.NegotiatedGroup != "x25519" {
		t.Errorf("classical handshake: %+v", d.ClassicalHandshake)
	}
	c := d.Certificate
	if c == nil {
		t.Fatal("no certificate reported")
	}
	if c.SignatureAlgorithm != "ECDSA-SHA256" || c.SignatureOID != "1.2.840.10045.4.3.2" {
		t.Errorf("signature: %q %q", c.SignatureAlgorithm, c.SignatureOID)
	}
	if c.PublicKeyAlgorithm != "ECDSA P-256" || c.PublicKeyBits != 256 || c.PublicKeyOID != "1.2.840.10045.2.1" {
		t.Errorf("public key: %q %d %q", c.PublicKeyAlgorithm, c.PublicKeyBits, c.PublicKeyOID)
	}
	if c.Classification != ClassClassical || c.Expired {
		t.Errorf("classification %q expired %v", c.Classification, c.Expired)
	}
	if c.NotAfter.Before(time.Now().Add(24 * time.Hour)) {
		t.Errorf("NotAfter %v", c.NotAfter)
	}
	if c.ChainVerified || c.ChainError == "" {
		t.Errorf("self-signed chain must be reported as not verified, got %+v", c)
	}
	if len(res.Notes) == 0 {
		t.Error("expected a note about the unverified chain")
	}
}

func TestTLSClassicalOnlyServer(t *testing.T) {
	tg := tlsServer(t, &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256}})
	res, err := CheckTLS(tg, testOpts)
	if err != nil {
		t.Fatal(err)
	}
	if res.Verdict != NotReady {
		t.Errorf("verdict %s, want NOT-READY", res.Verdict)
	}
	d := res.TLS
	if d.HybridNegotiated || d.HybridHandshake.Succeeded || d.HybridHandshake.Error == "" {
		t.Errorf("hybrid handshake should fail with an error: %+v", d.HybridHandshake)
	}
	if !d.ClassicalHandshake.Succeeded || d.ClassicalHandshake.NegotiatedGroup != "x25519" || d.ClassicalHandshake.TLSVersion != "TLS 1.3" {
		t.Errorf("classical: %+v", d.ClassicalHandshake)
	}
	if d.Certificate == nil {
		t.Error("certificate facts should still be collected from the classical handshake")
	}
}

func TestTLS12OnlyServer(t *testing.T) {
	tg := tlsServer(t, &tls.Config{MaxVersion: tls.VersionTLS12})
	res, err := CheckTLS(tg, testOpts)
	if err != nil {
		t.Fatal(err)
	}
	if res.Verdict != NotReady {
		t.Errorf("verdict %s, want NOT-READY", res.Verdict)
	}
	c := res.TLS.ClassicalHandshake
	if !c.Succeeded || c.TLSVersion != "TLS 1.2" {
		t.Errorf("classical: %+v", c)
	}
	if res.TLS.HybridNegotiated {
		t.Error("hybrid must not be negotiated on TLS 1.2")
	}
}

func TestTLSNotATLSService(t *testing.T) {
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
				c.Write([]byte("HTTP/1.1 400 Bad Request\r\n\r\n"))
				time.Sleep(200 * time.Millisecond)
				c.Close()
			}()
		}
	}()
	res, err := CheckTLS(addrTarget(t, ln.Addr()), testOpts)
	ce, ok := err.(*CheckError)
	if !ok || ce.Kind != KindNotService {
		t.Fatalf("err = %v, want not-a-service", err)
	}
	if res.Verdict != NotChecked {
		t.Errorf("verdict %s, want NOT-CHECKED", res.Verdict)
	}
}

func TestClassifyCertificate(t *testing.T) {
	cases := []struct {
		name, sig, key string
		pub            x509.PublicKeyAlgorithm
		want           string
	}{
		{"mldsa65", "2.16.840.1.101.3.4.3.18", "2.16.840.1.101.3.4.3.18", x509.UnknownPublicKeyAlgorithm, ClassPostQuantum},
		{"mldsa44", "2.16.840.1.101.3.4.3.17", "2.16.840.1.101.3.4.3.17", x509.UnknownPublicKeyAlgorithm, ClassPostQuantum},
		{"mldsa87", "2.16.840.1.101.3.4.3.19", "2.16.840.1.101.3.4.3.19", x509.UnknownPublicKeyAlgorithm, ClassPostQuantum},
		{"ecdsa", "1.2.840.10045.4.3.2", "1.2.840.10045.2.1", x509.ECDSA, ClassClassical},
		{"rsa", "1.2.840.113549.1.1.11", "1.2.840.113549.1.1.1", x509.RSA, ClassClassical},
		{"ed25519", "1.3.101.112", "1.3.101.112", x509.Ed25519, ClassClassical},
		{"classical key pq sig", "2.16.840.1.101.3.4.3.18", "1.2.840.10045.2.1", x509.ECDSA, ClassMixed},
		{"pq key classical sig", "1.2.840.10045.4.3.2", "2.16.840.1.101.3.4.3.18", x509.UnknownPublicKeyAlgorithm, ClassMixed},
		{"unverified OID is never pq", "2.16.840.1.101.3.4.3.99", "2.16.840.1.101.3.4.3.99", x509.UnknownPublicKeyAlgorithm, ClassUnknown},
		{"slh-dsa not in verified set", "2.16.840.1.101.3.4.3.20", "2.16.840.1.101.3.4.3.20", x509.UnknownPublicKeyAlgorithm, ClassUnknown},
	}
	for _, c := range cases {
		if got := ClassifyCertificate(c.sig, c.key, c.pub); got != c.want {
			t.Errorf("%s: got %s, want %s", c.name, got, c.want)
		}
	}
}

func TestTLSVerdict(t *testing.T) {
	id := uint16(groupX25519MLKEM768)
	hyb := Handshake{Succeeded: true, NegotiatedGroup: "X25519MLKEM768", NegotiatedGroupID: &id}
	cases := []struct {
		name string
		d    TLSDetails
		want Verdict
	}{
		{"pq cert, verified chain, not expired", TLSDetails{HybridHandshake: hyb, HybridNegotiated: true, Certificate: &Certificate{Classification: ClassPostQuantum, ChainVerified: true}}, PQReady},
		// H1: an ML-DSA leaf only counts when a client would trust it.
		{"pq cert, chain not verified", TLSDetails{HybridHandshake: hyb, HybridNegotiated: true, Certificate: &Certificate{Classification: ClassPostQuantum, ChainError: "x509: certificate signed by unknown authority"}}, Partial},
		{"pq cert, expired", TLSDetails{HybridHandshake: hyb, HybridNegotiated: true, Certificate: &Certificate{Classification: ClassPostQuantum, ChainVerified: true, Expired: true}}, Partial},
		{"pq cert, expired and not verified", TLSDetails{HybridHandshake: hyb, HybridNegotiated: true, Certificate: &Certificate{Classification: ClassPostQuantum, Expired: true}}, Partial},
		{"classical cert", TLSDetails{HybridHandshake: hyb, HybridNegotiated: true, Certificate: &Certificate{Classification: ClassClassical}}, Partial},
		{"mixed cert", TLSDetails{HybridHandshake: hyb, HybridNegotiated: true, Certificate: &Certificate{Classification: ClassMixed}}, Partial},
		{"unknown cert", TLSDetails{HybridHandshake: hyb, HybridNegotiated: true, Certificate: &Certificate{Classification: ClassUnknown}}, Partial},
		{"no cert", TLSDetails{HybridHandshake: hyb, HybridNegotiated: true}, Partial},
		{"hybrid failed", TLSDetails{HybridHandshake: Handshake{Error: "x"}}, NotReady},
	}
	for _, c := range cases {
		if got, _ := tlsVerdict(&c.d); got != c.want {
			t.Errorf("%s: got %s, want %s", c.name, got, c.want)
		}
	}
}

func TestCertOIDsReadFromDER(t *testing.T) {
	cert := selfSigned(t)
	c, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	sig, key := certOIDs(c)
	if sig != "1.2.840.10045.4.3.2" || key != "1.2.840.10045.2.1" {
		t.Errorf("oids %q %q", sig, key)
	}
}

func TestGroupName(t *testing.T) {
	for id, want := range map[uint16]string{4588: "X25519MLKEM768", 29: "x25519", 23: "secp256r1", 0: "none", 0xfe00: "unknown (0xfe00)"} {
		if got := GroupName(id); got != want {
			t.Errorf("GroupName(%d) = %q, want %q", id, got, want)
		}
	}
	if int(tls.X25519MLKEM768) != groupX25519MLKEM768 {
		t.Errorf("Go's X25519MLKEM768 = %d, table says %d", tls.X25519MLKEM768, groupX25519MLKEM768)
	}
}
