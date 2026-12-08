package check

import (
	"crypto"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"testing"
	"time"
)

// This file builds loopback TLS 1.3 servers with ML-DSA-65 leaf certificates.
// All keys are generated at test time and never leave memory. It uses only
// the public API that existed before the H1 fix, so it also compiles on the
// old tree, where TestMLDSAUntrustedIsNotPQReady fails.

// mldsaCA is a test certificate authority with an ML-DSA-65 key.
type mldsaCA struct {
	cert *x509.Certificate
	key  *mldsa.PrivateKey
}

func newMLDSACA(t *testing.T) *mldsaCA {
	t.Helper()
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(100),
		Subject:               pkix.Name{CommonName: "aegis test ML-DSA CA"},
		NotBefore:             time.Now().Add(-48 * time.Hour),
		NotAfter:              time.Now().Add(48 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.PublicKey(), key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &mldsaCA{cert: cert, key: key}
}

func (ca *mldsaCA) pool() *x509.CertPool {
	p := x509.NewCertPool()
	p.AddCert(ca.cert)
	return p
}

// mldsaLeaf makes an ML-DSA-65 leaf for 127.0.0.1 valid between notBefore
// and notAfter. With a nil ca it is self-signed.
func mldsaLeaf(t *testing.T, ca *mldsaCA, notBefore, notAfter time.Time) tls.Certificate {
	t.Helper()
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(7),
		Subject:      pkix.Name{CommonName: "aegis test ML-DSA leaf"},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	parent, signer := tmpl, crypto.Signer(key)
	if ca != nil {
		parent, signer = ca.cert, ca.key
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, key.PublicKey(), signer)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// mldsaServer serves cert over TLS 1.3 with the hybrid group enabled.
func mldsaServer(t *testing.T, cert tls.Certificate) Target {
	t.Helper()
	cfg := &tls.Config{
		Certificates:     []tls.Certificate{cert},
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
	return addrTarget(t, ln.Addr())
}

// H1: a self-signed ML-DSA certificate must not earn PQ-READY. The old code
// returned PQ-READY here because it never looked at chain_verified.
func TestMLDSAUntrustedIsNotPQReady(t *testing.T) {
	now := time.Now()
	cases := []struct {
		name     string
		notAfter time.Time
		expired  bool
	}{
		{"self-signed, valid dates", now.Add(24 * time.Hour), false},
		{"self-signed, expired", now.Add(-time.Hour), true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			tg := mldsaServer(t, mldsaLeaf(t, nil, now.Add(-48*time.Hour), c.notAfter))
			res, err := CheckTLS(tg, testOpts)
			if err != nil {
				t.Fatal(err)
			}
			cert := res.TLS.Certificate
			if cert == nil || cert.Classification != ClassPostQuantum {
				t.Fatalf("test setup: certificate not seen as ML-DSA: %+v (hybrid: %+v, classical: %+v)", cert, res.TLS.HybridHandshake, res.TLS.ClassicalHandshake)
			}
			if !res.TLS.HybridNegotiated {
				t.Fatalf("test setup: hybrid not negotiated: %+v", res.TLS.HybridHandshake)
			}
			if cert.ChainVerified || cert.Expired != c.expired {
				t.Errorf("chain_verified=%v expired=%v, want false and %v", cert.ChainVerified, cert.Expired, c.expired)
			}
			if res.Verdict != Partial {
				t.Errorf("verdict %s, want PARTIAL (reason: %s)", res.Verdict, res.VerdictReason)
			}
		})
	}
}
