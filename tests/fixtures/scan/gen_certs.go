//go:build ignore

// gen_certs regenerates the public certificate fixtures in testdata/tree/certs.
// Run it from this directory with: go run gen_certs.go
//
// Every key is generated in memory, used to sign one throwaway certificate, and
// discarded. Only public data (certificates, one public key, one CSR) is
// written. No private key is ever written to disk by this program.
package main

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"log"
	"math/big"
	"os"
	"path/filepath"
	"time"
)

const dir = "testdata/tree/certs"

func tmpl(cn string, serial int64, from, to time.Time) *x509.Certificate {
	return &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject:      pkix.Name{CommonName: cn, Organization: []string{"aegis test fixtures (not real)"}},
		NotBefore:    from, NotAfter: to,
	}
}

func write(name, typ string, der []byte) {
	b := pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der})
	if err := os.WriteFile(filepath.Join(dir, name), b, 0o644); err != nil {
		log.Fatal(err)
	}
}

func cert(name, cn string, serial int64, from, to time.Time, pub crypto.PublicKey, signer crypto.Signer, der bool) {
	b, err := x509.CreateCertificate(rand.Reader, tmpl(cn, serial, from, to), tmpl(cn, serial, from, to), pub, signer)
	if err != nil {
		log.Fatal(err)
	}
	if der {
		if err := os.WriteFile(filepath.Join(dir, name), b, 0o644); err != nil {
			log.Fatal(err)
		}
		return
	}
	write(name, "CERTIFICATE", b)
}

func main() {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		log.Fatal(err)
	}
	from := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	to := time.Date(2036, 1, 1, 0, 0, 0, 0, time.UTC)

	rk, _ := rsa.GenerateKey(rand.Reader, 2048)
	cert("rsa2048.crt.pem", "aegis-test-rsa2048", 1, from, to, &rk.PublicKey, rk, false)

	ek, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	cert("ecdsa-p256.pem", "aegis-test-ecdsa-p256", 2, from, to, &ek.PublicKey, ek, false)

	e3, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	cert("ecdsa-p384-expired.crt", "aegis-test-ecdsa-p384-expired", 3,
		time.Date(2019, 1, 1, 0, 0, 0, 0, time.UTC), time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC), &e3.PublicKey, e3, false)

	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	cert("ed25519.der", "aegis-test-ed25519", 4, from, to, pub, priv, true)

	r3, _ := rsa.GenerateKey(rand.Reader, 3072)
	der, _ := x509.MarshalPKIXPublicKey(&r3.PublicKey)
	write("rsa3072.pub.pem", "PUBLIC KEY", der)

	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "aegis-test-csr"}}, ek)
	if err != nil {
		log.Fatal(err)
	}
	write("request.csr", "CERTIFICATE REQUEST", csr)
}
