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
	"strings"
	"testing"
	"time"
)

// A hostile file of a few hundred KiB must not stall the scan. On main the
// PEM loop restarted pem.Decode at every "-----BEGIN " marker and counted
// lines from the start of the file for every block, both quadratic: about
// 1.1s for 10,000 bad markers and 9.4s for 80,000 empty blocks, growing 4x
// per doubling. The limits below are far above the linear cost (milliseconds)
// and far below the quadratic one.
func TestScanPEMIsNotQuadratic(t *testing.T) {
	if testing.Short() {
		t.Skip("slow on unfixed code")
	}
	rs := testRules(t)
	for name, data := range map[string][]byte{
		"bad markers":  bytes.Repeat([]byte("-----BEGIN X\n"), 60000),
		"empty blocks": bytes.Repeat([]byte("-----BEGIN A-----\n-----END A-----\n"), 120000),
	} {
		start := time.Now()
		rs.scanPEM("a.pem", data, fixedNow)
		if d := time.Since(start); d > 5*time.Second {
			t.Errorf("%s (%d bytes): scanPEM took %v", name, len(data), d)
		}
	}
}

// Line numbers of PEM blocks are still right after the rewrite, including
// after malformed blocks and blocks that pem.Decode skips.
func TestScanPEMLineNumbers(t *testing.T) {
	rs := testRules(t)
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "x"},
		NotBefore: fixedNow.Add(-time.Hour), NotAfter: fixedNow.Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	cert := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	text := "line1\n-----BEGIN BROKEN\n\n" + cert + "-----BEGIN NOEND-----\nAAAA\n" + cert + "x\n" + cert
	fs, _ := rs.scanPEM("a.pem", []byte(text), fixedNow)
	var got []int
	for _, f := range fs {
		got = append(got, f.Line)
	}
	n := strings.Count(cert, "\n")
	want := []int{4, 4 + n + 2, 4 + 2*n + 3}
	if len(got) != 3 || got[0] != want[0] || got[1] != want[1] || got[2] != want[2] {
		t.Errorf("lines %v, want %v", got, want)
	}
}
