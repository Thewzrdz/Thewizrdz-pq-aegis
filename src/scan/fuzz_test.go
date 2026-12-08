package scan

import (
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
	"unicode/utf8"
)

// fuzzNames picks how scanFile treats the input: as PEM, DER, Go source and
// config. The fuzzer chooses one with a byte.
var fuzzNames = []string{"k.pem", "c.der", "k.key", "a.go", "a.py", "sshd_config", "nginx.conf", "gen.sh", "A.java", "openssl.cnf"}

// fuzzSeeds returns a real certificate and key, generated at test time so no
// key material is committed.
func fuzzSeeds(f *testing.F) (certPEM, certDER, keyPEM []byte) {
	f.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		f.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "fuzz"}, NotBefore: fixedNow, NotAfter: fixedNow.Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		f.Fatal(err)
	}
	pk, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		f.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), der,
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE" + " KEY", Bytes: pk})
}

// FuzzScanFile feeds arbitrary bytes to the per-file scanner, which parses
// PEM, DER and source lines from the scanned tree. It must not panic, and
// what it reports must be bounded, valid UTF-8 and free of key material.
func FuzzScanFile(f *testing.F) {
	rs, err := LoadRules("")
	if err != nil {
		f.Fatal(err)
	}
	certPEM, certDER, keyPEM := fuzzSeeds(f)
	f.Add(uint8(0), certPEM)
	f.Add(uint8(1), certDER)
	f.Add(uint8(0), keyPEM)
	f.Add(uint8(0), append(append([]byte("junk\n-----BEGIN CERTIFICATE-----\n"), certPEM...), "\n-----END"...))
	f.Add(uint8(3), []byte("k, _ := rsa.GenerateKey(rand.Reader, 2048)\nh := md5.New()\n"))
	f.Add(uint8(5), []byte("KexAlgorithms sntrup761x25519-sha512,curve25519-sha256\nCiphers -3des-cbc\n"))
	f.Add(uint8(6), []byte("ssl_ciphers ECDHE-RSA-AES128-GCM-SHA256:!RC4;\nssl_ecdh_curve X25519MLKEM768:X25519;\n"))
	f.Add(uint8(7), []byte("openssl genpkey -algorithm ML-DSA-65 -out k.pem\n"))
	f.Fuzz(func(t *testing.T, sel uint8, data []byte) {
		name := fuzzNames[int(sel)%len(fuzzNames)]
		fs, warns, _ := rs.scanFile(name, data, fixedNow)
		for _, fd := range fs {
			strs := []string{fd.Evidence, fd.Algorithm, fd.Parameter, fd.Note}
			if fd.Certificate != nil {
				strs = append(strs, fd.Certificate.Subject, fd.Certificate.Issuer)
			}
			for _, s := range strs {
				if !utf8.ValidString(s) {
					t.Fatalf("invalid UTF-8 in finding: %q", s)
				}
			}
			if n := utf8.RuneCountInString(fd.Evidence); n > 200 {
				t.Fatalf("evidence of %d runes: %q", n, fd.Evidence)
			}
			if fd.Certificate != nil && !utf8.ValidString(Printable(fd.Certificate.Subject)) {
				t.Fatalf("subject not printable")
			}
			if strings.Contains(fd.Evidence, "PRIVATE"+" KEY-----") {
				t.Fatalf("evidence holds a private key marker: %q", fd.Evidence)
			}
			if fd.Line < 0 {
				t.Fatalf("negative line %d", fd.Line)
			}
		}
		for _, w := range warns {
			if p := Printable(w); strings.ContainsAny(p, "\x1b\r\n\u202e") {
				t.Fatalf("Printable left a control in %q", p)
			}
		}
	})
}

// FuzzPrintable checks that the terminal sanitizer never lets a control,
// format or bidi character, or invalid UTF-8, through.
func FuzzPrintable(f *testing.F) {
	for _, s := range []string{"plain", "a\x1b[31mred", "x\r\ny", "\u202eevil", "\xff\xfe", "tab\tend", "\u0085\u009b", "e\u0301"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		p := Printable(s)
		if !utf8.ValidString(p) {
			t.Fatalf("invalid UTF-8 out: %q", p)
		}
		for _, r := range p {
			if needsEscape(r) {
				t.Fatalf("Printable(%q) = %q still holds %U", s, p, r)
			}
		}
	})
}

// FuzzEvidence checks the evidence trimmer on arbitrary lines and match
// spans: it must not panic, must return valid UTF-8 of bounded length.
func FuzzEvidence(f *testing.F) {
	f.Add("key, err := rsa.GenerateKey(rand.Reader, 2048)", 12, 27)
	f.Add(strings.Repeat("é", 300)+"md5.New()"+strings.Repeat("x", 300), 600, 609)
	f.Add("k := \"MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA\" // rsa", 50, 53)
	f.Fuzz(func(t *testing.T, line string, ms, me int) {
		if len(line) > maxLine {
			return
		}
		if ms < 0 || me < ms || me > len(line) {
			return
		}
		got := evidence(line, ms, me)
		if !utf8.ValidString(got) && utf8.ValidString(line) {
			t.Fatalf("evidence(%q, %d, %d) = %q: invalid UTF-8", line, ms, me, got)
		}
		if n := utf8.RuneCountInString(got); n > 200 {
			t.Fatalf("evidence of %d runes", n)
		}
	})
}
