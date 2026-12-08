package scan

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"flag"
	"math/big"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

var update = flag.Bool("update", false, "rewrite the golden files")

// fixedNow keeps expiry results and timestamps stable.
var fixedNow = time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)

func treeDir(t *testing.T) string {
	t.Helper()
	return filepath.Join("..", "..", "tests", "fixtures", "scan", "testdata", "tree")
}

func scanTree(t *testing.T) *Result {
	t.Helper()
	res, err := Run(treeDir(t), Options{Now: fixedNow, DisplayRoot: "tree", ToolVersion: "test"})
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func find(res *Result, path string, line int, name string) *Finding {
	for i, f := range res.Findings {
		if f.Path == path && f.Line == line && f.Name() == name {
			return &res.Findings[i]
		}
	}
	return nil
}

func TestScanFixtureTree(t *testing.T) {
	res := scanTree(t)
	want := []struct {
		path  string
		line  int
		name  string
		class string
	}{
		{"certs/rsa2048.crt.pem", 1, "RSA-2048", ClassVulnerable},
		{"certs/ecdsa-p256.pem", 1, "ECDSA-P-256", ClassVulnerable},
		{"certs/ecdsa-p384-expired.crt", 1, "ECDSA-P-384", ClassVulnerable},
		{"certs/ed25519.der", 0, "Ed25519", ClassVulnerable},
		{"certs/rsa3072.pub.pem", 1, "RSA-3072", ClassVulnerable},
		{"certs/request.csr", 1, "ECDSA-P-256", ClassVulnerable},
		{"src/main.go", 19, "RSA-2048", ClassVulnerable},
		{"src/main.go", 27, "ML-KEM-768", ClassPQ},
		{"src/main.go", 28, "X25519MLKEM768", ClassHybrid},
		{"src/main.go", 25, "SHA-1", ClassWeakened},
		{"src/app.py", 5, "RSA-4096", ClassVulnerable},
		{"src/app.py", 7, "SHA-1", ClassWeakened},
		{"src/Crypto.java", 9, "3DES", ClassWeakened},
		{"src/tls.c", 7, "AES-128", ClassWeakened},
		{"src/app.js", 5, "AES-256", ClassResistant},
		{"conf/nginx.conf", 5, "AES-128", ClassWeakened},
		{"conf/nginx.conf", 6, "X25519MLKEM768", ClassHybrid},
		{"conf/sshd_config", 2, "DH", ClassVulnerable},
		{"conf/openssl.cnf", 3, "RSA-2048", ClassVulnerable},
		{"scripts/gen.sh", 3, "RSA-3072", ClassVulnerable},
	}
	for _, w := range want {
		f := find(res, w.path, w.line, w.name)
		if f == nil {
			t.Errorf("missing finding %s:%d %s", w.path, w.line, w.name)
			continue
		}
		if f.Classification != w.class {
			t.Errorf("%s:%d %s: classification %s, want %s", w.path, w.line, w.name, f.Classification, w.class)
		}
	}
	// the commented-out nginx line (line 4) must not be reported
	for _, f := range res.Findings {
		if f.Path == "conf/nginx.conf" && f.Line == 4 {
			t.Errorf("commented line reported: %+v", f)
		}
	}
	if res.Summary.Findings != len(res.Findings) {
		t.Errorf("summary count %d != %d", res.Summary.Findings, len(res.Findings))
	}
}

func TestCertificateDetails(t *testing.T) {
	res := scanTree(t)
	f := find(res, "certs/ecdsa-p384-expired.crt", 1, "ECDSA-P-384")
	if f == nil || f.Certificate == nil {
		t.Fatal("certificate finding missing")
	}
	c := f.Certificate
	if !c.Expired {
		t.Error("certificate should be expired")
	}
	if c.PublicKeyCurve != "P-384" || c.PublicKeyBits != 384 || c.SignatureFamily != "ECDSA" {
		t.Errorf("details: %+v", c)
	}
	if len(c.SHA256Fingerprint) != 64 {
		t.Errorf("fingerprint %q", c.SHA256Fingerprint)
	}
	if g := find(res, "certs/rsa2048.crt.pem", 1, "RSA-2048"); g.Certificate.Expired {
		t.Error("2036 certificate should not be expired")
	}
	if k := find(res, "certs/rsa3072.pub.pem", 1, "RSA-3072"); k.Key == nil || k.Key.Type != "public-key" {
		t.Errorf("public key finding: %+v", k)
	}
}

func TestDeterministic(t *testing.T) {
	var a, b bytes.Buffer
	if err := WriteJSON(&a, scanTree(t)); err != nil {
		t.Fatal(err)
	}
	if err := WriteJSON(&b, scanTree(t)); err != nil {
		t.Fatal(err)
	}
	if a.String() != b.String() {
		t.Error("two scans of the same tree differ")
	}
	res := scanTree(t)
	for i := 1; i < len(res.Findings); i++ {
		p, q := res.Findings[i-1], res.Findings[i]
		if p.Path > q.Path || (p.Path == q.Path && p.Line > q.Line) {
			t.Errorf("findings out of order at %d: %s:%d then %s:%d", i, p.Path, p.Line, q.Path, q.Line)
		}
	}
	for _, f := range res.Findings {
		if filepath.IsAbs(f.Path) || strings.Contains(f.Path, "\\") || strings.HasPrefix(f.Path, "..") {
			t.Errorf("path %q is not a clean relative slash path", f.Path)
		}
	}
}

func golden(t *testing.T, name string, got []byte) {
	t.Helper()
	p := filepath.Join("testdata", name)
	if *update {
		if err := os.MkdirAll("testdata", 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, got, 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("%v (run go test ./src/scan -update to create it)", err)
	}
	if !bytes.Equal(bytes.ReplaceAll(want, []byte("\r\n"), []byte("\n")), got) {
		t.Errorf("%s differs from the output; if the change is intended run go test ./src/scan -update and review the diff", name)
	}
}

// goldenResult fixes the fields that vary between machines.
func goldenResult(t *testing.T) *Result {
	res := scanTree(t)
	res.Root = "tree"
	return res
}

func TestGoldenTable(t *testing.T) {
	var b bytes.Buffer
	if err := WriteTable(&b, goldenResult(t)); err != nil {
		t.Fatal(err)
	}
	golden(t, "tree.table.golden", b.Bytes())
}

func TestGoldenJSON(t *testing.T) {
	var b bytes.Buffer
	if err := WriteJSON(&b, goldenResult(t)); err != nil {
		t.Fatal(err)
	}
	golden(t, "tree.json.golden", b.Bytes())
}

func TestGoldenCycloneDX(t *testing.T) {
	var b bytes.Buffer
	if err := WriteCycloneDX(&b, goldenResult(t), "test"); err != nil {
		t.Fatal(err)
	}
	golden(t, "tree.cdx.golden", b.Bytes())
}

// --- walker ---

func put(t *testing.T, root, rel, content string) {
	t.Helper()
	p := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestWalkSkips(t *testing.T) {
	root := t.TempDir()
	const code = "h := md5.New()\n"
	put(t, root, "a.go", code)
	put(t, root, ".git/b.go", code)
	put(t, root, "node_modules/x/c.go", code)
	put(t, root, "vendor/d.go", code)
	put(t, root, "sub/e.go", code)
	put(t, root, "big.go", code+strings.Repeat("// padding\n", 200))
	put(t, root, "bin.go", "md5.New()\x00\x01\x02")
	res, err := Run(root, Options{MaxFileSize: 500, Now: fixedNow})
	if err != nil {
		t.Fatal(err)
	}
	var paths []string
	for _, f := range res.Findings {
		paths = append(paths, f.Path)
	}
	if got := strings.Join(paths, ","); got != "a.go,sub/e.go" {
		t.Errorf("findings in %s, want a.go,sub/e.go", got)
	}
	if res.Summary.FilesSkipped[SkipTooLarge] != 1 || res.Summary.FilesSkipped[SkipBinary] != 1 || res.Summary.FilesSkipped[SkipSkippedDir] != 3 {
		t.Errorf("skipped = %v", res.Summary.FilesSkipped)
	}
}

func TestWalkNeverFollowsSymlinks(t *testing.T) {
	outside := t.TempDir()
	put(t, outside, "secret.go", "md5.New()\n")
	root := t.TempDir()
	put(t, root, "ok.go", "sha1.New()\n")
	if err := os.Symlink(outside, filepath.Join(root, "link")); err != nil {
		if runtime.GOOS == "windows" {
			t.Skipf("cannot create symlinks here: %v", err)
		}
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(outside, "secret.go"), filepath.Join(root, "file.go")); err != nil {
		t.Fatal(err)
	}
	res, err := Run(root, Options{Now: fixedNow})
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range res.Findings {
		if f.Path != "ok.go" {
			t.Errorf("followed a symlink: %s", f.Path)
		}
	}
	if res.Summary.FilesSkipped[SkipSymlink] != 2 {
		t.Errorf("skipped = %v", res.Summary.FilesSkipped)
	}
}

func TestRunMissingPath(t *testing.T) {
	if _, err := Run(filepath.Join(t.TempDir(), "nope"), Options{}); err == nil {
		t.Error("want an error for a missing path")
	}
}

func TestRunSingleFile(t *testing.T) {
	root := t.TempDir()
	put(t, root, "one.go", "md5.New()\n")
	res, err := Run(filepath.Join(root, "one.go"), Options{Now: fixedNow})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Findings) != 1 || res.Findings[0].Path != "one.go" {
		t.Errorf("findings = %+v", res.Findings)
	}
}

func TestEmptyScanHasEmptyArrays(t *testing.T) {
	res, err := Run(t.TempDir(), Options{Now: fixedNow})
	if err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	if err := WriteJSON(&b, res); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(b.String(), `"findings": []`) || !strings.Contains(b.String(), `"warnings": []`) {
		t.Errorf("empty arrays missing:\n%s", b.String())
	}
}

// --- fail-on ---

func TestFailOn(t *testing.T) {
	mk := func(classes ...string) *Result {
		r := &Result{}
		for _, c := range classes {
			r.Findings = append(r.Findings, Finding{Classification: c})
		}
		return r
	}
	cases := []struct {
		f    FailOn
		r    *Result
		want bool
	}{
		{FailNever, mk(ClassVulnerable), false},
		{FailVulnerable, mk(ClassVulnerable), true},
		{FailVulnerable, mk(ClassWeakened, ClassUnknown), false},
		{FailWeakened, mk(ClassWeakened), true},
		{FailWeakened, mk(ClassVulnerable), true},
		{FailWeakened, mk(ClassResistant, ClassPQ, ClassHybrid, ClassUnknown), false},
		{FailVulnerable, mk(), false},
	}
	for i, c := range cases {
		if got := c.f.Exceeds(c.r); got != c.want {
			t.Errorf("case %d: %s = %v, want %v", i, c.f, got, c.want)
		}
	}
	if _, err := ParseFailOn("high"); err == nil {
		t.Error("want an error for an invalid value")
	}
}

// --- private keys ---

type genKey struct {
	name, label string
	der         func(t *testing.T) []byte
	algorithm   string
}

func genKeys() []genKey {
	return []genKey{
		{"rsa.pem", "RSA PRIVATE KEY", func(t *testing.T) []byte {
			k, err := rsa.GenerateKey(rand.Reader, 2048)
			if err != nil {
				t.Fatal(err)
			}
			return x509.MarshalPKCS1PrivateKey(k)
		}, "RSA-2048"},
		{"ec.pem", "EC PRIVATE KEY", func(t *testing.T) []byte {
			k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			b, err := x509.MarshalECPrivateKey(k)
			if err != nil {
				t.Fatal(err)
			}
			return b
		}, "ECDSA-P-256"},
		{"pkcs8-ed.pem", "PRIVATE KEY", func(t *testing.T) []byte {
			_, k, _ := ed25519.GenerateKey(rand.Reader)
			b, err := x509.MarshalPKCS8PrivateKey(k)
			if err != nil {
				t.Fatal(err)
			}
			return b
		}, "Ed25519"},
		{"pkcs8-rsa.pem", "PRIVATE KEY", func(t *testing.T) []byte {
			k, _ := rsa.GenerateKey(rand.Reader, 3072)
			b, err := x509.MarshalPKCS8PrivateKey(k)
			if err != nil {
				t.Fatal(err)
			}
			return b
		}, "RSA-3072"},
	}
}

// The test generates throwaway private keys in a temporary directory, scans
// them, and checks that no byte sequence from the key appears in any output.
func TestPrivateKeyMaterialNeverInOutput(t *testing.T) {
	root := t.TempDir()
	var secrets [][]byte
	for _, g := range genKeys() {
		der := g.der(t)
		secrets = append(secrets, der)
		put(t, root, g.name, string(pem.EncodeToMemory(&pem.Block{Type: g.label, Bytes: der})))
		derName := strings.TrimSuffix(g.name, ".pem") + ".key"
		if err := os.WriteFile(filepath.Join(root, "der-"+derName), der, 0o600); err != nil {
			t.Fatal(err)
		}
		res, err := Run(root, Options{Now: fixedNow})
		if err != nil {
			t.Fatal(err)
		}
		f := find(res, g.name, 1, g.algorithm)
		if f == nil || f.Key == nil || f.Key.Type != "private-key" {
			t.Errorf("%s: want a private-key finding for %s, got %+v", g.name, g.algorithm, res.Findings)
		}
		if f := find(res, "der-"+derName, 0, g.algorithm); f == nil {
			t.Errorf("der-%s: want DER private-key finding for %s", derName, g.algorithm)
		}
	}
	res, err := Run(root, Options{Now: fixedNow})
	if err != nil {
		t.Fatal(err)
	}
	var outs []string
	for _, w := range []func(*bytes.Buffer) error{
		func(b *bytes.Buffer) error { return WriteTable(b, res) },
		func(b *bytes.Buffer) error { return WriteJSON(b, res) },
		func(b *bytes.Buffer) error { return WriteCycloneDX(b, res, "test") },
	} {
		var b bytes.Buffer
		if err := w(&b); err != nil {
			t.Fatal(err)
		}
		outs = append(outs, b.String())
	}
	for _, s := range secrets {
		b64 := pem.EncodeToMemory(&pem.Block{Type: "X", Bytes: s})
		body := strings.Join(strings.Split(strings.TrimSpace(string(b64)), "\n")[1:], "")
		body = strings.TrimSuffix(body, "-----ENDX-----")
		for _, o := range outs {
			// any 24-character window of the key's base64 would show copied material
			for i := 0; i+24 <= len(body) && i < 400; i += 8 {
				if strings.Contains(o, body[i:i+24]) {
					t.Fatalf("private key material appears in output")
				}
			}
			if strings.Contains(o, "PRIVATE KEY-----") {
				t.Fatal("PEM armour of a private key appears in output")
			}
		}
	}
}

func TestEncryptedAndOpenSSHPrivateKeys(t *testing.T) {
	root := t.TempDir()
	put(t, root, "enc.pem", "-----BEGIN ENCRYPTED PRIVATE"+" KEY-----\nAAAA\n-----END ENCRYPTED PRIVATE"+" KEY-----\n")
	put(t, root, "legacy.pem", "-----BEGIN RSA PRIVATE"+" KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,00\n\nAAAA\n-----END RSA PRIVATE"+" KEY-----\n")
	put(t, root, "broken.pem", "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n")
	res, err := Run(root, Options{Now: fixedNow})
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"enc.pem", "legacy.pem"} {
		var f *Finding
		for i := range res.Findings {
			if res.Findings[i].Path == name {
				f = &res.Findings[i]
			}
		}
		if f == nil || f.Key == nil || f.Classification != ClassUnknown || !strings.Contains(f.Note, "encrypted") {
			t.Errorf("%s: %+v", name, f)
		}
	}
	if len(res.Warnings) != 1 || !strings.Contains(res.Warnings[0], "broken.pem:1: cannot parse CERTIFICATE") {
		t.Errorf("warnings = %v", res.Warnings)
	}
}

func TestOpenSSHKeyType(t *testing.T) {
	str := func(s string) []byte {
		n := len(s)
		return append([]byte{byte(n >> 24), byte(n >> 16), byte(n >> 8), byte(n)}, s...)
	}
	var b []byte
	b = append(b, "openssh-key-v1\x00"...)
	b = append(b, str("none")...)
	b = append(b, str("none")...)
	b = append(b, str("")...)
	b = append(b, 0, 0, 0, 1)
	b = append(b, str(string(str("ssh-ed25519"))+string(str("0123456789abcdef0123456789abcdef")))...)
	b = append(b, str("private section")...)
	if got := opensshKeyType(b); got != "ssh-ed25519" {
		t.Errorf("type = %q", got)
	}
	if opensshKeyType([]byte("nope")) != "" || opensshKeyType(b[:30]) != "" {
		t.Error("garbage must give an empty type")
	}
	root := t.TempDir()
	put(t, root, "id", string(pem.EncodeToMemory(&pem.Block{Type: "OPENSSH PRIVATE KEY", Bytes: b})))
	res, err := Run(root, Options{Now: fixedNow})
	if err != nil {
		t.Fatal(err)
	}
	if find(res, "id", 1, "Ed25519") == nil {
		t.Errorf("findings = %+v", res.Findings)
	}
}

// --- certificates the fixtures do not cover ---

func TestCertificateWithUnknownSignatureOID(t *testing.T) {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "t"},
		NotBefore: fixedNow, NotAfter: fixedNow.Add(time.Hour),
	}, &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "t"}}, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	f := testRules(t).certFinding(c, "x.pem", 1, fixedNow)
	if f.Classification != ClassVulnerable || f.Certificate.SignatureFamily != "ECDSA" {
		t.Errorf("%+v", f)
	}
}

func TestMLDSAOIDs(t *testing.T) {
	// the OIDs src/check also treats as post-quantum (docs/standards-verified.md)
	for oid, p := range map[string]string{"2.16.840.1.101.3.4.3.17": "44", "2.16.840.1.101.3.4.3.18": "65", "2.16.840.1.101.3.4.3.19": "87"} {
		if mldsaOIDs[oid] != p {
			t.Errorf("OID %s: %q, want %q", oid, mldsaOIDs[oid], p)
		}
	}
}

// --- the repo's own tree ---

func TestScanOwnRepo(t *testing.T) {
	root := filepath.Join("..", "..")
	res, err := Run(root, Options{Now: fixedNow, ToolVersion: "test"})
	if err != nil {
		t.Fatal(err)
	}
	if res.Summary.FilesScanned < 20 {
		t.Errorf("only %d files scanned", res.Summary.FilesScanned)
	}
	if res.Summary.Findings == 0 {
		t.Error("the repo's own tree should contain findings (src/check uses crypto)")
	}
	for _, f := range res.Findings {
		if f.Path == "" || strings.HasPrefix(f.Path, ".git/") {
			t.Errorf("bad path %q", f.Path)
		}
		if f.Key != nil && f.Key.Type == "private-key" {
			t.Errorf("a private key is committed: %s", f.Path)
		}
	}
	var b bytes.Buffer
	if err := WriteCycloneDX(&b, res, "test"); err != nil {
		t.Fatal(err)
	}
	validateCDX(t, b.Bytes())
}
