package scan

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"
)

// samples gives one line that each shipped rule must match, with the file name
// it is matched under and the algorithm it must report. A rule without a
// sample fails TestEveryRuleHasASample, so new rules cannot be added untested.
var samples = map[string]struct{ file, line, want string }{
	"go-rsa-generate":          {"a.go", "k, _ := rsa.GenerateKey(rand.Reader, 3072)", "RSA-3072"},
	"go-rsa-use":               {"a.go", "rsa.SignPKCS1v15(r, k, h, d)", "RSA"},
	"go-ecdsa":                 {"a.go", "ecdsa.SignASN1(r, k, d)", "ECDSA"},
	"go-elliptic-curve":        {"a.go", "c := elliptic.P384()", "EC-P-384"},
	"go-ecdh":                  {"a.go", "k, _ := ecdh.X25519().GenerateKey(r)", "X25519"},
	"go-ed25519":               {"a.go", "ed25519.Sign(k, m)", "Ed25519"},
	"go-dsa":                   {"a.go", "dsa.GenerateKey(&k, r)", "DSA"},
	"go-mlkem":                 {"a.go", "k, _ := mlkem.GenerateKey1024()", "ML-KEM-1024"},
	"go-tls-group":             {"a.go", "tls.CurveP256", "ECDH-P-256"},
	"go-md5":                   {"a.go", "h := md5.New()", "MD5"},
	"go-sha1":                  {"a.go", "s := sha1.Sum(d)", "SHA-1"},
	"go-sha256":                {"a.go", "s := sha256.Sum256(d)", "SHA-256"},
	"go-sha512":                {"a.go", "s := sha512.Sum512(d)", "SHA-512"},
	"go-des":                   {"a.go", "des.NewCipher(k)", "DES"},
	"go-3des":                  {"a.go", "des.NewTripleDESCipher(k)", "3DES"},
	"go-rc4":                   {"a.go", "rc4.NewCipher(k)", "RC4"},
	"go-aes":                   {"a.go", "b, _ := aes.NewCipher(k)", "AES"},
	"go-chacha20poly1305":      {"a.go", "chacha20poly1305.NewX(k)", "ChaCha20-Poly1305"},
	"py-rsa-generate":          {"a.py", "rsa.generate_private_key(65537, key_size=2048)", "RSA-2048"},
	"py-ec-generate":           {"a.py", "ec.generate_private_key(ec.SECP256R1())", "EC-P-256"},
	"py-ecdsa":                 {"a.py", "k.sign(d, ec.ECDSA(hashes.SHA256()))", "ECDSA"},
	"py-ecdh":                  {"a.py", "k.exchange(ec.ECDH(), p)", "ECDH"},
	"py-ed25519":               {"a.py", "Ed25519PrivateKey.generate()", "Ed25519"},
	"py-x25519":                {"a.py", "X25519PrivateKey.generate()", "X25519"},
	"py-dsa":                   {"a.py", "dsa.generate_private_key(2048)", "DSA"},
	"py-dh":                    {"a.py", "dh.generate_parameters(2, 2048)", "DH"},
	"py-hashlib":               {"a.py", "hashlib.sha3_256(d)", "SHA3-256"},
	"py-hashlib-new":           {"a.py", "hashlib.new('sha1')", "SHA-1"},
	"py-hashes":                {"a.py", "hashes.Hash(hashes.MD5())", "MD5"},
	"py-aes":                   {"a.py", "Cipher(algorithms.AES(key), modes.CBC(iv))", "AES"},
	"py-legacy-cipher":         {"a.py", "algorithms.ARC4(key)", "RC4"},
	"py-chacha":                {"a.py", "ChaCha20Poly1305(key)", "ChaCha20-Poly1305"},
	"java-keypairgenerator":    {"A.java", `KeyPairGenerator.getInstance("EC");`, "EC"},
	"java-cipher":              {"A.java", `Cipher.getInstance("AES/CBC/PKCS5Padding");`, "AES"},
	"java-signature":           {"A.java", `Signature.getInstance("SHA256withRSA");`, "SHA-256"},
	"java-messagedigest":       {"A.java", `MessageDigest.getInstance("SHA-1");`, "SHA-1"},
	"java-keyagreement":        {"A.java", `KeyAgreement.getInstance("DH");`, "DH"},
	"java-keygenerator":        {"A.java", `KeyGenerator.getInstance("AES");`, "AES"},
	"openssl-evp-pkey":         {"a.c", "EVP_PKEY_CTX_new_id(EVP_PKEY_ED25519, NULL);", "Ed25519"},
	"openssl-rsa-keygen-bits":  {"a.c", "EVP_PKEY_CTX_set_rsa_keygen_bits(ctx, 2048);", "RSA-2048"},
	"openssl-rsa-generate":     {"a.c", "RSA_generate_key_ex(rsa, 2048, e, NULL);", "RSA"},
	"openssl-ec-curve":         {"a.c", "EC_KEY_new_by_curve_name(NID_secp384r1);", "EC-P-384"},
	"openssl-evp-md":           {"a.c", "const EVP_MD *m = EVP_sha256();", "SHA-256"},
	"openssl-digest-func":      {"a.c", "MD5(d, n, out);", "MD5"},
	"openssl-evp-aes":          {"a.c", "EVP_aes_256_gcm();", "AES-256"},
	"openssl-evp-3des":         {"a.c", "EVP_des_ede3_cbc();", "3DES"},
	"openssl-evp-des":          {"a.c", "EVP_des_cbc();", "DES"},
	"openssl-evp-rc4":          {"a.c", "EVP_rc4();", "RC4"},
	"node-createhash":          {"a.js", "crypto.createHash('sha1')", "SHA-1"},
	"node-createcipheriv":      {"a.ts", "crypto.createCipheriv('aes-128-cbc', k, iv)", "AES-128"},
	"node-createsign":          {"a.js", "crypto.createSign('RSA-SHA256')", "RSA"},
	"node-generatekeypair":     {"a.js", "generateKeyPairSync('rsa', {modulusLength: 4096})", "RSA-4096"},
	"node-createecdh":          {"a.js", "crypto.createECDH('secp256k1')", "ECDH"},
	"node-webcrypto":           {"a.js", "{ name: 'ECDSA', namedCurve: 'P-256' }", "ECDSA"},
	"shell-openssl-genrsa":     {"gen.sh", "openssl genrsa -out k.pem 4096", "RSA-4096"},
	"shell-openssl-genpkey":    {"gen.sh", "openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out k.pem", "RSA-3072"},
	"shell-openssl-newkey-rsa": {"Makefile", "openssl req -newkey rsa:2048 -nodes", "RSA-2048"},
	"shell-openssl-ecparam":    {"gen.sh", "openssl ecparam -genkey -name prime256v1", "EC-P-256"},
	"shell-openssl-dgst":       {"Dockerfile", "RUN openssl dgst -sha1 f", "SHA-1"},
	"shell-ssh-keygen":         {"gen.sh", "ssh-keygen -t ecdsa -b 256", "ECDSA"},
	"nginx-ssl-ciphers":        {"nginx.conf", "    ssl_ciphers ECDHE-RSA-AES256-GCM-SHA384;", "AES-256"},
	"nginx-ssl-ecdh-curve":     {"site.conf", "ssl_ecdh_curve secp384r1;", "ECDH-P-384"},
	"tls-conf-groups":          {"site.conf", "ssl_conf_command Groups X25519MLKEM768:X25519;", "X25519MLKEM768"},
	"sshd-algorithm-list":      {"sshd_config", "HostKeyAlgorithms ssh-ed25519", "Ed25519"},
	"openssl-cnf-ciphers":      {"openssl.cnf", "CipherString = DEFAULT:@SECLEVEL=2", ""},
	"openssl-cnf-groups":       {"openssl.cnf", "Groups = X25519:P-256", "X25519"},
	"openssl-cnf-default-bits": {"openssl.cnf", "default_bits = 4096", "RSA-4096"},
	"openssl-cnf-default-md":   {"openssl.cnf", "default_md = sha384", "SHA-384"},
}

func TestEveryRuleHasASample(t *testing.T) {
	rs := testRules(t)
	for _, r := range rs.Rules {
		if _, ok := samples[r.ID]; !ok {
			t.Errorf("rule %s has no sample in samples", r.ID)
		}
	}
	for id := range samples {
		found := false
		for _, r := range rs.Rules {
			found = found || r.ID == id
		}
		if !found {
			t.Errorf("sample for unknown rule %s", id)
		}
	}
}

func TestRuleSamples(t *testing.T) {
	rs := testRules(t)
	for id, s := range samples {
		t.Run(id, func(t *testing.T) {
			fs := rs.applyRules(s.file, s.line)
			if s.want == "" {
				// CipherString = DEFAULT names no algorithm; the rule must simply not fail.
				return
			}
			var got []string
			hit := false
			for _, f := range fs {
				got = append(got, f.Name()+"@"+f.Rule)
				if f.Name() == s.want && f.Rule == id {
					hit = true
				}
				if f.Line != 1 {
					t.Errorf("line = %d, want 1", f.Line)
				}
			}
			if !hit {
				t.Errorf("%s on %q: want %s from rule %s, got %v", s.file, s.line, s.want, id, got)
			}
		})
	}
}

func TestRulesDoNotMatchOtherFileTypes(t *testing.T) {
	rs := testRules(t)
	for _, name := range []string{"notes.md", "data.json", "image.png", "a.txt"} {
		if got := rs.applyRules(name, "rsa.GenerateKey(rand.Reader, 2048)\nssl_ciphers AES128-SHA;"); len(got) != 0 {
			t.Errorf("%s: unexpected findings %v", name, got)
		}
	}
}

func TestCommentedConfigLineIsIgnored(t *testing.T) {
	rs := testRules(t)
	if got := rs.applyRules("nginx.conf", "# ssl_ciphers AES128-SHA;"); len(got) != 0 {
		t.Errorf("commented directive reported: %v", got)
	}
}

func TestLongLinesSkipped(t *testing.T) {
	rs := testRules(t)
	line := "rsa.GenerateKey(rand.Reader, 2048) " + strings.Repeat("x", maxLine)
	if got := rs.applyRules("a.go", line); len(got) != 0 {
		t.Errorf("long line was scanned: %v", got)
	}
}

func TestEvidenceNeverHoldsAWholeLongLine(t *testing.T) {
	line := strings.Repeat("a ", 200)
	if got := evidence(line, 0, 1); utf8.RuneCountInString(got) > maxEvidence+3 {
		t.Errorf("evidence left %d runes", utf8.RuneCountInString(got))
	}
}

func writeRules(t *testing.T, content string) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "extra.json"), []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestExtraRulesDir(t *testing.T) {
	dir := writeRules(t, `{"schema_version":"1","rules":[{"id":"x-md5","description":"d","kind":"code","files":["*.zz"],"pattern":"weakhash\\(","algorithm":"MD5"}]}`)
	rs, err := LoadRules(dir)
	if err != nil {
		t.Fatal(err)
	}
	fs := rs.applyRules("a.zz", "weakhash(x)")
	if len(fs) != 1 || fs[0].Algorithm != "MD5" || fs[0].Classification != ClassWeakened {
		t.Errorf("findings = %+v", fs)
	}
}

func TestBadRulesRejected(t *testing.T) {
	good := `"kind":"code","files":["*.go"],"pattern":"x(y)"`
	bad := map[string]string{
		"no id":           `{"schema_version":"1","rules":[{` + good + `,"algorithm":"RSA"}]}`,
		"bad kind":        `{"schema_version":"1","rules":[{"id":"a","kind":"zzz","files":["*.go"],"pattern":"x","algorithm":"RSA"}]}`,
		"no files":        `{"schema_version":"1","rules":[{"id":"a","kind":"code","files":[],"pattern":"x","algorithm":"RSA"}]}`,
		"bad regex":       `{"schema_version":"1","rules":[{"id":"a","kind":"code","files":["*.go"],"pattern":"(","algorithm":"RSA"}]}`,
		"unknown algo":    `{"schema_version":"1","rules":[{"id":"a",` + good + `,"algorithm":"Nope"}]}`,
		"both":            `{"schema_version":"1","rules":[{"id":"a",` + good + `,"algorithm":"RSA","name_group":1}]}`,
		"neither":         `{"schema_version":"1","rules":[{"id":"a",` + good + `}]}`,
		"group too large": `{"schema_version":"1","rules":[{"id":"a",` + good + `,"name_group":5}]}`,
		"unknown field":   `{"schema_version":"1","rules":[{"id":"a",` + good + `,"algorithm":"RSA","extra":1}]}`,
		"duplicate id":    `{"schema_version":"1","rules":[{"id":"go-md5",` + good + `,"algorithm":"RSA"}]}`,
		"bad version":     `{"schema_version":"2","rules":[]}`,
	}
	for name, data := range bad {
		if _, err := LoadRules(writeRules(t, data)); err == nil {
			t.Errorf("%s: want an error", name)
		}
	}
}
