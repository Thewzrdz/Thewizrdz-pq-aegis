package scan

import (
	"strings"
	"testing"
)

// negativeSamples are lines that look like crypto to a careless pattern but
// are not, or are not the algorithm named. For each one, no finding may name
// an algorithm in notWant ("" means no finding at all).
var negativeSamples = []struct{ file, line, notWant string }{
	// A number inside a file name is not a key size.
	{"gen.sh", "openssl genrsa -out 4096.pem", "RSA-4096"},
	{"gen.sh", "openssl genrsa -out keys/2048-old.pem", "RSA-2048"},
	// In sshd_config(5) and ssh_config(5) a list that starts with "-" removes
	// every algorithm in it from the default set: nothing here is enabled.
	{"sshd_config", "KexAlgorithms -diffie-hellman-group1-sha1,diffie-hellman-group14-sha1", ""},
	{"sshd_config", "Ciphers -3des-cbc,aes128-cbc", ""},
	{"ssh_config", "HostKeyAlgorithms=-ssh-rsa,ssh-dss", ""},
	// SHA-3 is not SHA-2.
	{"a.py", "hashlib.sha3_256(d)", "SHA-256"},
	{"A.java", `MessageDigest.getInstance("SHA3-512")`, "SHA-512"},
	// Words and identifiers that only contain an algorithm name.
	{"gen.sh", "md5sum file.txt", ""},
	{"gen.sh", "sha1sum -c SHA1SUMS", ""},
	{"ci.yml", "description: describe the release", ""},
	{"ci.yml", "  - run: echo desc", ""},
	{"a.go", "desc := describe(rc4count)", ""},
	{"a.go", "myrc4.NewCipher(k)", ""},
	{"a.go", "chaos.NewCipher(k)", ""},
	{"a.go", "aesthetic.NewCipher(k)", ""},
	{"a.py", "import md5sum", ""},
	{"a.py", "hashlib.new('md5sum_tool')", ""},
	{"A.java", `Cipher.getInstance("Standard")`, ""},
	// Host keys in known_hosts are not configuration.
	{"known_hosts", "host.example ssh-rsa AAAAB3NzaC1yc2E", ""},
	// Commented-out and excluded config entries.
	{"nginx.conf", "  # ssl_ciphers RC4-SHA;", ""},
	{"nginx.conf", "ssl_ciphers DEFAULT:!RC4:!3DES:-DES;", ""},
	{"sshd_config", "#Ciphers aes128-cbc", ""},
	{"openssl.cnf", "# default_md = md5", ""},
}

func TestRuleNegativeSamples(t *testing.T) {
	rs := testRules(t)
	for _, s := range negativeSamples {
		for _, f := range rs.applyRules(s.file, s.line) {
			if s.notWant == "" || f.Name() == s.notWant {
				t.Errorf("%s: %q gave %s from rule %s", s.file, s.line, f.Name(), f.Rule)
			}
		}
	}
}

// moreSamples are further lines a rule must match, beyond the one sample per
// rule in samples. Each is a false negative found in review.
var moreSamples = []struct{ file, line, rule, want string }{
	// Go 1.26 crypto/tls constants for the NIST-curve hybrids.
	{"a.go", "CurvePreferences: []tls.CurveID{tls.SecP256r1MLKEM768}", "go-tls-group", "SecP256r1MLKEM768"},
	{"a.go", "tls.SecP384r1MLKEM1024,", "go-tls-group", "SecP384r1MLKEM1024"},
	// Every crypto/mlkem constructor named on pkg.go.dev/crypto/mlkem.
	{"a.go", "ek, err := mlkem.NewEncapsulationKey768(b)", "go-mlkem", "ML-KEM-768"},
	{"a.go", "dk, err := mlkem.NewDecapsulationKey1024(seed)", "go-mlkem", "ML-KEM-1024"},
	{"a.go", "dk, err := mlkem.GenerateKey768()", "go-mlkem", "ML-KEM-768"},
	// openssl genpkey, the current way to make keys with the openssl CLI.
	{"gen.sh", "openssl genpkey -algorithm ed25519 -out k.pem", "shell-openssl-genpkey", "Ed25519"},
	{"Dockerfile", "RUN openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256", "shell-openssl-genpkey", "EC"},
	{"gen.sh", "openssl genpkey -algorithm ML-KEM-768 -out k.pem", "shell-openssl-genpkey", "ML-KEM-768"},
	// A key size after the output file is still found.
	{"gen.sh", "openssl genrsa -out k.pem 2048 && echo done", "shell-openssl-genrsa", "RSA-2048"},
	// SHA-3 is reported as SHA-3.
	{"A.java", `MessageDigest.getInstance("SHA3-256")`, "java-messagedigest", "SHA3-256"},
	// An enabling list is still reported.
	{"ssh_config", "HostKeyAlgorithms +ssh-rsa", "sshd-algorithm-list", "RSA"},
}

func TestRuleMoreSamples(t *testing.T) {
	rs := testRules(t)
	for _, s := range moreSamples {
		var got []string
		hit := false
		for _, f := range rs.applyRules(s.file, s.line) {
			got = append(got, f.Name()+"@"+f.Rule)
			hit = hit || (f.Rule == s.rule && f.Name() == s.want)
		}
		if !hit {
			t.Errorf("%s: %q: want %s from %s, got [%s]", s.file, s.line, s.want, s.rule, strings.Join(got, " "))
		}
	}
}
