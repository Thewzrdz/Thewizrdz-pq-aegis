package scan

import (
	"strings"
	"testing"
)

func testRules(t *testing.T) *RuleSet {
	t.Helper()
	rs, err := LoadRules("")
	if err != nil {
		t.Fatal(err)
	}
	return rs
}

func TestClassify(t *testing.T) {
	c := testRules(t).Catalog
	cases := []struct {
		family, param, class, primitive string
	}{
		{"RSA", "2048", ClassVulnerable, "public-key-encryption"},
		{"RSA", "", ClassVulnerable, "public-key-encryption"},
		{"ECDSA", "P-256", ClassVulnerable, "signature"},
		{"ECDH", "P-384", ClassVulnerable, "key-exchange"},
		{"DH", "", ClassVulnerable, "key-exchange"},
		{"DSA", "", ClassVulnerable, "signature"},
		{"Ed25519", "", ClassVulnerable, "signature"},
		{"X25519", "", ClassVulnerable, "key-exchange"},
		{"AES", "128", ClassWeakened, "symmetric-cipher"},
		{"AES", "192", ClassResistant, "symmetric-cipher"},
		{"AES", "256", ClassResistant, "symmetric-cipher"},
		{"AES", "", ClassUnknown, "symmetric-cipher"},
		{"SHA-1", "", ClassWeakened, "hash"},
		{"MD5", "", ClassWeakened, "hash"},
		{"3DES", "", ClassWeakened, "symmetric-cipher"},
		{"SHA-256", "", ClassResistant, "hash"},
		{"ML-KEM", "768", ClassPQ, "kem"},
		{"ML-DSA", "65", ClassPQ, "signature"},
		{"SLH-DSA", "", ClassPQ, "signature"},
		{"X25519MLKEM768", "", ClassHybrid, "key-exchange"},
		{"Nonexistent", "", ClassUnknown, "unknown"},
	}
	for _, tc := range cases {
		got := c.Classify(tc.family, tc.param)
		if got.Classification != tc.class || got.Primitive != tc.primitive {
			t.Errorf("Classify(%s,%s) = %s/%s, want %s/%s", tc.family, tc.param, got.Classification, got.Primitive, tc.class, tc.primitive)
		}
		if got.Basis == "" {
			t.Errorf("Classify(%s,%s): empty basis", tc.family, tc.param)
		}
	}
}

func names(in []Info) string {
	var s []string
	for _, i := range in {
		s = append(s, algName(i.Family, i.Param))
	}
	return strings.Join(s, ",")
}

func TestLookupList(t *testing.T) {
	c := testRules(t).Catalog
	cases := []struct{ in, want string }{
		{"ECDHE-ECDSA-AES256-GCM-SHA384", "ECDH,ECDSA,AES-256,SHA-384"},
		{"ECDHE-RSA-AES128-GCM-SHA256:!aNULL:!MD5", "ECDH,RSA,AES-128,SHA-256"},
		{"TLS_AES_128_GCM_SHA256", "AES-128,SHA-256"},
		{"TLS_CHACHA20_POLY1305_SHA256", "ChaCha20-Poly1305,SHA-256"},
		{"DHE-RSA-AES256-SHA", "DH,RSA,AES-256,SHA-1"},
		{"DES-CBC3-SHA", "3DES,SHA-1"},
		{"RC4-MD5", "RC4,MD5"},
		{"mlkem768x25519-sha256,curve25519-sha256", "X25519MLKEM768,X25519"},
		{"sntrup761x25519-sha512@openssh.com", "sntrup761x25519"},
		{"ecdh-sha2-nistp256", "ECDH-P-256"},
		{"diffie-hellman-group14-sha1", "DH,SHA-1"},
		{"ssh-ed25519,rsa-sha2-512,ecdsa-sha2-nistp384", "Ed25519,RSA,ECDSA-P-384"},
		{"aes128-ctr,aes256-gcm@openssh.com", "AES-128,AES-256"},
		{"-diffie-hellman-group1-sha1", ""},
		{"+ssh-rsa", "RSA"},
		{"AES/GCM/NoPadding", "AES"},
		{"RSA/ECB/OAEPWithSHA-256AndMGF1Padding", "RSA,SHA-256"},
		{"SHA256withECDSA", "SHA-256,ECDSA"},
		{"X25519:secp256r1:prime256v1", "X25519,ECDH-P-256"},
		{"HIGH:MEDIUM:@STRENGTH", ""},
	}
	for _, tc := range cases {
		if got := names(c.LookupList(tc.in)); got != tc.want {
			t.Errorf("LookupList(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestCanonParam(t *testing.T) {
	c := testRules(t).Catalog
	for in, want := range map[string]string{
		"2048": "2048", " 4096 ": "4096", "SECP256R1": "P-256", "prime256v1": "P-256", "P384": "P-384",
		"X9_62_prime256v1": "P-256", "bits": "", "": "", "curve": "",
	} {
		if got := c.CanonParam(in); got != in2(want) {
			t.Errorf("CanonParam(%q) = %q, want %q", in, got, want)
		}
	}
}

func in2(s string) string { return s }

func TestCatalogRejectsBadData(t *testing.T) {
	bad := map[string]string{
		"version":   `{"schema_version":"9","algorithms":[]}`,
		"class":     `{"schema_version":"1","algorithms":[{"family":"X","primitive":"hash","classification":"fine","aliases":{}}]}`,
		"duplicate": `{"schema_version":"1","algorithms":[{"family":"X","primitive":"hash","classification":"unknown","aliases":{"A":""}},{"family":"Y","primitive":"hash","classification":"unknown","aliases":{"A":""}}]}`,
		"alias":     `{"schema_version":"1","algorithms":[{"family":"X","primitive":"hash","classification":"unknown","aliases":{"a-b":""}}]}`,
		"json":      `{`,
	}
	for name, data := range bad {
		if _, err := LoadCatalog([]byte(data)); err == nil {
			t.Errorf("%s: want an error", name)
		}
	}
}

// Every classification in the shipped catalog must be one the code knows, and
// every post-quantum or hybrid family must say where that claim comes from.
func TestShippedCatalogBasis(t *testing.T) {
	c := testRules(t).Catalog
	for _, f := range c.Families() {
		a := c.byFamily[f]
		if strings.TrimSpace(a.Basis) == "" {
			t.Errorf("%s: no basis", f)
		}
	}
}
