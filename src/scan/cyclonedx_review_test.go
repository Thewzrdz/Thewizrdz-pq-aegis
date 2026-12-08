package scan

import (
	"bytes"
	"encoding/asn1"
	"encoding/json"
	"encoding/pem"
	"testing"
)

// The schema validator must reject documents that break the keywords the
// CBOM depends on. On main, "format" was ignored, so a bad timestamp or
// certificate date passed.
func TestValidatorEnforcesKeywords(t *testing.T) {
	schema := loadSchema(t)
	for name, doc := range map[string]string{
		"bad timestamp":     `{"bomFormat":"CycloneDX","specVersion":"1.6","metadata":{"timestamp":"yesterday"}}`,
		"bad cert date":     `{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"type":"cryptographic-asset","name":"x","cryptoProperties":{"assetType":"certificate","certificateProperties":{"notValidAfter":"2026-13-45"}}}]}`,
		"bad serial":        `{"bomFormat":"CycloneDX","specVersion":"1.6","serialNumber":"urn:uuid:XYZ"}`,
		"missing assetType": `{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"type":"cryptographic-asset","name":"x","cryptoProperties":{}}]}`,
		"bad material type": `{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"type":"cryptographic-asset","name":"x","cryptoProperties":{"assetType":"related-crypto-material","relatedCryptoMaterialProperties":{"type":"certificate-request"}}}]}`,
		"negative level":    `{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"type":"cryptographic-asset","name":"x","cryptoProperties":{"assetType":"algorithm","algorithmProperties":{"primitive":"hash","nistQuantumSecurityLevel":-1}}}]}`,
		"unknown in algo":   `{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"type":"cryptographic-asset","name":"x","cryptoProperties":{"assetType":"algorithm","algorithmProperties":{"primitive":"hash","strength":1}}}]}`,
	} {
		var val any
		if err := json.Unmarshal([]byte(doc), &val); err != nil {
			t.Fatal(err)
		}
		v := &schemaValidator{root: schema}
		v.walk(schema, val, "$")
		if len(v.errs) == 0 {
			t.Errorf("%s: validator accepted an invalid document", name)
		}
	}
}

// relatedCryptoMaterialProperties.size is a length in bits. On main an
// ML-DSA-65 public key was reported with size 65.
func TestCycloneDXKeySizeIsBitsOnly(t *testing.T) {
	spki, err := asn1.Marshal(struct {
		Alg struct{ OID asn1.ObjectIdentifier }
		Key asn1.BitString
	}{
		Alg: struct{ OID asn1.ObjectIdentifier }{asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 18}},
		Key: asn1.BitString{Bytes: make([]byte, 64), BitLength: 512},
	})
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	put(t, root, "mldsa.pem", string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: spki})))
	res, err := Run(root, Options{Now: fixedNow})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Findings) != 1 || res.Findings[0].Name() != "ML-DSA-65" {
		t.Fatalf("findings %+v", res.Findings)
	}
	var b bytes.Buffer
	if err := WriteCycloneDX(&b, res, "test"); err != nil {
		t.Fatal(err)
	}
	validateCDX(t, b.Bytes())
	var bom cdxBOM
	if err := json.Unmarshal(b.Bytes(), &bom); err != nil {
		t.Fatal(err)
	}
	for _, c := range bom.Components {
		if m := c.CryptoProperties.RelatedMaterial; m != nil && m.Size != 0 {
			t.Errorf("%s: size %d bits for an ML-DSA-65 key", c.Name, m.Size)
		}
		if a := c.CryptoProperties.Algorithm; a != nil && c.Name == "ML-DSA-65" && (a.NISTQuantumLevel == nil || *a.NISTQuantumLevel != 3) {
			t.Errorf("ML-DSA-65 level %v, want 3 (FIPS 204 table 1)", a.NISTQuantumLevel)
		}
	}
}
