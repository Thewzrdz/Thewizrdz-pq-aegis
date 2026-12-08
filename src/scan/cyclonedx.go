package scan

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strconv"
	"time"
)

// CycloneDX 1.6 document types. Only the fields aegis writes are modelled.
// The vendored schema in tests/fixtures/cyclonedx is used by a test to check
// the output.

type cdxBOM struct {
	BOMFormat    string         `json:"bomFormat"`
	SpecVersion  string         `json:"specVersion"`
	SerialNumber string         `json:"serialNumber"`
	Version      int            `json:"version"`
	Metadata     cdxMetadata    `json:"metadata"`
	Components   []cdxComponent `json:"components"`
}

type cdxMetadata struct {
	Timestamp string `json:"timestamp"`
	Tools     struct {
		Components []cdxComponent `json:"components"`
	} `json:"tools"`
	Component cdxComponent `json:"component"`
}

type cdxComponent struct {
	Type             string        `json:"type"`
	BOMRef           string        `json:"bom-ref,omitempty"`
	Name             string        `json:"name"`
	Version          string        `json:"version,omitempty"`
	Description      string        `json:"description,omitempty"`
	CryptoProperties *cdxCrypto    `json:"cryptoProperties,omitempty"`
	Evidence         *cdxEvidence  `json:"evidence,omitempty"`
	Properties       []cdxProperty `json:"properties,omitempty"`
}

type cdxProperty struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type cdxEvidence struct {
	Occurrences []cdxOccurrence `json:"occurrences"`
}

type cdxOccurrence struct {
	Location          string `json:"location"`
	Line              int    `json:"line,omitempty"`
	AdditionalContext string `json:"additionalContext,omitempty"`
}

type cdxCrypto struct {
	AssetType       string          `json:"assetType"`
	Algorithm       *cdxAlgorithm   `json:"algorithmProperties,omitempty"`
	Certificate     *cdxCertificate `json:"certificateProperties,omitempty"`
	RelatedMaterial *cdxMaterial    `json:"relatedCryptoMaterialProperties,omitempty"`
}

type cdxAlgorithm struct {
	Primitive              string `json:"primitive"`
	ParameterSetIdentifier string `json:"parameterSetIdentifier,omitempty"`
	Curve                  string `json:"curve,omitempty"`
	NISTQuantumLevel       *int   `json:"nistQuantumSecurityLevel,omitempty"`
}

type cdxCertificate struct {
	SubjectName        string `json:"subjectName"`
	IssuerName         string `json:"issuerName"`
	NotValidBefore     string `json:"notValidBefore"`
	NotValidAfter      string `json:"notValidAfter"`
	SignatureAlgorithm string `json:"signatureAlgorithmRef,omitempty"`
	SubjectPublicKey   string `json:"subjectPublicKeyRef,omitempty"`
	CertificateFormat  string `json:"certificateFormat"`
}

type cdxMaterial struct {
	Type         string `json:"type"`
	AlgorithmRef string `json:"algorithmRef,omitempty"`
	Size         int    `json:"size,omitempty"`
	Format       string `json:"format,omitempty"`
}

// cdxPrimitive maps aegis primitive names to the CycloneDX 1.6 enum.
var cdxPrimitive = map[string]string{
	"signature": "signature", "key-exchange": "key-agree", "public-key-encryption": "pke",
	"kem": "kem", "hash": "hash", "symmetric-cipher": "block-cipher", "stream-cipher": "stream-cipher",
	"authenticated-encryption": "ae", "mac": "mac", "kdf": "kdf", "unknown": "unknown",
}

// mldsaQuantumLevel is the NIST security category of each ML-DSA parameter
// set, from FIPS 204 table 1 (see docs/standards-verified.md).
var mldsaQuantumLevel = map[string]int{"44": 2, "65": 3, "87": 5}

// mlkemQuantumLevel is the NIST security category of each ML-KEM parameter
// set, from NIST IR 8547 table 5 (see docs/standards-verified.md).
var mlkemQuantumLevel = map[string]int{"512": 1, "768": 3, "1024": 5}

// keySizeInBits lists the families whose numeric parameter is a key size in
// bits.
var keySizeInBits = map[string]bool{"RSA": true, "DSA": true, "DH": true}

func algRef(family, param string) string { return "alg:" + algName(family, param) }

// algComponent builds the component for one algorithm.
func algComponent(family, param, primitive, class string) cdxComponent {
	prim, ok := cdxPrimitive[primitive]
	if !ok {
		prim = "unknown"
	}
	a := &cdxAlgorithm{Primitive: prim}
	if param != "" {
		if _, err := strconv.Atoi(param); err == nil {
			a.ParameterSetIdentifier = param
		} else {
			a.Curve = param
		}
	}
	switch {
	case class == ClassVulnerable:
		z := 0
		a.NISTQuantumLevel = &z
	case family == "ML-DSA":
		if l, ok := mldsaQuantumLevel[param]; ok {
			a.NISTQuantumLevel = &l
		}
	case family == "ML-KEM":
		if l, ok := mlkemQuantumLevel[param]; ok {
			a.NISTQuantumLevel = &l
		}
	}
	return cdxComponent{
		Type: "cryptographic-asset", BOMRef: algRef(family, param), Name: algName(family, param),
		CryptoProperties: &cdxCrypto{AssetType: "algorithm", Algorithm: a},
		Properties:       []cdxProperty{{"aegis:classification", class}, {"aegis:primitive", primitive}},
	}
}

// WriteCycloneDX writes the result as a CycloneDX 1.6 JSON document with
// cryptographic-asset components (a CBOM). The serial number is derived from
// the content, so the same findings always give the same serial number.
func WriteCycloneDX(w io.Writer, r *Result, toolVersion string) error {
	comps := map[string]*cdxComponent{} // by bom-ref
	addOcc := func(c *cdxComponent, f Finding, ctx string) {
		if c.Evidence == nil {
			c.Evidence = &cdxEvidence{}
		}
		c.Evidence.Occurrences = append(c.Evidence.Occurrences, cdxOccurrence{Location: f.Path, Line: f.Line, AdditionalContext: ctx})
	}
	ensureAlg := func(family, param, primitive, class string) *cdxComponent {
		ref := algRef(family, param)
		if c, ok := comps[ref]; ok {
			return c
		}
		c := algComponent(family, param, primitive, class)
		comps[ref] = &c
		return &c
	}
	for i, f := range r.Findings {
		switch {
		case f.Certificate != nil:
			c := f.Certificate
			var keyRef, sigRef string
			if f.Algorithm != "unknown" {
				ac := ensureAlg(f.Algorithm, f.Parameter, f.Primitive, c.PublicKeyClassification)
				keyRef = ac.BOMRef
			}
			if c.SignatureFamily != "" {
				sp := ""
				if c.SignatureFamily == "ML-DSA" {
					sp = c.SignatureAlgorithm[len("ML-DSA-"):]
				}
				ac := ensureAlg(c.SignatureFamily, sp, "signature", c.SignatureClassification)
				sigRef = ac.BOMRef
			}
			ref := "cert:" + c.SHA256Fingerprint[:16]
			cc, ok := comps[ref]
			if !ok {
				cc = &cdxComponent{
					Type: "cryptographic-asset", BOMRef: ref, Name: c.Subject,
					CryptoProperties: &cdxCrypto{AssetType: "certificate", Certificate: &cdxCertificate{
						SubjectName: c.Subject, IssuerName: c.Issuer,
						NotValidBefore: c.NotBefore.Format(time.RFC3339), NotValidAfter: c.NotAfter.Format(time.RFC3339),
						SignatureAlgorithm: sigRef, SubjectPublicKey: keyRef, CertificateFormat: "X.509",
					}},
					Properties: []cdxProperty{{"aegis:classification", f.Classification}, {"aegis:sha256-fingerprint", c.SHA256Fingerprint}},
				}
				comps[ref] = cc
			}
			addOcc(cc, f, "")
		case f.Key != nil:
			ref := fmt.Sprintf("key:%s#%d:%d", f.Path, f.Line, i)
			var algRefStr string
			if f.Algorithm != "unknown" {
				algRefStr = ensureAlg(f.Algorithm, f.Parameter, f.Primitive, f.Classification).BOMRef
			}
			// size is a length in bits. The parameter is one only for
			// RSA, DSA and DH; for ML-DSA and ML-KEM it names a parameter
			// set ("65" is not a 65-bit key).
			size := 0
			if n, err := strconv.Atoi(f.Parameter); err == nil && keySizeInBits[f.Algorithm] {
				size = n
			}
			cc := &cdxComponent{
				Type: "cryptographic-asset", BOMRef: ref, Name: f.Key.Type + " " + f.Name(),
				CryptoProperties: &cdxCrypto{AssetType: "related-crypto-material", RelatedMaterial: &cdxMaterial{
					Type: f.Key.Type, AlgorithmRef: algRefStr, Size: size, Format: f.Key.Format,
				}},
				Properties: []cdxProperty{{"aegis:classification", f.Classification}},
			}
			if f.Key.Type == "certificate-request" {
				cc.CryptoProperties.RelatedMaterial.Type = "other"
			}
			addOcc(cc, f, "")
			comps[ref] = cc
		default:
			ac := ensureAlg(f.Algorithm, f.Parameter, f.Primitive, f.Classification)
			ctx := f.Rule
			if f.Evidence != "" && f.Evidence != f.Algorithm {
				ctx += ": " + f.Evidence
			}
			addOcc(ac, f, ctx)
		}
	}
	refs := make([]string, 0, len(comps))
	for k := range comps {
		refs = append(refs, k)
	}
	sort.Strings(refs)
	bom := cdxBOM{BOMFormat: "CycloneDX", SpecVersion: "1.6", Version: 1}
	bom.Components = []cdxComponent{}
	for _, k := range refs {
		bom.Components = append(bom.Components, *comps[k])
	}
	bom.Metadata.Timestamp = r.ScannedAt.UTC().Format(time.RFC3339)
	bom.Metadata.Tools.Components = []cdxComponent{{Type: "application", Name: "aegis", Version: toolVersion}}
	bom.Metadata.Component = cdxComponent{Type: "application", BOMRef: "root", Name: r.Root}
	sum := sha256.New()
	_ = json.NewEncoder(sum).Encode(bom.Components)
	h := sum.Sum(nil)
	h[6] = h[6]&0x0f | 0x50 // version 5 style: name based
	h[8] = h[8]&0x3f | 0x80
	bom.SerialNumber = fmt.Sprintf("urn:uuid:%x-%x-%x-%x-%x", h[0:4], h[4:6], h[6:8], h[8:10], h[10:16])
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(bom)
}
