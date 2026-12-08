package scan

import "time"

// SchemaVersion is the schema_version of the JSON output.
const SchemaVersion = "1"

// Classification values. The order of classRank is the order of severity.
const (
	ClassVulnerable = "quantum-vulnerable"
	ClassWeakened   = "weakened"
	ClassUnknown    = "unknown"
	ClassHybrid     = "hybrid"
	ClassResistant  = "quantum-resistant"
	ClassPQ         = "post-quantum"
)

var classRank = map[string]int{
	ClassPQ: 0, ClassResistant: 1, ClassHybrid: 2, ClassUnknown: 3, ClassWeakened: 4, ClassVulnerable: 5,
}

// Finding kinds.
const (
	KindCertificate = "certificate"
	KindKey         = "key"
	KindCode        = "code"
	KindConfig      = "config"
)

// Finding is one piece of cryptography found in one place.
type Finding struct {
	Kind           string `json:"kind"`
	Path           string `json:"path"`
	Line           int    `json:"line,omitempty"`
	Algorithm      string `json:"algorithm"`
	Parameter      string `json:"parameter,omitempty"`
	Primitive      string `json:"primitive"`
	Classification string `json:"classification"`
	Rule           string `json:"rule,omitempty"`
	Evidence       string `json:"evidence,omitempty"`
	Note           string `json:"note,omitempty"`

	Certificate *CertInfo `json:"certificate,omitempty"`
	Key         *KeyInfo  `json:"key,omitempty"`
}

// Name returns the algorithm with its parameter, for example "RSA-2048".
func (f Finding) Name() string { return algName(f.Algorithm, f.Parameter) }

func algName(family, param string) string {
	if param == "" {
		return family
	}
	return family + "-" + param
}

// CertInfo describes an X.509 certificate. Only public data is recorded.
type CertInfo struct {
	Subject                 string    `json:"subject"`
	Issuer                  string    `json:"issuer"`
	SignatureAlgorithm      string    `json:"signature_algorithm"`
	SignatureFamily         string    `json:"signature_family"`
	SignatureClassification string    `json:"signature_classification"`
	PublicKeyAlgorithm      string    `json:"public_key_algorithm"`
	PublicKeyClassification string    `json:"public_key_classification"`
	PublicKeyBits           int       `json:"public_key_bits,omitempty"`
	PublicKeyCurve          string    `json:"public_key_curve,omitempty"`
	NotBefore               time.Time `json:"not_before"`
	NotAfter                time.Time `json:"not_after"`
	Expired                 bool      `json:"expired"`
	SHA256Fingerprint       string    `json:"sha256_fingerprint"`
}

// KeyInfo describes a bare key or a certificate request. Key material is
// never recorded: only the type and the size or curve.
type KeyInfo struct {
	Type   string `json:"type"`   // private-key, public-key, certificate-request
	Format string `json:"format"` // the PEM label, or "DER"
}

// Summary counts what the scan saw.
type Summary struct {
	FilesScanned   int            `json:"files_scanned"`
	FilesSkipped   map[string]int `json:"files_skipped"`
	Findings       int            `json:"findings"`
	Classification map[string]int `json:"by_classification"`
}

// Result is the whole output of one scan.
type Result struct {
	SchemaVersion string    `json:"schema_version"`
	Tool          string    `json:"tool"`
	ScannedAt     time.Time `json:"scanned_at"`
	Root          string    `json:"root"`
	RulesLoaded   int       `json:"rules_loaded"`
	Summary       Summary   `json:"summary"`
	Findings      []Finding `json:"findings"`
	Warnings      []string  `json:"warnings"`
}

// Options controls a scan.
type Options struct {
	// MaxFileSize skips files larger than this many bytes. Zero means 5 MiB.
	MaxFileSize int64
	// RulesDir, when set, loads *.json rule files from this directory in
	// addition to the built-in set. A rule id that exists in both is an error.
	RulesDir string
	// Now is the time used for expiry checks and scanned_at. Zero means now.
	Now time.Time
	// DisplayRoot is the root name recorded in the result. Empty means the path argument.
	DisplayRoot string
	// ToolVersion is recorded in the result.
	ToolVersion string
}

// DefaultMaxFileSize is the default size cap per file.
const DefaultMaxFileSize = 5 << 20
