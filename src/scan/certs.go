package scan

import (
	"bytes"
	//lint:ignore SA1019 scan must recognise DSA keys found on disk; it never generates or uses them.
	"crypto/dsa"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"strings"
	"time"
)

// ML-DSA object identifiers, from RFC 9881 section 2. They are the same
// OIDs src/check counts as post-quantum. See docs/standards-verified.md.
var mldsaOIDs = map[string]string{
	"2.16.840.1.101.3.4.3.17": "44",
	"2.16.840.1.101.3.4.3.18": "65",
	"2.16.840.1.101.3.4.3.19": "87",
}

// keyDesc is what the parsers learn about a public or private key. It holds
// no key material.
type keyDesc struct {
	family string
	param  string
	bits   int
	curve  string
}

// describePublic returns the family and parameter for a parsed public key.
func describePublic(pub any) (keyDesc, bool) {
	switch k := pub.(type) {
	case *rsa.PublicKey:
		return keyDesc{family: "RSA", param: fmt.Sprint(k.N.BitLen()), bits: k.N.BitLen()}, true
	case *ecdsa.PublicKey:
		name := k.Curve.Params().Name
		return keyDesc{family: "ECDSA", param: name, bits: k.Curve.Params().BitSize, curve: name}, true
	case ed25519.PublicKey:
		return keyDesc{family: "Ed25519", bits: 256}, true
	case *dsa.PublicKey:
		return keyDesc{family: "DSA", param: fmt.Sprint(k.P.BitLen()), bits: k.P.BitLen()}, true
	}
	return keyDesc{}, false
}

// describePrivate does the same for a parsed private key. The key is not
// retained by the caller.
func describePrivate(priv any) (keyDesc, bool) {
	switch k := priv.(type) {
	case *rsa.PrivateKey:
		return describePublic(&k.PublicKey)
	case *ecdsa.PrivateKey:
		return describePublic(&k.PublicKey)
	case ed25519.PrivateKey:
		return keyDesc{family: "Ed25519", bits: 256}, true
	}
	return keyDesc{}, false
}

// describeECDH handles the key types that crypto/x509 returns as
// *ecdh.PrivateKey (X25519 only, for PKCS#8).
func describeECDH(priv any) keyDesc {
	k, ok := priv.(*ecdh.PrivateKey)
	if !ok {
		return keyDesc{}
	}
	switch k.Curve() {
	case ecdh.X25519():
		return keyDesc{family: "X25519", bits: 256}
	case ecdh.P256():
		return keyDesc{family: "ECDH", param: "P-256", bits: 256, curve: "P-256"}
	case ecdh.P384():
		return keyDesc{family: "ECDH", param: "P-384", bits: 384, curve: "P-384"}
	case ecdh.P521():
		return keyDesc{family: "ECDH", param: "P-521", bits: 521, curve: "P-521"}
	}
	return keyDesc{}
}

// spkiAlgOID reads the algorithm OID out of a SubjectPublicKeyInfo.
func spkiAlgOID(spki []byte) string {
	var s struct {
		Alg struct {
			Algorithm asn1.ObjectIdentifier
			Params    asn1.RawValue `asn1:"optional"`
		}
		Key asn1.BitString
	}
	if _, err := asn1.Unmarshal(spki, &s); err != nil {
		return ""
	}
	return s.Alg.Algorithm.String()
}

// sigOID reads the signature algorithm OID out of a certificate.
func sigOID(raw []byte) string {
	var c struct {
		TBS    asn1.RawValue
		SigAlg struct {
			Algorithm asn1.ObjectIdentifier
			Params    asn1.RawValue `asn1:"optional"`
		}
		Sig asn1.BitString
	}
	if _, err := asn1.Unmarshal(raw, &c); err != nil {
		return ""
	}
	return c.SigAlg.Algorithm.String()
}

// sigFamily maps a Go signature algorithm to a catalog family and parameter.
func sigFamily(c *x509.Certificate) (family, param, name string) {
	name = c.SignatureAlgorithm.String()
	switch c.SignatureAlgorithm {
	case x509.MD2WithRSA, x509.MD5WithRSA, x509.SHA1WithRSA, x509.SHA256WithRSA, x509.SHA384WithRSA,
		x509.SHA512WithRSA, x509.SHA256WithRSAPSS, x509.SHA384WithRSAPSS, x509.SHA512WithRSAPSS:
		return "RSA", "", name
	case x509.ECDSAWithSHA1, x509.ECDSAWithSHA256, x509.ECDSAWithSHA384, x509.ECDSAWithSHA512:
		return "ECDSA", "", name
	case x509.PureEd25519:
		return "Ed25519", "", name
	case x509.DSAWithSHA1, x509.DSAWithSHA256:
		return "DSA", "", name
	}
	if p, ok := mldsaOIDs[sigOID(c.Raw)]; ok {
		return "ML-DSA", p, "ML-DSA-" + p
	}
	return "", "", "unknown (OID " + sigOID(c.Raw) + ")"
}

// certFinding builds the finding for one parsed certificate.
func (rs *RuleSet) certFinding(c *x509.Certificate, rel string, line int, now time.Time) Finding {
	cat := rs.Catalog
	var kd keyDesc
	keyName := ""
	if d, ok := describePublic(c.PublicKey); ok {
		kd = d
		keyName = algName(d.family, d.param)
	} else if p, ok := mldsaOIDs[spkiAlgOID(c.RawSubjectPublicKeyInfo)]; ok {
		kd = keyDesc{family: "ML-DSA", param: p}
		keyName = "ML-DSA-" + p
	} else {
		keyName = "unknown (OID " + spkiAlgOID(c.RawSubjectPublicKeyInfo) + ")"
	}
	keyInfo := Info{Family: kd.family, Param: kd.param}
	if kd.family != "" {
		keyInfo = cat.Classify(kd.family, kd.param)
	} else {
		keyInfo = Info{Family: "unknown", Primitive: "signature", Classification: ClassUnknown}
	}
	sf, sp, sname := sigFamily(c)
	sigClass := ClassUnknown
	if sf != "" {
		sigClass = cat.Classify(sf, sp).Classification
	}
	sum := sha256.Sum256(c.Raw)
	f := Finding{
		Kind: KindCertificate, Path: rel, Line: line,
		Algorithm: keyInfo.Family, Parameter: keyInfo.Param,
		Primitive: "signature", Classification: worst(keyInfo.Classification, sigClass),
		Certificate: &CertInfo{
			Subject: c.Subject.String(), Issuer: c.Issuer.String(),
			SignatureAlgorithm: sname, SignatureFamily: sf, SignatureClassification: sigClass,
			PublicKeyAlgorithm: keyName, PublicKeyClassification: keyInfo.Classification, PublicKeyBits: kd.bits, PublicKeyCurve: kd.curve,
			NotBefore: c.NotBefore.UTC(), NotAfter: c.NotAfter.UTC(),
			Expired:           now.After(c.NotAfter),
			SHA256Fingerprint: hex.EncodeToString(sum[:]),
		},
	}
	if kd.family == "" {
		f.Note = "public key algorithm not recognised"
	}
	return f
}

func keyFinding(rel string, line int, typ, format string, kd keyDesc, cat *Catalog) Finding {
	f := Finding{Kind: KindKey, Path: rel, Line: line, Key: &KeyInfo{Type: typ, Format: format}}
	if kd.family == "" {
		f.Algorithm, f.Primitive, f.Classification = "unknown", "unknown", ClassUnknown
		f.Note = "key type not determined"
		return f
	}
	in := cat.Classify(kd.family, kd.param)
	f.Algorithm, f.Parameter, f.Primitive, f.Classification = in.Family, in.Param, in.Primitive, in.Classification
	return f
}

// opensshKeyType reads the key type string from an unencrypted-header
// OpenSSH private key container without touching the private section.
func opensshKeyType(der []byte) string {
	magic := []byte("openssh-key-v1\x00")
	if !bytes.HasPrefix(der, magic) {
		return ""
	}
	b := der[len(magic):]
	str := func() []byte {
		if len(b) < 4 {
			return nil
		}
		// The bounds are computed in uint64: in uint32, 4+n wraps for a
		// length near 2^32 and the slice expression panics.
		end := 4 + uint64(binary.BigEndian.Uint32(b))
		if end > uint64(len(b)) {
			b = nil
			return nil
		}
		s := b[4:end]
		b = b[end:]
		return s
	}
	str() // cipher name
	str() // kdf name
	str() // kdf options
	if len(b) < 4 {
		return ""
	}
	b = b[4:] // number of keys
	pub := str()
	if pub == nil {
		return ""
	}
	b = pub
	return string(str())
}

var opensshFamily = map[string]keyDesc{
	"ssh-ed25519":         {family: "Ed25519", bits: 256},
	"ssh-rsa":             {family: "RSA"},
	"ssh-dss":             {family: "DSA"},
	"ecdsa-sha2-nistp256": {family: "ECDSA", param: "P-256", bits: 256, curve: "P-256"},
	"ecdsa-sha2-nistp384": {family: "ECDSA", param: "P-384", bits: 384, curve: "P-384"},
	"ecdsa-sha2-nistp521": {family: "ECDSA", param: "P-521", bits: 521, curve: "P-521"},
}

// scanPEM finds every PEM block in data and returns findings and warnings.
// Key bytes are parsed to learn the type and are then dropped; nothing from
// a private key block is copied into a finding or a warning.
func (rs *RuleSet) scanPEM(rel string, data []byte, now time.Time) ([]Finding, []string) {
	var out []Finding
	var warns []string
	// pem.Decode skips malformed blocks itself and returns the next valid
	// one, so it is called once per block on the unread rest. Restarting it
	// at every "-----BEGIN " marker, or counting lines from the start of the
	// file for every block, made the work quadratic in the number of markers.
	rest := data
	line, counted := 1, 0
	for len(rest) > 0 {
		blk, after := pem.Decode(rest)
		if blk == nil {
			break
		}
		// The block starts at the last BEGIN marker before its end.
		consumed := len(data) - len(after)
		start := bytes.LastIndex(data[len(data)-len(rest):consumed], []byte("-----BEGIN "))
		start += len(data) - len(rest)
		line += bytes.Count(data[counted:start], []byte{'\n'})
		counted = start
		rest = after
		fs, w := rs.pemBlock(rel, line, blk, now)
		out = append(out, fs...)
		if w != "" {
			warns = append(warns, w)
		}
	}
	return out, warns
}

func (rs *RuleSet) pemBlock(rel string, line int, blk *pem.Block, now time.Time) ([]Finding, string) {
	cat := rs.Catalog
	warn := func(_ string, err error) ([]Finding, string) {
		return nil, fmt.Sprintf("%s:%d: cannot parse %s block: %s", rel, line, blk.Type, oneLine(err.Error()))
	}
	label := blk.Type
	encrypted := blk.Headers["DEK-Info"] != "" // legacy PEM encryption; never decrypted
	switch {
	case label == "CERTIFICATE":
		c, err := x509.ParseCertificate(blk.Bytes)
		if err != nil {
			return warn("certificate", err)
		}
		return []Finding{rs.certFinding(c, rel, line, now)}, ""
	case label == "CERTIFICATE REQUEST" || label == "NEW CERTIFICATE REQUEST":
		c, err := x509.ParseCertificateRequest(blk.Bytes)
		if err != nil {
			return warn("certificate request", err)
		}
		kd, _ := describePublic(c.PublicKey)
		return []Finding{keyFinding(rel, line, "certificate-request", label, kd, cat)}, ""
	case label == "PUBLIC KEY":
		k, err := x509.ParsePKIXPublicKey(blk.Bytes)
		if err != nil {
			if p, ok := mldsaOIDs[spkiAlgOID(blk.Bytes)]; ok {
				return []Finding{keyFinding(rel, line, "public-key", label, keyDesc{family: "ML-DSA", param: p}, cat)}, ""
			}
			return warn("public key", err)
		}
		kd, _ := describePublic(k)
		return []Finding{keyFinding(rel, line, "public-key", label, kd, cat)}, ""
	case label == "RSA PUBLIC KEY":
		k, err := x509.ParsePKCS1PublicKey(blk.Bytes)
		if err != nil {
			return warn("public key", err)
		}
		kd, _ := describePublic(k)
		return []Finding{keyFinding(rel, line, "public-key", label, kd, cat)}, ""
	case strings.HasSuffix(label, "PRIVATE KEY"):
		return []Finding{rs.privateKeyFinding(rel, line, blk, encrypted)}, ""
	}
	return nil, ""
}

// privateKeyFinding reports the type of a private key block. The parsed key
// is local to this function and is not returned.
func (rs *RuleSet) privateKeyFinding(rel string, line int, blk *pem.Block, encrypted bool) Finding {
	cat := rs.Catalog
	label := blk.Type
	var kd keyDesc
	switch {
	case encrypted || label == "ENCRYPTED PRIVATE KEY":
		f := keyFinding(rel, line, "private-key", label, keyDesc{}, cat)
		f.Note = "encrypted private key: algorithm not read"
		return f
	case label == "OPENSSH PRIVATE KEY":
		kt := opensshKeyType(blk.Bytes)
		kd = opensshFamily[kt]
		if kd.family == "" && strings.HasPrefix(kt, "sk-") {
			f := keyFinding(rel, line, "private-key", label, keyDesc{}, cat)
			f.Note = "OpenSSH security key type " + kt
			return f
		}
	case label == "RSA PRIVATE KEY":
		if k, err := x509.ParsePKCS1PrivateKey(blk.Bytes); err == nil {
			kd, _ = describePrivate(k)
		}
	case label == "EC PRIVATE KEY":
		if k, err := x509.ParseECPrivateKey(blk.Bytes); err == nil {
			kd, _ = describePrivate(k)
		}
	case label == "DSA PRIVATE KEY":
		kd = keyDesc{family: "DSA"}
	case label == "PRIVATE KEY":
		if k, err := x509.ParsePKCS8PrivateKey(blk.Bytes); err == nil {
			kd, _ = describePrivate(k)
			if kd.family == "" {
				kd = describeECDH(k)
			}
		}
	}
	return keyFinding(rel, line, "private-key", label, kd, cat)
}

func oneLine(s string) string { return strings.Join(strings.Fields(s), " ") }

// scanDER tries to read a whole file as a DER certificate or key. It returns
// ok=false if the content is none of those.
func (rs *RuleSet) scanDER(rel string, data []byte, now time.Time) ([]Finding, bool) {
	cat := rs.Catalog
	if c, err := x509.ParseCertificate(data); err == nil {
		return []Finding{rs.certFinding(c, rel, 0, now)}, true
	}
	if k, err := x509.ParsePKCS8PrivateKey(data); err == nil {
		kd, _ := describePrivate(k)
		if kd.family == "" {
			kd = describeECDH(k)
		}
		return []Finding{keyFinding(rel, 0, "private-key", "DER", kd, cat)}, true
	}
	if k, err := x509.ParsePKCS1PrivateKey(data); err == nil {
		kd, _ := describePrivate(k)
		return []Finding{keyFinding(rel, 0, "private-key", "DER", kd, cat)}, true
	}
	if k, err := x509.ParseECPrivateKey(data); err == nil {
		kd, _ := describePrivate(k)
		return []Finding{keyFinding(rel, 0, "private-key", "DER", kd, cat)}, true
	}
	if k, err := x509.ParsePKIXPublicKey(data); err == nil {
		kd, _ := describePublic(k)
		return []Finding{keyFinding(rel, 0, "public-key", "DER", kd, cat)}, true
	}
	if c, err := x509.ParseCertificateRequest(data); err == nil {
		kd, _ := describePublic(c.PublicKey)
		return []Finding{keyFinding(rel, 0, "certificate-request", "DER", kd, cat)}, true
	}
	return nil, false
}
