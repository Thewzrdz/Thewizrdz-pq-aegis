package check

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"net"
	"strconv"
	"time"
)

// TLS group identifiers from the IANA TLS Supported Groups registry.
// See docs/standards-verified.md.
const (
	groupSecp256r1          = 23
	groupSecp384r1          = 24
	groupSecp521r1          = 25
	groupX25519             = 29
	groupSecP256r1MLKEM768  = 4587
	groupX25519MLKEM768     = 4588
	groupSecP384r1MLKEM1024 = 4589
)

// GroupName returns the IANA name for a TLS group id, or "unknown (0x....)".
func GroupName(id uint16) string {
	switch id {
	case 0:
		return "none"
	case groupSecp256r1:
		return "secp256r1"
	case groupSecp384r1:
		return "secp384r1"
	case groupSecp521r1:
		return "secp521r1"
	case groupX25519:
		return "x25519"
	case groupSecP256r1MLKEM768:
		return "SecP256r1MLKEM768"
	case groupX25519MLKEM768:
		return "X25519MLKEM768"
	case groupSecP384r1MLKEM1024:
		return "SecP384r1MLKEM1024"
	}
	return fmt.Sprintf("unknown (0x%04x)", id)
}

// IsHybridGroup reports whether the group id is a known ML-KEM hybrid group.
func IsHybridGroup(id uint16) bool {
	return id == groupX25519MLKEM768 || id == groupSecP256r1MLKEM768 || id == groupSecP384r1MLKEM1024
}

// Handshake describes one TLS handshake attempt.
type Handshake struct {
	OfferedGroups     []string `json:"offered_groups"`
	Succeeded         bool     `json:"succeeded"`
	NegotiatedGroup   string   `json:"negotiated_group,omitempty"`
	NegotiatedGroupID *uint16  `json:"negotiated_group_id,omitempty"`
	TLSVersion        string   `json:"tls_version,omitempty"`
	CipherSuite       string   `json:"cipher_suite,omitempty"`
	Error             string   `json:"error,omitempty"`
}

// Certificate describes the leaf certificate presented by the server.
type Certificate struct {
	Subject            string    `json:"subject"`
	Issuer             string    `json:"issuer"`
	SignatureAlgorithm string    `json:"signature_algorithm"`
	SignatureOID       string    `json:"signature_algorithm_oid"`
	PublicKeyAlgorithm string    `json:"public_key_algorithm"`
	PublicKeyOID       string    `json:"public_key_algorithm_oid"`
	PublicKeyBits      int       `json:"public_key_bits"`
	NotBefore          time.Time `json:"not_before"`
	NotAfter           time.Time `json:"not_after"`
	Expired            bool      `json:"expired"`
	ChainVerified      bool      `json:"chain_verified"`
	ChainError         string    `json:"chain_error,omitempty"`
	Classification     string    `json:"classification"`
}

// TLSDetails holds the facts collected from the two handshakes.
type TLSDetails struct {
	HybridHandshake    Handshake    `json:"hybrid_handshake"`
	ClassicalHandshake Handshake    `json:"classical_handshake"`
	HybridNegotiated   bool         `json:"hybrid_negotiated"`
	Certificate        *Certificate `json:"certificate"`
}

// Certificate classifications.
const (
	ClassPostQuantum = "post-quantum"
	ClassClassical   = "classical"
	ClassMixed       = "mixed"
	ClassUnknown     = "unknown"
)

// ML-DSA signature OIDs (RFC 9881, NIST CSOR). Only these are accepted as
// post-quantum. See docs/standards-verified.md.
var mldsaOIDs = map[string]string{
	"2.16.840.1.101.3.4.3.17": "ML-DSA-44",
	"2.16.840.1.101.3.4.3.18": "ML-DSA-65",
	"2.16.840.1.101.3.4.3.19": "ML-DSA-87",
}

// ClassifyCertificate decides whether a certificate uses post-quantum
// algorithms. A certificate is post-quantum only if both its public key and
// its signature use a verified ML-DSA OID. Anything Go and this table cannot
// identify is "unknown", never post-quantum.
func ClassifyCertificate(sigOID, keyOID string, pub x509.PublicKeyAlgorithm) string {
	_, sigPQ := mldsaOIDs[sigOID]
	_, keyPQ := mldsaOIDs[keyOID]
	classicalKey := pub == x509.RSA || pub == x509.ECDSA || pub == x509.Ed25519
	switch {
	case sigPQ && keyPQ:
		return ClassPostQuantum
	case classicalKey && sigPQ, keyPQ && !sigPQ:
		return ClassMixed
	case classicalKey:
		return ClassClassical
	}
	return ClassUnknown
}

type certOuter struct {
	TBS    asn1.RawValue
	SigAlg pkix.AlgorithmIdentifier
	Sig    asn1.BitString
}

type spki struct {
	Algorithm pkix.AlgorithmIdentifier
	Key       asn1.BitString
}

// certOIDs reads the signature and public key algorithm OIDs straight from
// the DER, so they are available even when Go does not recognise them.
func certOIDs(c *x509.Certificate) (sig, key string) {
	var o certOuter
	if rest, err := asn1.Unmarshal(c.Raw, &o); err == nil && len(rest) == 0 {
		sig = o.SigAlg.Algorithm.String()
	}
	var s spki
	if _, err := asn1.Unmarshal(c.RawSubjectPublicKeyInfo, &s); err == nil {
		key = s.Algorithm.Algorithm.String()
	}
	return sig, key
}

func describeCert(c *x509.Certificate, host string, inter []*x509.Certificate, now time.Time) *Certificate {
	sigOID, keyOID := certOIDs(c)
	out := &Certificate{
		Subject:      c.Subject.String(),
		Issuer:       c.Issuer.String(),
		SignatureOID: sigOID,
		PublicKeyOID: keyOID,
		NotBefore:    c.NotBefore.UTC(),
		NotAfter:     c.NotAfter.UTC(),
		Expired:      now.After(c.NotAfter),
	}
	if c.SignatureAlgorithm == x509.UnknownSignatureAlgorithm {
		if name, ok := mldsaOIDs[sigOID]; ok {
			out.SignatureAlgorithm = name
		} else {
			out.SignatureAlgorithm = "unknown (OID " + sigOID + ")"
		}
	} else {
		out.SignatureAlgorithm = c.SignatureAlgorithm.String()
	}
	switch pk := c.PublicKey.(type) {
	case *rsa.PublicKey:
		out.PublicKeyAlgorithm = "RSA"
		out.PublicKeyBits = pk.N.BitLen()
	case *ecdsa.PublicKey:
		out.PublicKeyAlgorithm = "ECDSA " + pk.Curve.Params().Name
		out.PublicKeyBits = pk.Curve.Params().BitSize
	case ed25519.PublicKey:
		out.PublicKeyAlgorithm = "Ed25519"
		out.PublicKeyBits = 256
	default:
		if name, ok := mldsaOIDs[keyOID]; ok {
			out.PublicKeyAlgorithm = name
		} else {
			out.PublicKeyAlgorithm = "unknown (OID " + keyOID + ")"
		}
	}
	out.Classification = ClassifyCertificate(sigOID, keyOID, c.PublicKeyAlgorithm)

	pool := x509.NewCertPool()
	for _, ic := range inter {
		pool.AddCert(ic)
	}
	_, err := c.Verify(x509.VerifyOptions{DNSName: host, Intermediates: pool, CurrentTime: now})
	out.ChainVerified = err == nil
	if err != nil {
		out.ChainError = oneLine(err.Error())
	}
	return out
}

func tlsVersionName(v uint16) string {
	switch v {
	case tls.VersionTLS10:
		return "TLS 1.0"
	case tls.VersionTLS11:
		return "TLS 1.1"
	case tls.VersionTLS12:
		return "TLS 1.2"
	case tls.VersionTLS13:
		return "TLS 1.3"
	}
	return "unknown (0x" + strconv.FormatUint(uint64(v), 16) + ")"
}

func groupNames(ids []tls.CurveID) []string {
	var out []string
	for _, id := range ids {
		out = append(out, GroupName(uint16(id)))
	}
	return out
}

// attempt makes one ordinary handshake offering only groups, then closes.
// A *CheckError is returned for failures that mean the endpoint could not be
// examined (dial errors, timeouts, not TLS). Other handshake failures are
// recorded in Handshake.Error.
func attempt(t Target, groups []tls.CurveID, opts Options) (Handshake, *x509.Certificate, []*x509.Certificate, *CheckError) {
	hs := Handshake{OfferedGroups: groupNames(groups)}
	timeout := opts.timeout()
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	if isInvalidName(t.Host) {
		return hs, nil, nil, classify(t.String(), timeout, invalidNameError(t.Host))
	}
	var d net.Dialer
	conn, err := d.DialContext(ctx, "tcp", t.String())
	if err != nil {
		return hs, nil, nil, classify(t.String(), timeout, err)
	}
	defer conn.Close()

	cfg := &tls.Config{
		CurvePreferences: groups,
		// Verification is done by hand below so that facts are collected
		// even when the chain is invalid.
		InsecureSkipVerify: true,
		MinVersion:         tls.VersionTLS12,
	}
	if net.ParseIP(t.Host) == nil {
		cfg.ServerName = t.Host
	}
	c := tls.Client(conn, cfg)
	defer c.Close()
	if err := c.HandshakeContext(ctx); err != nil {
		var rhe tls.RecordHeaderError
		if isTimeout(err) || errors.As(err, &rhe) {
			return hs, nil, nil, classify(t.String(), timeout, err)
		}
		hs.Error = oneLine(err.Error())
		return hs, nil, nil, nil
	}
	st := c.ConnectionState()
	id := uint16(st.CurveID)
	hs.Succeeded = true
	hs.NegotiatedGroup = GroupName(id)
	hs.NegotiatedGroupID = &id
	hs.TLSVersion = tlsVersionName(st.Version)
	hs.CipherSuite = tls.CipherSuiteName(st.CipherSuite)
	if len(st.PeerCertificates) == 0 {
		return hs, nil, nil, nil
	}
	return hs, st.PeerCertificates[0], st.PeerCertificates[1:], nil
}

// CheckTLS runs the hybrid and classical handshakes against t.
func CheckTLS(t Target, opts Options) (*Result, error) {
	hybridGroups := []tls.CurveID{tls.X25519MLKEM768}
	classicalGroups := []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384, tls.CurveP521}

	res := &Result{
		SchemaVersion: SchemaVersion,
		Target:        t,
		Protocol:      "tls",
		CheckedAt:     opts.now().UTC(),
		Notes:         []string{},
	}
	fail := func(ce *CheckError) (*Result, error) {
		return notChecked(t, "tls", opts, ce), ce
	}

	hh, hleaf, hinter, ce := attempt(t, hybridGroups, opts)
	if ce != nil {
		return fail(ce)
	}
	ch, cleaf, cinter, ce := attempt(t, classicalGroups, opts)
	if ce != nil {
		return fail(ce)
	}
	if !hh.Succeeded && !ch.Succeeded {
		ce := &CheckError{
			Kind: KindNotService, Target: t.String(),
			Message: fmt.Sprintf("no TLS handshake completed with %s (hybrid: %s; classical: %s)", t, hh.Error, ch.Error),
		}
		return fail(ce)
	}

	d := &TLSDetails{HybridHandshake: hh, ClassicalHandshake: ch}
	res.TLS = d
	d.HybridNegotiated = hh.Succeeded && hh.NegotiatedGroupID != nil && IsHybridGroup(*hh.NegotiatedGroupID)

	leaf, inter := hleaf, hinter
	if leaf == nil {
		leaf, inter = cleaf, cinter
	}
	if leaf != nil {
		d.Certificate = describeCert(leaf, t.Host, inter, opts.now())
	} else {
		res.Notes = append(res.Notes, "certificate: not checked (the server presented no certificate)")
	}
	if d.Certificate != nil && !d.Certificate.ChainVerified {
		res.Notes = append(res.Notes, "certificate chain did not verify for this host: "+d.Certificate.ChainError)
	}

	res.Verdict, res.VerdictReason = tlsVerdict(d)
	if d.Certificate != nil && d.Certificate.Classification == ClassUnknown {
		res.Notes = append(res.Notes, "certificate algorithm not identified: signature OID "+d.Certificate.SignatureOID+", public key OID "+d.Certificate.PublicKeyOID)
	}
	return res, nil
}

// tlsVerdict applies the verdict rules to collected facts.
func tlsVerdict(d *TLSDetails) (Verdict, string) {
	if !d.HybridNegotiated {
		if d.HybridHandshake.Succeeded {
			return NotReady, "the hybrid-only handshake completed but did not negotiate a hybrid group (" + d.HybridHandshake.NegotiatedGroup + ")"
		}
		return NotReady, "the handshake offering only X25519MLKEM768 failed: " + d.HybridHandshake.Error
	}
	if d.Certificate == nil {
		return Partial, "hybrid key exchange negotiated; certificate not checked"
	}
	switch d.Certificate.Classification {
	case ClassPostQuantum:
		return PQReady, "hybrid key exchange negotiated and the leaf certificate key and signature use ML-DSA"
	case ClassClassical:
		return Partial, "hybrid key exchange negotiated; the leaf certificate uses classical algorithms (" + d.Certificate.PublicKeyAlgorithm + ", " + d.Certificate.SignatureAlgorithm + ")"
	case ClassMixed:
		return Partial, "hybrid key exchange negotiated; the leaf certificate mixes classical and ML-DSA algorithms"
	}
	return Partial, "hybrid key exchange negotiated; the leaf certificate algorithm is not identified, so it is not counted as post-quantum"
}
