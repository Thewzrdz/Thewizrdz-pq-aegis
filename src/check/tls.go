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
	// CAFile is the --ca-file path when extra trust anchors were used for
	// the chain verification, empty otherwise.
	CAFile string `json:"ca_file,omitempty"`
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

func describeCert(c *x509.Certificate, host string, inter []*x509.Certificate, now time.Time, extra *x509.CertPool) *Certificate {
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
	// Verify against the system roots first. If that fails and extra trust
	// anchors were given, try those alone: the result is "system roots plus
	// extra roots" without relying on how each platform treats additions to
	// the system pool. The error reported is the one for the system roots.
	_, err := c.Verify(x509.VerifyOptions{DNSName: host, Intermediates: pool, CurrentTime: now})
	if err != nil && extra != nil {
		if _, err2 := c.Verify(x509.VerifyOptions{DNSName: host, Roots: extra, Intermediates: pool, CurrentTime: now}); err2 == nil {
			err = nil
		}
	}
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

// attemptResult is the outcome of one handshake attempt.
type attemptResult struct {
	hs    Handshake
	leaf  *x509.Certificate
	inter []*x509.Certificate
	// ce is set for failures that mean the endpoint could not be examined
	// (dial errors, timeouts, not TLS).
	ce *CheckError
	// hsTimeout is true when ce is a timeout after the TCP connection was
	// made: the server never answered the ClientHello.
	hsTimeout bool
	// alert is true when hs.Error is a TLS alert sent by the server, which
	// proves the peer speaks TLS.
	alert bool
}

// attempt makes one ordinary handshake offering only groups, then closes.
// Failures other than those in attemptResult.ce are recorded in
// Handshake.Error. minVersion is the lowest TLS version the client accepts.
func attempt(t Target, groups []tls.CurveID, minVersion uint16, opts Options) attemptResult {
	r := attemptResult{hs: Handshake{OfferedGroups: groupNames(groups)}}
	timeout := opts.timeout()
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	if isInvalidName(t.Host) {
		r.ce = classify(t.String(), timeout, invalidNameError(t.Host))
		return r
	}
	var d net.Dialer
	conn, err := d.DialContext(ctx, "tcp", t.String())
	if err != nil {
		r.ce = classify(t.String(), timeout, err)
		return r
	}
	defer conn.Close()

	cfg := &tls.Config{
		CurvePreferences: groups,
		// Verification is done by hand in describeCert so that facts are
		// collected even when the chain is invalid.
		InsecureSkipVerify: true, // #nosec G402 -- describeCert verifies chain and host name; no application data is sent
		MinVersion:         minVersion,
	}
	if net.ParseIP(t.Host) == nil {
		cfg.ServerName = t.Host
	}
	c := tls.Client(conn, cfg)
	defer c.Close()
	if err := c.HandshakeContext(ctx); err != nil {
		var rhe tls.RecordHeaderError
		if isTimeout(err) || errors.As(err, &rhe) {
			r.ce = classify(t.String(), timeout, err)
			r.hsTimeout = isTimeout(err)
			r.hs.Error = r.ce.Message
			return r
		}
		// crypto/tls reports an alert received from the peer as a
		// *net.OpError with Op "remote error".
		var oe *net.OpError
		r.alert = errors.As(err, &oe) && oe.Op == "remote error"
		r.hs.Error = oneLine(err.Error())
		return r
	}
	st := c.ConnectionState()
	id := uint16(st.CurveID)
	r.hs.Succeeded = true
	r.hs.NegotiatedGroup = GroupName(id)
	r.hs.NegotiatedGroupID = &id
	r.hs.TLSVersion = tlsVersionName(st.Version)
	r.hs.CipherSuite = tls.CipherSuiteName(st.CipherSuite)
	if len(st.PeerCertificates) > 0 {
		r.leaf, r.inter = st.PeerCertificates[0], st.PeerCertificates[1:]
	}
	return r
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

	// The hybrid ClientHello is larger than a classical one and some
	// middleboxes drop it. A dial failure ends the check, but a timeout
	// after the connection was made is recorded, and the classical attempt
	// still runs so the two cases can be told apart.
	hyb := attempt(t, hybridGroups, tls.VersionTLS12, opts)
	if hyb.ce != nil && !hyb.hsTimeout {
		return fail(hyb.ce)
	}
	// TLS 1.0 and 1.1 are accepted here only so that a server that supports
	// nothing newer is reported as NOT-READY with its version instead of as
	// "not a TLS service". They are never part of a PQ-READY result.
	cla := attempt(t, classicalGroups, tls.VersionTLS10, opts)
	if cla.ce != nil {
		return fail(cla.ce)
	}
	hh, ch := hyb.hs, cla.hs
	if !hh.Succeeded && !ch.Succeeded && !(hyb.alert && cla.alert) {
		ce := &CheckError{
			Kind: KindNotService, Target: t.String(),
			Message: fmt.Sprintf("no TLS handshake completed with %s (hybrid: %s; classical: %s)", t, hh.Error, ch.Error),
		}
		return fail(ce)
	}

	d := &TLSDetails{HybridHandshake: hh, ClassicalHandshake: ch, CAFile: opts.CAFile}
	res.TLS = d
	d.HybridNegotiated = hh.Succeeded && hh.NegotiatedGroupID != nil && IsHybridGroup(*hh.NegotiatedGroupID)

	if !hh.Succeeded && !ch.Succeeded {
		// Both handshakes failed, but both with a TLS alert from the
		// server: it speaks TLS and offers nothing this tool can complete.
		res.Verdict = NotReady
		res.VerdictReason = fmt.Sprintf("the server answered both handshakes with a TLS alert, so it speaks TLS but supports no TLS 1.2 or newer handshake this check could complete (hybrid: %s; classical: %s)", hh.Error, ch.Error)
		return res, nil
	}

	leaf, inter := hyb.leaf, hyb.inter
	if leaf == nil {
		leaf, inter = cla.leaf, cla.inter
	}
	if leaf != nil {
		d.Certificate = describeCert(leaf, t.Host, inter, opts.now(), opts.ExtraRoots)
	} else {
		res.Notes = append(res.Notes, "certificate: not checked (the server presented no certificate)")
	}
	if d.Certificate != nil && !d.Certificate.ChainVerified {
		res.Notes = append(res.Notes, "certificate chain did not verify for this host: "+d.Certificate.ChainError)
	}

	res.Verdict, res.VerdictReason = tlsVerdict(d)
	if hyb.hsTimeout && ch.Succeeded {
		res.Verdict = NotReady
		res.VerdictReason = fmt.Sprintf("the hybrid ClientHello got no answer within %s while a classical handshake succeeded (likely a middlebox or server that mishandles large ClientHellos)", opts.timeout())
	}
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
		if cv := d.ClassicalHandshake.TLSVersion; d.ClassicalHandshake.Succeeded && (cv == "TLS 1.0" || cv == "TLS 1.1" || cv == "TLS 1.2") {
			return NotReady, "the server negotiated " + cv + " at best; hybrid key exchange needs TLS 1.3 (the X25519MLKEM768 handshake failed: " + d.HybridHandshake.Error + ")"
		}
		return NotReady, "the handshake offering only X25519MLKEM768 failed: " + d.HybridHandshake.Error
	}
	if d.Certificate == nil {
		return Partial, "hybrid key exchange negotiated; certificate not checked"
	}
	switch d.Certificate.Classification {
	case ClassPostQuantum:
		// PQ-READY needs a certificate a client would trust. An expired
		// leaf, or one that does not chain to a trusted root for this host
		// name, proves nothing about readiness: anyone can mint a
		// self-signed ML-DSA certificate.
		switch {
		case d.Certificate.Expired:
			return Partial, "hybrid key exchange negotiated and the leaf certificate uses ML-DSA, but the certificate is expired; not counted as PQ-READY"
		case !d.Certificate.ChainVerified:
			return Partial, "hybrid key exchange negotiated and the leaf certificate uses ML-DSA, but the certificate chain did not verify for this host (" + d.Certificate.ChainError + "); not counted as PQ-READY"
		}
		return PQReady, "hybrid key exchange negotiated and the leaf certificate key and signature use ML-DSA, with a chain that verified for this host and is not expired"
	case ClassClassical:
		return Partial, "hybrid key exchange negotiated; the leaf certificate uses classical algorithms (" + d.Certificate.PublicKeyAlgorithm + ", " + d.Certificate.SignatureAlgorithm + ")"
	case ClassMixed:
		return Partial, "hybrid key exchange negotiated; the leaf certificate mixes classical and ML-DSA algorithms"
	}
	return Partial, "hybrid key exchange negotiated; the leaf certificate algorithm is not identified, so it is not counted as post-quantum"
}
