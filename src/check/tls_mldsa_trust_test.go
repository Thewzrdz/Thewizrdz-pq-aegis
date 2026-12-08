package check

import (
	"strings"
	"testing"
	"time"
)

// End to end: hybrid key exchange plus an ML-DSA-65 leaf from a test ML-DSA
// CA, checked over real loopback TLS 1.3 handshakes. This also answers the
// question in docs/standards-verified.md whether Go's crypto/tls completes a
// handshake with an ML-DSA certificate.
func TestMLDSAPQReadyEndToEnd(t *testing.T) {
	now := time.Now()
	ca := newMLDSACA(t)

	t.Run("trusted CA is PQ-READY", func(t *testing.T) {
		tg := mldsaServer(t, mldsaLeaf(t, ca, now.Add(-time.Hour), now.Add(24*time.Hour)))
		opts := testOpts
		opts.ExtraRoots, opts.CAFile = ca.pool(), "ca.pem"
		res, err := CheckTLS(tg, opts)
		if err != nil {
			t.Fatal(err)
		}
		c := res.TLS.Certificate
		if res.Verdict != PQReady {
			t.Fatalf("verdict %s (%s), want PQ-READY; cert %+v", res.Verdict, res.VerdictReason, c)
		}
		if !c.ChainVerified || c.Expired || c.ChainError != "" || c.SignatureAlgorithm != "ML-DSA-65" || c.PublicKeyAlgorithm != "ML-DSA-65" {
			t.Errorf("certificate: %+v", c)
		}
		if res.TLS.HybridHandshake.NegotiatedGroup != "X25519MLKEM768" || res.TLS.HybridHandshake.TLSVersion != "TLS 1.3" {
			t.Errorf("hybrid handshake: %+v", res.TLS.HybridHandshake)
		}
		if res.TLS.CAFile != "ca.pem" {
			t.Errorf("CAFile %q", res.TLS.CAFile)
		}
	})

	t.Run("same server, CA not trusted, is PARTIAL", func(t *testing.T) {
		tg := mldsaServer(t, mldsaLeaf(t, ca, now.Add(-time.Hour), now.Add(24*time.Hour)))
		res, err := CheckTLS(tg, testOpts)
		if err != nil {
			t.Fatal(err)
		}
		c := res.TLS.Certificate
		if res.Verdict != Partial || c.ChainVerified || c.ChainError == "" || c.Expired {
			t.Errorf("verdict %s (%s), cert %+v", res.Verdict, res.VerdictReason, c)
		}
		if !strings.Contains(res.VerdictReason, "did not verify") {
			t.Errorf("reason does not name the problem: %s", res.VerdictReason)
		}
	})

	t.Run("expired leaf under a trusted CA is PARTIAL", func(t *testing.T) {
		tg := mldsaServer(t, mldsaLeaf(t, ca, now.Add(-48*time.Hour), now.Add(-time.Hour)))
		opts := testOpts
		opts.ExtraRoots = ca.pool()
		res, err := CheckTLS(tg, opts)
		if err != nil {
			t.Fatal(err)
		}
		c := res.TLS.Certificate
		if res.Verdict != Partial || !c.Expired || c.ChainVerified {
			t.Errorf("verdict %s (%s), cert %+v", res.Verdict, res.VerdictReason, c)
		}
		if !strings.Contains(res.VerdictReason, "expired") {
			t.Errorf("reason does not name the problem: %s", res.VerdictReason)
		}
	})

	t.Run("a different CA in ExtraRoots does not help", func(t *testing.T) {
		other := newMLDSACA(t)
		tg := mldsaServer(t, mldsaLeaf(t, ca, now.Add(-time.Hour), now.Add(24*time.Hour)))
		opts := testOpts
		opts.ExtraRoots = other.pool()
		res, err := CheckTLS(tg, opts)
		if err != nil {
			t.Fatal(err)
		}
		if res.Verdict != Partial || res.TLS.Certificate.ChainVerified {
			t.Errorf("verdict %s, cert %+v", res.Verdict, res.TLS.Certificate)
		}
	})
}
