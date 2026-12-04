package check

import (
	"os"
	"testing"
)

// TestLiveHybridEndpoint touches the public internet, so it only runs when
// AEGIS_LIVE=1. CI does not set it.
func TestLiveHybridEndpoint(t *testing.T) {
	if os.Getenv("AEGIS_LIVE") != "1" {
		t.Skip("set AEGIS_LIVE=1 to run tests that contact the public internet")
	}
	res, err := Run("cloudflare.com", Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("verdict %s: %s", res.Verdict, res.VerdictReason)
	if res.TLS == nil || res.TLS.Certificate == nil {
		t.Fatal("no TLS facts collected")
	}
}
