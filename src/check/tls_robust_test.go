package check

import (
	"bytes"
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

// replayConn serves bytes that were already read before the rest of the stream.
type replayConn struct {
	net.Conn
	r io.Reader
}

func (c *replayConn) Read(p []byte) (int, error) { return c.r.Read(p) }

// blackholeServer completes normal TLS handshakes, but when the first TLS
// record is larger than limit bytes it reads it and then says nothing,
// like a middlebox that drops a large ClientHello (M1).
func blackholeServer(t *testing.T, cfg *tls.Config, limit int) Target {
	t.Helper()
	cfg.Certificates = []tls.Certificate{selfSigned(t)}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(8 * time.Second))
				hdr := make([]byte, 5)
				if _, err := io.ReadFull(c, hdr); err != nil {
					return
				}
				n := int(binary.BigEndian.Uint16(hdr[3:5]))
				body := make([]byte, n)
				if _, err := io.ReadFull(c, body); err != nil {
					return
				}
				if n > limit {
					_, _ = io.Copy(io.Discard, c) // hang until the client gives up
					return
				}
				rc := &replayConn{Conn: c, r: io.MultiReader(bytes.NewReader(hdr), bytes.NewReader(body), c)}
				_ = tls.Server(rc, cfg).Handshake()
			}()
		}
	}()
	return addrTarget(t, ln.Addr())
}

// M1: when the hybrid ClientHello gets no answer but a classical handshake
// works, the result is NOT-READY with an explanation, not NOT-CHECKED.
func TestTLSHybridClientHelloBlackholed(t *testing.T) {
	tg := blackholeServer(t, &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519}}, 1000)
	opts := Options{Timeout: 1500 * time.Millisecond}
	start := time.Now()
	res, err := CheckTLS(tg, opts)
	if err != nil {
		t.Fatalf("want a NOT-READY result, got error: %v", err)
	}
	if res.Verdict != NotReady {
		t.Errorf("verdict %s, want NOT-READY (%s)", res.Verdict, res.VerdictReason)
	}
	if !strings.Contains(res.VerdictReason, "no answer") || !strings.Contains(res.VerdictReason, "classical handshake succeeded") {
		t.Errorf("reason: %s", res.VerdictReason)
	}
	if !res.TLS.ClassicalHandshake.Succeeded || res.TLS.HybridHandshake.Succeeded || res.TLS.HybridHandshake.Error == "" {
		t.Errorf("handshakes: hybrid %+v classical %+v", res.TLS.HybridHandshake, res.TLS.ClassicalHandshake)
	}
	if el := time.Since(start); el > 2*opts.Timeout+2*time.Second {
		t.Errorf("took %v, bound is two attempts of %v", el, opts.Timeout)
	}
}

// A server that answers nothing to either handshake is still NOT-CHECKED.
func TestTLSNoAnswerAtAllIsNotChecked(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); _, _ = io.Copy(io.Discard, c) }()
		}
	}()
	res, err := CheckTLS(addrTarget(t, ln.Addr()), Options{Timeout: 500 * time.Millisecond})
	ce, ok := err.(*CheckError)
	if !ok || ce.Kind != KindTimeout || res.Verdict != NotChecked {
		t.Errorf("err %v, result %+v", err, res)
	}
}

// M3: a server that supports only TLS 1.0 or 1.1 is NOT-READY, with the
// version reported, not "not a TLS service".
func TestTLSLegacyVersionOnlyServers(t *testing.T) {
	for _, v := range []struct {
		ver  uint16
		name string
	}{{tls.VersionTLS10, "TLS 1.0"}, {tls.VersionTLS11, "TLS 1.1"}} {
		t.Run(v.name, func(t *testing.T) {
			tg := tlsServer(t, &tls.Config{MinVersion: v.ver, MaxVersion: v.ver})
			res, err := CheckTLS(tg, testOpts)
			if err != nil {
				t.Fatalf("want NOT-READY, got error: %v", err)
			}
			if res.Verdict != NotReady {
				t.Errorf("verdict %s, want NOT-READY (%s)", res.Verdict, res.VerdictReason)
			}
			c := res.TLS.ClassicalHandshake
			if !c.Succeeded || c.TLSVersion != v.name {
				t.Errorf("classical handshake: %+v", c)
			}
			if !strings.Contains(res.VerdictReason, v.name) {
				t.Errorf("reason does not name the version: %s", res.VerdictReason)
			}
		})
	}
}

// M3 fallback: a server that sends a TLS alert to both handshakes speaks TLS
// and is NOT-READY, not "not a TLS service". Here no cipher suite is shared.
func TestTLSAlertToBothHandshakes(t *testing.T) {
	tg := tlsServer(t, &tls.Config{
		MinVersion:   tls.VersionTLS12,
		MaxVersion:   tls.VersionTLS12,
		CipherSuites: []uint16{tls.TLS_RSA_WITH_AES_128_CBC_SHA}, // no key for it in the ECDSA test cert
	})
	res, err := CheckTLS(tg, testOpts)
	if err != nil {
		t.Fatalf("want NOT-READY, got error: %v", err)
	}
	if res.Verdict != NotReady || res.TLS == nil || res.TLS.HybridHandshake.Succeeded || res.TLS.ClassicalHandshake.Succeeded {
		t.Errorf("result: %s %s", res.Verdict, res.VerdictReason)
	}
}
