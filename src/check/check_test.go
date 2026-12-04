package check

import (
	"net"
	"strings"
	"testing"
	"time"
)

func TestParseTarget(t *testing.T) {
	ok := []struct {
		in   string
		def  int
		want Target
	}{
		{"example.com", 443, Target{"example.com", 443}},
		{"example.com:8443", 443, Target{"example.com", 8443}},
		{"example.com", 22, Target{"example.com", 22}},
		{"127.0.0.1:9", 443, Target{"127.0.0.1", 9}},
		{"[::1]:8443", 443, Target{"::1", 8443}},
		{"[::1]", 443, Target{"::1", 443}},
		{"::1", 443, Target{"::1", 443}},
		{" example.com ", 443, Target{"example.com", 443}},
	}
	for _, c := range ok {
		got, err := ParseTarget(c.in, c.def)
		if err != nil || got != c.want {
			t.Errorf("%q: got %v, %v; want %v", c.in, got, err, c.want)
		}
	}
	for _, in := range []string{"", ":443", "example.com:", "example.com:0", "example.com:99999", "example.com:abc",
		"https://example.com", "example.com/path", "[::1", "[example.com]:443", "[::1]x", "a:b:c"} {
		if _, err := ParseTarget(in, 443); err == nil {
			t.Errorf("%q: expected an error", in)
		}
	}
	if s := (Target{"::1", 443}).String(); s != "[::1]:443" {
		t.Errorf("String() = %q", s)
	}
}

func TestFailOn(t *testing.T) {
	cases := []struct {
		f    FailOn
		v    Verdict
		want bool
	}{
		{FailNever, NotReady, false}, {FailNever, Partial, false}, {FailNever, PQReady, false},
		{FailNotReady, NotReady, true}, {FailNotReady, Partial, false}, {FailNotReady, PQReady, false},
		{FailPartial, NotReady, true}, {FailPartial, Partial, true}, {FailPartial, PQReady, false},
		{FailPartial, NotChecked, false},
	}
	for _, c := range cases {
		if got := c.f.Exceeds(c.v); got != c.want {
			t.Errorf("%s.Exceeds(%s) = %v", c.f, c.v, got)
		}
	}
	if _, err := ParseFailOn("sometimes"); err == nil {
		t.Error("bad --fail-on value accepted")
	}
}

// silentServer accepts connections and never answers.
func silentServer(t *testing.T) Target {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	t.Cleanup(func() { close(done); ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { <-done; c.Close() }()
		}
	}()
	return addrTarget(t, ln.Addr())
}

func closedPort(t *testing.T) Target {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tg := addrTarget(t, ln.Addr())
	ln.Close()
	return tg
}

func wantKind(t *testing.T, res *Result, err error, kind ErrKind) {
	t.Helper()
	ce, ok := err.(*CheckError)
	if !ok {
		t.Fatalf("err = %v (%T), want *CheckError", err, err)
	}
	if ce.Kind != kind {
		t.Fatalf("kind %s (%s), want %s", ce.Kind, ce.Message, kind)
	}
	if strings.ContainsAny(ce.Message, "\r\n") {
		t.Errorf("message is not one line: %q", ce.Message)
	}
	if res == nil || res.Verdict != NotChecked || res.Error == nil || res.Error.Kind != kind {
		t.Errorf("result should be NOT-CHECKED with error info: %+v", res)
	}
	if !strings.Contains(res.VerdictReason, "not checked") {
		t.Errorf("reason %q must say not checked", res.VerdictReason)
	}
}

func TestErrorPaths(t *testing.T) {
	short := Options{Timeout: 300 * time.Millisecond}
	for _, mode := range []string{"tls", "ssh"} {
		run := func(tg Target) (*Result, error) {
			if mode == "ssh" {
				return CheckSSH(tg, short)
			}
			return CheckTLS(tg, short)
		}
		t.Run(mode+"/timeout", func(t *testing.T) {
			start := time.Now()
			res, err := run(silentServer(t))
			wantKind(t, res, err, KindTimeout)
			if d := time.Since(start); d > 3*time.Second {
				t.Errorf("took %v", d)
			}
		})
		t.Run(mode+"/refused", func(t *testing.T) {
			res, err := run(closedPort(t))
			wantKind(t, res, err, KindRefused)
		})
		t.Run(mode+"/bad hostname", func(t *testing.T) {
			res, err := run(Target{"nonexistent.invalid", 443})
			wantKind(t, res, err, KindDNS)
		})
	}
}

func TestRunDispatch(t *testing.T) {
	if _, err := Run("example.com:99999", Options{}); err == nil {
		t.Error("bad port accepted")
	} else if ce := err.(*CheckError); ce.Kind != KindUsage {
		t.Errorf("kind %s", ce.Kind)
	}
	tg := replayServer(t, fixture(t, "github.bin"))
	res, err := Run(tg.String(), Options{Timeout: 5 * time.Second, SSH: true})
	if err != nil || res.Protocol != "ssh" {
		t.Fatalf("--ssh dispatch: %v %+v", err, res)
	}
}

func TestEmptyListsAreNotNull(t *testing.T) {
	res := notChecked(Target{"h", 1}, "tls", Options{}, &CheckError{Kind: KindTimeout, Message: "x"})
	if res.Notes == nil || res.SchemaVersion != SchemaVersion {
		t.Errorf("%+v", res)
	}
}
