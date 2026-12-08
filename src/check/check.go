package check

import (
	"crypto/x509"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"
)

// SchemaVersion is the version of the JSON output. See docs/check-output.md.
const SchemaVersion = "1"

// Verdict is the overall result for one endpoint.
type Verdict string

const (
	PQReady    Verdict = "PQ-READY"
	Partial    Verdict = "PARTIAL"
	NotReady   Verdict = "NOT-READY"
	NotChecked Verdict = "NOT-CHECKED"
)

// FailOn is the --fail-on threshold.
type FailOn string

const (
	FailNever    FailOn = "never"
	FailPartial  FailOn = "partial"
	FailNotReady FailOn = "not-ready"
)

// ParseFailOn parses a --fail-on value.
func ParseFailOn(s string) (FailOn, error) {
	switch FailOn(s) {
	case FailNever, FailPartial, FailNotReady:
		return FailOn(s), nil
	}
	return "", fmt.Errorf("invalid --fail-on %q (want not-ready, partial or never)", s)
}

// Exceeds reports whether verdict v is at or worse than the threshold.
// NOT-CHECKED never "exceeds": the CLI reports it with its own exit code.
func (f FailOn) Exceeds(v Verdict) bool {
	switch f {
	case FailNotReady:
		return v == NotReady
	case FailPartial:
		return v == NotReady || v == Partial
	}
	return false
}

// Target is a parsed host and port.
type Target struct {
	Host string `json:"host"`
	Port int    `json:"port"`
}

// String returns host:port, with brackets for IPv6 literals.
func (t Target) String() string {
	return net.JoinHostPort(t.Host, strconv.Itoa(t.Port))
}

// ParseTarget accepts host, host:port, [ipv6] and [ipv6]:port. A bare IPv6
// literal such as ::1 is also accepted. defaultPort is used when no port is given.
func ParseTarget(s string, defaultPort int) (Target, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return Target{}, fmt.Errorf("empty target")
	}
	if strings.Contains(s, "://") || strings.ContainsAny(s, "/ \t") {
		return Target{}, fmt.Errorf("invalid target %q: want host[:port], not a URL", s)
	}
	host, portStr := s, ""
	switch {
	case strings.HasPrefix(s, "["):
		end := strings.Index(s, "]")
		if end < 0 {
			return Target{}, fmt.Errorf("invalid target %q: missing ]", s)
		}
		host = s[1:end]
		rest := s[end+1:]
		if rest != "" {
			if !strings.HasPrefix(rest, ":") {
				return Target{}, fmt.Errorf("invalid target %q", s)
			}
			portStr = rest[1:]
		}
		if net.ParseIP(host) == nil {
			return Target{}, fmt.Errorf("invalid target %q: not an IPv6 address inside []", s)
		}
	case strings.Count(s, ":") == 1:
		i := strings.Index(s, ":")
		host, portStr = s[:i], s[i+1:]
		if portStr == "" {
			return Target{}, fmt.Errorf("invalid target %q: empty port", s)
		}
	case strings.Count(s, ":") > 1:
		if net.ParseIP(s) == nil {
			return Target{}, fmt.Errorf("invalid target %q", s)
		}
	}
	if host == "" {
		return Target{}, fmt.Errorf("invalid target %q: empty host", s)
	}
	port := defaultPort
	if portStr != "" {
		p, err := strconv.Atoi(portStr)
		if err != nil || p < 1 || p > 65535 {
			return Target{}, fmt.Errorf("invalid target %q: bad port %q", s, portStr)
		}
		port = p
	}
	return Target{Host: host, Port: port}, nil
}

// Options controls a check.
type Options struct {
	// Timeout applies to each connection attempt (dial plus handshake or banner exchange).
	Timeout time.Duration
	// SSH forces an SSH check regardless of port.
	SSH bool
	// ExtraRoots, when non-nil, holds trust anchors accepted IN ADDITION to
	// the system roots when the TLS leaf certificate chain is verified. A
	// chain is verified if it verifies against the system roots or against
	// ExtraRoots. nil means system roots only.
	ExtraRoots *x509.CertPool
	// CAFile is the path ExtraRoots was loaded from. It is only reported in
	// the output (TLSDetails.CAFile); the library never reads it.
	CAFile string
	// Now overrides the clock for tests.
	Now func() time.Time
}

func (o Options) timeout() time.Duration {
	if o.Timeout <= 0 {
		return 10 * time.Second
	}
	return o.Timeout
}

func (o Options) now() time.Time {
	if o.Now != nil {
		return o.Now()
	}
	return time.Now()
}

// ErrorInfo is the JSON form of a failed check.
type ErrorInfo struct {
	Kind    ErrKind `json:"kind"`
	Message string  `json:"message"`
}

// Result is the full report for one endpoint. Its JSON form is documented in
// docs/check-output.md and carries SchemaVersion.
type Result struct {
	SchemaVersion string      `json:"schema_version"`
	Target        Target      `json:"target"`
	Protocol      string      `json:"protocol"`
	CheckedAt     time.Time   `json:"checked_at"`
	Verdict       Verdict     `json:"verdict"`
	VerdictReason string      `json:"verdict_reason"`
	Notes         []string    `json:"notes"`
	TLS           *TLSDetails `json:"tls,omitempty"`
	SSH           *SSHDetails `json:"ssh,omitempty"`
	Error         *ErrorInfo  `json:"error,omitempty"`
}

// Run checks the endpoint in target. Port 22 or Options.SSH selects SSH;
// everything else is TLS (default port 443). When the check cannot run, the
// returned error is a *CheckError and the Result (if non-nil) has verdict NOT-CHECKED.
func Run(target string, opts Options) (*Result, error) {
	def := 443
	if opts.SSH {
		def = 22
	}
	t, err := ParseTarget(target, def)
	if err != nil {
		return nil, &CheckError{Kind: KindUsage, Target: target, Message: err.Error(), Err: err}
	}
	if opts.SSH || t.Port == 22 {
		return CheckSSH(t, opts)
	}
	return CheckTLS(t, opts)
}

func notChecked(t Target, proto string, opts Options, ce *CheckError) *Result {
	return &Result{
		SchemaVersion: SchemaVersion,
		Target:        t,
		Protocol:      proto,
		CheckedAt:     opts.now().UTC(),
		Verdict:       NotChecked,
		VerdictReason: "not checked: " + ce.Message,
		Notes:         []string{},
		Error:         &ErrorInfo{Kind: ce.Kind, Message: ce.Message},
	}
}
