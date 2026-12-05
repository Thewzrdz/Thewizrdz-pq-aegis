package check

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"syscall"
	"time"
)

// ErrKind says why a check could not run.
type ErrKind string

const (
	KindTimeout    ErrKind = "timeout"
	KindRefused    ErrKind = "connection-refused"
	KindDNS        ErrKind = "dns"
	KindNotService ErrKind = "not-a-service"
	KindOther      ErrKind = "other"
	KindUsage      ErrKind = "usage"
)

// CheckError means the check could not run. The endpoint verdict is then
// NOT-CHECKED. Error() is always a single line.
type CheckError struct {
	Kind    ErrKind
	Target  string
	Message string
	Err     error
}

func (e *CheckError) Error() string { return e.Message }
func (e *CheckError) Unwrap() error { return e.Err }

// wsaECONNREFUSED is the Windows socket error for a refused connection.
// errors.Is(err, syscall.ECONNREFUSED) does not match it on Windows.
const wsaECONNREFUSED = 10061

func isTimeout(err error) bool {
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, os.ErrDeadlineExceeded) {
		return true
	}
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

func isRefused(err error) bool {
	if errors.Is(err, syscall.ECONNREFUSED) {
		return true
	}
	var en syscall.Errno
	if errors.As(err, &en) && uintptr(en) == wsaECONNREFUSED {
		return true
	}
	return strings.Contains(strings.ToLower(err.Error()), "actively refused") ||
		strings.Contains(strings.ToLower(err.Error()), "connection refused")
}

// classify turns a dial or I/O error into a CheckError.
func classify(target string, timeout time.Duration, err error) *CheckError {
	var dnsErr *net.DNSError
	switch {
	case errors.As(err, &dnsErr):
		return &CheckError{KindDNS, target, fmt.Sprintf("cannot resolve host %q: %s", dnsErr.Name, dnsReason(dnsErr)), err}
	case isTimeout(err):
		return &CheckError{KindTimeout, target, fmt.Sprintf("timed out after %s talking to %s", timeout, target), err}
	case isRefused(err):
		return &CheckError{KindRefused, target, fmt.Sprintf("connection refused by %s", target), err}
	}
	var rhe tls.RecordHeaderError
	if errors.As(err, &rhe) {
		return &CheckError{KindNotService, target, fmt.Sprintf("%s does not look like a TLS service", target), err}
	}
	return &CheckError{KindOther, target, fmt.Sprintf("cannot check %s: %s", target, oneLine(err.Error())), err}
}

func dnsReason(e *net.DNSError) string {
	if e.IsNotFound {
		return "no such host"
	}
	if e.IsTimeout {
		return "DNS lookup timed out"
	}
	return oneLine(e.Err)
}

func oneLine(s string) string {
	return strings.Join(strings.Fields(s), " ")
}

// isInvalidName reports whether host is in the reserved .invalid top-level
// domain. RFC 6761 section 6.4 lets applications treat these as unresolvable
// without asking a resolver, which also keeps the result fast when the local
// resolver is slow to answer NXDOMAIN.
func isInvalidName(host string) bool {
	h := strings.ToLower(strings.TrimSuffix(host, "."))
	return h == "invalid" || strings.HasSuffix(h, ".invalid")
}

func invalidNameError(host string) error {
	return &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
}
