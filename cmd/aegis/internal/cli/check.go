package cli

import (
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/Thewzrdz/Thewizrdz-pq-aegis/src/check"
)

// Exit codes for "aegis check".
const (
	ExitThreshold = 1 // verdict at or worse than --fail-on
	ExitUsage     = 2 // bad usage
	ExitNotRun    = 3 // the check could not run
)

const checkUsage = `Usage: aegis check [flags] <host[:port]>

Reports whether a TLS or SSH endpoint is post-quantum ready. It makes two
ordinary TLS handshakes (or one SSH key exchange init read) and closes.
Use only on systems you are authorized to assess.

Flags:
  --format table|json            output format (default table)
  --fail-on not-ready|partial|never
                                 exit 1 if the verdict is at or worse than this (default never)
  --timeout 10s                  timeout for each connection attempt
  --ssh                          check SSH instead of TLS (also the default for port 22)
  --ca-file FILE                 PEM file of extra trust anchors for the TLS certificate chain,
                                 used in addition to the system roots (for a private CA)

Exit codes: 0 ran, threshold not hit; 1 threshold hit; 2 usage error; 3 check could not run.
`

// splitArgs lets flags appear before or after the single target argument.
func parseCheckArgs(fs *flag.FlagSet, args []string) ([]string, error) {
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		rest := fs.Args()
		if len(rest) == 0 {
			return pos, nil
		}
		pos = append(pos, rest[0])
		args = rest[1:]
	}
}

func runCheck(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("aegis check", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	format := fs.String("format", "table", "")
	failOn := fs.String("fail-on", "never", "")
	timeout := fs.Duration("timeout", 10*time.Second, "")
	ssh := fs.Bool("ssh", false, "")
	caFile := fs.String("ca-file", "", "")

	for _, a := range args {
		if a == "-h" || a == "--help" {
			fmt.Fprint(stdout, checkUsage)
			return ExitOK
		}
	}
	pos, err := parseCheckArgs(fs, args)
	if err != nil {
		fmt.Fprintf(stderr, "aegis check: %v\n\n%s", err, checkUsage)
		return ExitUsage
	}
	if len(pos) != 1 {
		fmt.Fprintf(stderr, "aegis check: expected exactly one target (host[:port]), got %d\n\n%s", len(pos), checkUsage)
		return ExitUsage
	}
	if *format != "table" && *format != "json" {
		fmt.Fprintf(stderr, "aegis check: invalid --format %q (want table or json)\n", *format)
		return ExitUsage
	}
	threshold, err := check.ParseFailOn(*failOn)
	if err != nil {
		fmt.Fprintf(stderr, "aegis check: %v\n", err)
		return ExitUsage
	}
	if *timeout <= 0 {
		fmt.Fprintf(stderr, "aegis check: --timeout must be positive\n")
		return ExitUsage
	}

	opts := check.Options{Timeout: *timeout, SSH: *ssh}
	caFileSet := false
	fs.Visit(func(f *flag.Flag) { caFileSet = caFileSet || f.Name == "ca-file" })
	if caFileSet {
		pool, err := loadCAFile(*caFile)
		if err != nil {
			fmt.Fprintf(stderr, "aegis check: --ca-file: %s\n", termSafe(err.Error()))
			return ExitUsage
		}
		opts.ExtraRoots, opts.CAFile = pool, *caFile
	}

	res, err := check.Run(pos[0], opts)
	if err != nil {
		var ce *check.CheckError
		if errors.As(err, &ce) && ce.Kind == check.KindUsage {
			fmt.Fprintf(stderr, "aegis check: %s\n", termSafe(ce.Message))
			return ExitUsage
		}
		if *format == "json" && res != nil {
			writeJSON(stdout, res)
		}
		// The message can carry text the server sent.
		fmt.Fprintf(stderr, "aegis check: not checked: %s\n", termSafe(err.Error()))
		return ExitNotRun
	}
	if *format == "json" {
		writeJSON(stdout, res)
	} else {
		writeTable(stdout, res)
	}
	if threshold.Exceeds(res.Verdict) {
		return ExitThreshold
	}
	return ExitOK
}

func writeJSON(w io.Writer, res *check.Result) {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(res)
}

// loadCAFile reads a PEM bundle of trust anchors. It is an error if the file
// cannot be read or holds no certificate.
func loadCAFile(path string) (*x509.CertPool, error) {
	data, err := os.ReadFile(path) // #nosec G304 -- path is the --ca-file the user passed
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(data) {
		return nil, fmt.Errorf("%s contains no PEM certificate", path)
	}
	return pool, nil
}

// termSafe makes s safe to print on a terminal. Text that came from the
// remote server (certificate names, SSH banner and algorithm names, error
// strings) is untrusted: raw it could start a new line, forge a "Verdict:"
// line, move the cursor or reorder text. Everything that is not a printable
// character is replaced by a visible escape: C0 controls (including CR, LF,
// TAB and ESC), DEL, C1 controls, invalid UTF-8 bytes, bidirectional and
// other format characters (Unicode category Cf), line and paragraph
// separators and any other rune that unicode.IsPrint rejects. The plain
// space and printable letters in any script are kept.
func termSafe(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); {
		r, n := utf8.DecodeRuneInString(s[i:])
		switch {
		case r == utf8.RuneError && n <= 1:
			fmt.Fprintf(&b, "\\x%02x", s[i])
		case r == '\n':
			b.WriteString(`\n`)
		case r == '\r':
			b.WriteString(`\r`)
		case r == '\t':
			b.WriteString(`\t`)
		case r < 0x80 && r != ' ' && !unicode.IsPrint(r):
			fmt.Fprintf(&b, "\\x%02x", r)
		case r >= 0x80 && !unicode.IsPrint(r):
			if r > 0xffff {
				fmt.Fprintf(&b, "\\U%08x", r)
			} else {
				fmt.Fprintf(&b, "\\u%04x", r)
			}
		default:
			b.WriteRune(r)
		}
		i += n
	}
	return b.String()
}

func writeTable(w io.Writer, r *check.Result) {
	// Every string that can come from the server goes through termSafe.
	p := func(format string, a ...any) { fmt.Fprintf(w, format+"\n", a...) }
	p("Target:   %s (%s)", termSafe(r.Target.String()), strings.ToUpper(r.Protocol))
	p("Verdict:  %s", r.Verdict)
	p("Reason:   %s", termSafe(r.VerdictReason))
	p("Checked:  %s", r.CheckedAt.Format(time.RFC3339))
	if t := r.TLS; t != nil {
		p("")
		writeHandshake(w, "Hybrid handshake (offered only X25519MLKEM768)", t.HybridHandshake)
		writeHandshake(w, "Classical handshake (offered x25519, secp256r1, secp384r1, secp521r1)", t.ClassicalHandshake)
		p("")
		if c := t.Certificate; c != nil {
			trust := ""
			if t.CAFile != "" {
				trust = " (trust: system roots + --ca-file " + termSafe(t.CAFile) + ")"
			}
			p("Leaf certificate")
			p("  Subject:              %s", termSafe(c.Subject))
			p("  Issuer:               %s", termSafe(c.Issuer))
			p("  Signature algorithm:  %s", termSafe(c.SignatureAlgorithm))
			p("  Public key:           %s, %d bits", termSafe(c.PublicKeyAlgorithm), c.PublicKeyBits)
			p("  Expires:              %s%s", c.NotAfter.Format("2006-01-02"), map[bool]string{true: " (EXPIRED)"}[c.Expired])
			if c.ChainVerified {
				p("  Chain verified:       yes, for %s%s", termSafe(r.Target.Host), trust)
			} else {
				p("  Chain verified:       NO (%s)%s", termSafe(c.ChainError), trust)
			}
			p("  Classification:       %s", c.Classification)
		} else {
			p("Leaf certificate: not checked")
		}
	}
	if s := r.SSH; s != nil {
		p("")
		p("Banner:  %s", termSafe(s.Banner))
		p("Key exchange algorithms offered (%d):", len(s.KexAlgorithms))
		for _, k := range s.KexAlgorithms {
			mark := ""
			if check.IsHybridKex(k) {
				mark = "   <- post-quantum hybrid"
			}
			p("  %s%s", termSafe(k), mark)
		}
		p("Host key algorithms offered (%d):", len(s.HostKeyAlgorithms))
		for _, h := range s.HostKeyAlgorithms {
			p("  %s (%s)", termSafe(h.Name), h.Classification)
		}
	}
	for _, n := range r.Notes {
		p("")
		p("Note: %s", termSafe(n))
	}
}

func writeHandshake(w io.Writer, title string, h check.Handshake) {
	if !h.Succeeded {
		fmt.Fprintf(w, "%s: FAILED\n  %s\n", title, termSafe(h.Error))
		return
	}
	fmt.Fprintf(w, "%s: succeeded\n  Group: %s   Version: %s   Cipher suite: %s\n", title, termSafe(h.NegotiatedGroup), termSafe(h.TLSVersion), termSafe(h.CipherSuite))
}
