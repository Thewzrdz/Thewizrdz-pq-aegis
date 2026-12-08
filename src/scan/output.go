package scan

import (
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"
	"text/tabwriter"
	"unicode"
	"unicode/utf8"
)

// classOrder is the order classifications are listed in summaries.
var classOrder = []string{ClassVulnerable, ClassWeakened, ClassUnknown, ClassHybrid, ClassResistant, ClassPQ}

// WriteJSON writes the result as indented JSON (docs/scan-output.md).
func WriteJSON(w io.Writer, r *Result) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(r)
}

// WriteTable writes the human-readable report. Every string that can come
// from a scanned file (paths, certificate names, evidence, PEM labels,
// warnings) goes through Printable, so a hostile file cannot move the cursor,
// recolour the terminal, forge table rows or reorder text with bidi controls.
func WriteTable(w io.Writer, r *Result) error {
	p := func(format string, a ...any) { fmt.Fprintf(w, format+"\n", a...) }
	p("Root:      %s", Printable(r.Root))
	p("Scanned:   %d files%s", r.Summary.FilesScanned, skippedText(r.Summary.FilesSkipped))
	p("Findings:  %d%s", r.Summary.Findings, classText(r.Summary.Classification))
	if len(r.Findings) > 0 {
		p("")
		tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
		fmt.Fprintln(tw, "LOCATION\tCLASSIFICATION\tALGORITHM\tPRIMITIVE\tDETAIL")
		for _, f := range r.Findings {
			loc := f.Path
			if f.Line > 0 {
				loc = fmt.Sprintf("%s:%d", f.Path, f.Line)
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", Printable(loc), Printable(f.Classification),
				Printable(f.Name()), Printable(f.Primitive), Printable(detail(f)))
		}
		if err := tw.Flush(); err != nil {
			return err
		}
	}
	for _, x := range r.Warnings {
		p("")
		p("Warning: %s", Printable(x))
	}
	p("")
	p("Pattern matching on file contents, not data-flow analysis: see docs/scan-output.md for limits.")
	return nil
}

func detail(f Finding) string {
	var s string
	switch {
	case f.Certificate != nil:
		c := f.Certificate
		exp := c.NotAfter.Format("2006-01-02")
		if c.Expired {
			exp += " EXPIRED"
		}
		s = fmt.Sprintf("certificate %s, signature %s, expires %s", c.Subject, c.SignatureAlgorithm, exp)
	case f.Key != nil:
		s = strings.ReplaceAll(f.Key.Type, "-", " ") + " (" + f.Key.Format + ")"
	default:
		s = f.Rule
		if f.Evidence != "" && f.Evidence != f.Algorithm {
			s += ": " + f.Evidence
		}
	}
	if f.Note != "" {
		s += " [" + f.Note + "]"
	}
	return s
}

func skippedText(m map[string]int) string {
	if len(m) == 0 {
		return ""
	}
	var keys []string
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var parts []string
	for _, k := range keys {
		parts = append(parts, fmt.Sprintf("%s %d", k, m[k]))
	}
	return " (skipped: " + strings.Join(parts, ", ") + ")"
}

func classText(m map[string]int) string {
	var parts []string
	for _, c := range classOrder {
		if m[c] > 0 {
			parts = append(parts, fmt.Sprintf("%s %d", c, m[c]))
		}
	}
	if len(parts) == 0 {
		return ""
	}
	return " (" + strings.Join(parts, ", ") + ")"
}

// Printable returns s with everything that a terminal could interpret
// replaced by a visible escape: C0 controls (including TAB, CR, LF and ESC)
// and DEL become \xNN, C1 controls, Unicode format characters (category Cf,
// which holds the bidi overrides such as U+202E and zero-width characters)
// and the line and paragraph separators U+2028 and U+2029 become \uNNNN, and
// each byte of invalid UTF-8 becomes \xNN. All other text, including
// printable non-ASCII letters, is kept. Use it for every file-derived string
// written to a terminal; JSON output does not need it.
func Printable(s string) string {
	clean := true
	for _, r := range s {
		if needsEscape(r) {
			clean = false
			break
		}
	}
	if clean {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); {
		r, n := utf8.DecodeRuneInString(s[i:])
		switch {
		case r == utf8.RuneError && n <= 1:
			fmt.Fprintf(&b, "\\x%02x", s[i])
		case r < 0x20 || r == 0x7f:
			fmt.Fprintf(&b, "\\x%02x", r)
		case needsEscape(r):
			fmt.Fprintf(&b, "\\u%04x", r)
		default:
			b.WriteString(s[i : i+n])
		}
		i += n
	}
	return b.String()
}

// needsEscape reports whether r must not reach a terminal as is. U+FFFD is
// included so that invalid bytes are noticed; a literal U+FFFD in valid UTF-8
// is written as \ufffd.
func needsEscape(r rune) bool {
	return r < 0x20 || (r >= 0x7f && r <= 0x9f) || r == utf8.RuneError ||
		r == 0x2028 || r == 0x2029 || unicode.Is(unicode.Cf, r)
}
