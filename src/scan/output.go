package scan

import (
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"
	"text/tabwriter"
)

// classOrder is the order classifications are listed in summaries.
var classOrder = []string{ClassVulnerable, ClassWeakened, ClassUnknown, ClassHybrid, ClassResistant, ClassPQ}

// WriteJSON writes the result as indented JSON (docs/scan-output.md).
func WriteJSON(w io.Writer, r *Result) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(r)
}

// WriteTable writes the human-readable report.
func WriteTable(w io.Writer, r *Result) error {
	p := func(format string, a ...any) { fmt.Fprintf(w, format+"\n", a...) }
	p("Root:      %s", r.Root)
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
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", loc, f.Classification, f.Name(), f.Primitive, detail(f))
		}
		if err := tw.Flush(); err != nil {
			return err
		}
	}
	for _, x := range r.Warnings {
		p("")
		p("Warning: %s", x)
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
