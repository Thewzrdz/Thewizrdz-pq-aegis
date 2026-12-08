package scan

import (
	"bytes"
	"errors"
	"fmt"
	"sort"
	"time"
)

// Run scans root and returns the result. It returns an error only if the
// scan could not run at all (root missing, rule files invalid); problems with
// single files are recorded as warnings in the result.
func Run(root string, opts Options) (*Result, error) {
	rs, err := LoadRules(opts.RulesDir)
	if err != nil {
		return nil, fmt.Errorf("rules: %w", err)
	}
	return RunWith(rs, root, opts)
}

// RunWith is Run with an already loaded rule set.
func RunWith(rs *RuleSet, root string, opts Options) (*Result, error) {
	if opts.MaxFileSize <= 0 {
		opts.MaxFileSize = DefaultMaxFileSize
	}
	now := opts.Now
	if now.IsZero() {
		now = time.Now()
	}
	now = now.UTC()
	w, err := walk(root, opts.MaxFileSize)
	if err != nil {
		return nil, err
	}
	res := &Result{
		SchemaVersion: SchemaVersion, Tool: "aegis " + opts.ToolVersion, ScannedAt: now,
		Root: opts.DisplayRoot, RulesLoaded: len(rs.Rules),
		Findings: []Finding{}, Warnings: append([]string{}, w.warnings...),
	}
	if res.Root == "" {
		res.Root = root
	}
	skipped := w.skipped
	for _, e := range w.files {
		data, err := readEntry(e, opts.MaxFileSize)
		if errors.Is(err, errTooLarge) {
			skipped[SkipTooLarge]++
			continue
		}
		if err != nil {
			res.Warnings = append(res.Warnings, fmt.Sprintf("%s: %s", e.rel, oneLine(err.Error())))
			continue
		}
		fs, warns, scanned := rs.scanFile(e.rel, data, now)
		if !scanned {
			skipped[SkipBinary]++
			continue
		}
		res.Summary.FilesScanned++
		res.Findings = append(res.Findings, fs...)
		res.Warnings = append(res.Warnings, warns...)
	}
	sortFindings(res.Findings)
	sort.Strings(res.Warnings)
	res.Summary.FilesSkipped = skipped
	res.Summary.Findings = len(res.Findings)
	res.Summary.Classification = map[string]int{}
	for _, f := range res.Findings {
		res.Summary.Classification[f.Classification]++
	}
	return res, nil
}

// scanFile examines one file. scanned is false if the file was skipped as binary.
func (rs *RuleSet) scanFile(rel string, data []byte, now time.Time) (fs []Finding, warns []string, scanned bool) {
	if hasDERExt(rel) && !bytes.Contains(data, []byte("-----BEGIN ")) {
		if f, ok := rs.scanDER(rel, data, now); ok {
			return f, nil, true
		}
	}
	if looksBinary(data) {
		return nil, nil, false
	}
	if bytes.Contains(data, []byte("-----BEGIN ")) {
		f, w := rs.scanPEM(rel, data, now)
		fs, warns = append(fs, f...), append(warns, w...)
	}
	text := string(data)
	fs = append(fs, rs.applyRules(rel, text)...)
	if w := longLineWarning(rel, text); w != "" {
		warns = append(warns, w)
	}
	return fs, warns, true
}

func sortFindings(fs []Finding) {
	sort.SliceStable(fs, func(i, j int) bool {
		a, b := fs[i], fs[j]
		switch {
		case a.Path != b.Path:
			return a.Path < b.Path
		case a.Line != b.Line:
			return a.Line < b.Line
		case a.Algorithm != b.Algorithm:
			return a.Algorithm < b.Algorithm
		case a.Parameter != b.Parameter:
			return a.Parameter < b.Parameter
		case a.Kind != b.Kind:
			return a.Kind < b.Kind
		}
		return a.Rule < b.Rule
	})
}

// FailOn is the --fail-on threshold.
type FailOn string

// Fail-on thresholds.
const (
	FailNever      FailOn = "never"
	FailVulnerable FailOn = "vulnerable"
	FailWeakened   FailOn = "weakened"
)

// ParseFailOn parses a --fail-on value.
func ParseFailOn(s string) (FailOn, error) {
	switch FailOn(s) {
	case FailNever, FailVulnerable, FailWeakened:
		return FailOn(s), nil
	}
	return "", fmt.Errorf("invalid --fail-on %q (want vulnerable, weakened or never)", s)
}

// Exceeds reports whether the result has a finding at or worse than the
// threshold. "vulnerable" trips on quantum-vulnerable findings; "weakened"
// trips on quantum-vulnerable and weakened findings.
func (f FailOn) Exceeds(r *Result) bool {
	for _, x := range r.Findings {
		switch f {
		case FailVulnerable:
			if x.Classification == ClassVulnerable {
				return true
			}
		case FailWeakened:
			if x.Classification == ClassVulnerable || x.Classification == ClassWeakened {
				return true
			}
		}
	}
	return false
}
