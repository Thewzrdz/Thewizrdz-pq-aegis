package scan

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path"
	"regexp"
	"sort"
	"strings"

	"github.com/Thewzrdz/Thewizrdz-pq-aegis/rules"
)

// Rule is one detection rule from rules/*.json. See rules/README.md.
type Rule struct {
	ID          string   `json:"id"`
	Description string   `json:"description"`
	Kind        string   `json:"kind"` // code or config
	Files       []string `json:"files"`
	Pattern     string   `json:"pattern"`
	Algorithm   string   `json:"algorithm"`
	Param       string   `json:"param"`
	ParamGroup  int      `json:"param_group"`
	NameGroup   int      `json:"name_group"`

	re *regexp.Regexp
}

// RuleSet is the compiled rules plus the algorithm catalog.
type RuleSet struct {
	Catalog *Catalog
	Rules   []*Rule
}

// LoadRules loads the built-in rules and, when extraDir is not empty, every
// *.json file in extraDir except algorithms.json, which replaces nothing: an
// extra directory may only add detection rules.
func LoadRules(extraDir string) (*RuleSet, error) {
	data, err := rules.FS.ReadFile("algorithms.json")
	if err != nil {
		return nil, err
	}
	cat, err := LoadCatalog(data)
	if err != nil {
		return nil, err
	}
	rs := &RuleSet{Catalog: cat}
	names, err := jsonFiles(rules.FS, ".")
	if err != nil {
		return nil, err
	}
	for _, n := range names {
		if n == "algorithms.json" {
			continue
		}
		b, err := rules.FS.ReadFile(n)
		if err != nil {
			return nil, err
		}
		if err := rs.add(n, b); err != nil {
			return nil, err
		}
	}
	if extraDir != "" {
		fsys := os.DirFS(extraDir)
		names, err := jsonFiles(fsys, ".")
		if err != nil {
			return nil, fmt.Errorf("rules directory: %w", err)
		}
		for _, n := range names {
			if n == "algorithms.json" {
				continue
			}
			b, err := fs.ReadFile(fsys, n)
			if err != nil {
				return nil, err
			}
			if err := rs.add(n, b); err != nil {
				return nil, err
			}
		}
	}
	sort.SliceStable(rs.Rules, func(i, j int) bool { return rs.Rules[i].ID < rs.Rules[j].ID })
	return rs, nil
}

func (rs *RuleSet) add(file string, data []byte) error {
	var f struct {
		SchemaVersion string  `json:"schema_version"`
		Rules         []*Rule `json:"rules"`
	}
	dec := json.NewDecoder(strings.NewReader(string(data)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&f); err != nil {
		return fmt.Errorf("%s: %w", file, err)
	}
	if f.SchemaVersion != "1" {
		return fmt.Errorf("%s: unsupported schema_version %q", file, f.SchemaVersion)
	}
	for _, r := range f.Rules {
		if err := rs.validate(r); err != nil {
			return fmt.Errorf("%s: rule %q: %w", file, r.ID, err)
		}
		for _, o := range rs.Rules {
			if o.ID == r.ID {
				return fmt.Errorf("%s: rule %q: duplicate id", file, r.ID)
			}
		}
		rs.Rules = append(rs.Rules, r)
	}
	return nil
}

func (rs *RuleSet) validate(r *Rule) error {
	if r.ID == "" {
		return fmt.Errorf("missing id")
	}
	if r.Kind != KindCode && r.Kind != KindConfig {
		return fmt.Errorf("kind must be %q or %q", KindCode, KindConfig)
	}
	if len(r.Files) == 0 {
		return fmt.Errorf("files is empty")
	}
	for _, g := range r.Files {
		if _, err := path.Match(g, "x"); err != nil {
			return fmt.Errorf("bad file glob %q: %w", g, err)
		}
	}
	re, err := regexp.Compile(r.Pattern)
	if err != nil {
		return fmt.Errorf("bad pattern: %w", err)
	}
	r.re = re
	if (r.Algorithm == "") == (r.NameGroup == 0) {
		return fmt.Errorf("set exactly one of algorithm and name_group")
	}
	if r.Algorithm != "" && !rs.Catalog.Has(r.Algorithm) {
		return fmt.Errorf("algorithm %q is not in algorithms.json", r.Algorithm)
	}
	if r.ParamGroup < 0 || r.NameGroup < 0 || r.ParamGroup > re.NumSubexp() || r.NameGroup > re.NumSubexp() {
		return fmt.Errorf("group number is larger than the number of groups in the pattern (%d)", re.NumSubexp())
	}
	if r.Param != "" && r.ParamGroup != 0 {
		return fmt.Errorf("set at most one of param and param_group")
	}
	return nil
}

// matches reports whether the rule applies to a file with this relative path.
func (r *Rule) matches(rel string) bool {
	base := strings.ToLower(path.Base(rel))
	lrel := strings.ToLower(rel)
	for _, g := range r.Files {
		g = strings.ToLower(g)
		target := base
		if strings.Contains(g, "/") {
			target = lrel
		}
		if ok, _ := path.Match(g, target); ok {
			return true
		}
	}
	return false
}

// maxLine is the longest line the rules are run on. Longer lines are almost
// always minified code or data.
const maxLine = 4000

// applyRules runs every applicable rule over the text and returns findings.
func (rs *RuleSet) applyRules(rel string, text string) []Finding {
	var out []Finding
	var applicable []*Rule
	for _, r := range rs.Rules {
		if r.matches(rel) {
			applicable = append(applicable, r)
		}
	}
	if len(applicable) == 0 {
		return nil
	}
	seen := map[string]bool{}
	for i, line := range strings.Split(text, "\n") {
		if len(line) > maxLine {
			continue
		}
		line = strings.TrimSuffix(line, "\r")
		for _, r := range applicable {
			for _, m := range r.re.FindAllStringSubmatchIndex(line, -1) {
				for _, in := range rs.resolve(r, line, m) {
					key := fmt.Sprintf("%d\x00%s\x00%s", i+1, in.info.Family, in.info.Param)
					if seen[key] {
						continue
					}
					seen[key] = true
					out = append(out, Finding{
						Kind: r.Kind, Path: rel, Line: i + 1,
						Algorithm: in.info.Family, Parameter: in.info.Param,
						Primitive: in.info.Primitive, Classification: in.info.Classification,
						Rule: r.ID, Evidence: clip(in.evidence),
					})
				}
			}
		}
	}
	return out
}

type resolved struct {
	info     Info
	evidence string
}

func group(line string, m []int, n int) string {
	if n == 0 || m[2*n] < 0 {
		return ""
	}
	return line[m[2*n]:m[2*n+1]]
}

// resolve turns one regex match into zero or more algorithms.
func (rs *RuleSet) resolve(r *Rule, line string, m []int) []resolved {
	cat := rs.Catalog
	matched := line[m[0]:m[1]]
	param := r.Param
	if r.ParamGroup != 0 {
		param = cat.CanonParam(group(line, m, r.ParamGroup))
	}
	if r.Algorithm != "" {
		return []resolved{{cat.Classify(r.Algorithm, param), matched}}
	}
	var out []resolved
	for _, in := range cat.LookupList(group(line, m, r.NameGroup)) {
		if param != "" && in.Param == "" {
			in = cat.Classify(in.Family, param)
		}
		out = append(out, resolved{in, in.Family})
	}
	return out
}

// clip shortens evidence so a finding never carries a long line.
func clip(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > 100 {
		s = s[:100] + "..."
	}
	return s
}
