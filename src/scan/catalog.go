package scan

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"regexp"
	"sort"
	"strings"
)

// Algorithm is one entry of the algorithm catalog (rules/algorithms.json).
type Algorithm struct {
	Family         string            `json:"family"`
	Primitive      string            `json:"primitive"`
	Classification string            `json:"classification"`
	Basis          string            `json:"basis"`
	ParamClass     map[string]string `json:"param_classification"`
	Aliases        map[string]string `json:"aliases"`
}

// Info is the classifier's answer for one algorithm.
type Info struct {
	Family         string
	Param          string
	Primitive      string
	Classification string
	Basis          string
}

// Catalog classifies algorithms and resolves names found in code and config.
type Catalog struct {
	byFamily map[string]*Algorithm
	alias    map[string]aliasHit
	curves   map[string]string
}

type aliasHit struct {
	family string
	param  string
}

var validClass = map[string]bool{
	ClassVulnerable: true, ClassWeakened: true, ClassUnknown: true,
	ClassHybrid: true, ClassResistant: true, ClassPQ: true,
}

// normToken upper-cases s and drops everything that is not a letter or digit.
func normToken(s string) string {
	var b strings.Builder
	for _, r := range strings.ToUpper(s) {
		if (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// LoadCatalog parses algorithms.json content.
func LoadCatalog(data []byte) (*Catalog, error) {
	var f struct {
		SchemaVersion string            `json:"schema_version"`
		Curves        map[string]string `json:"curves"`
		Algorithms    []Algorithm       `json:"algorithms"`
	}
	if err := json.Unmarshal(data, &f); err != nil {
		return nil, fmt.Errorf("algorithms.json: %w", err)
	}
	if f.SchemaVersion != "1" {
		return nil, fmt.Errorf("algorithms.json: unsupported schema_version %q", f.SchemaVersion)
	}
	c := &Catalog{byFamily: map[string]*Algorithm{}, alias: map[string]aliasHit{}, curves: f.Curves}
	if c.curves == nil {
		c.curves = map[string]string{}
	}
	for i := range f.Algorithms {
		a := &f.Algorithms[i]
		if a.Family == "" || a.Primitive == "" {
			return nil, fmt.Errorf("algorithms.json: entry %d needs family and primitive", i)
		}
		if !validClass[a.Classification] {
			return nil, fmt.Errorf("algorithms.json: %s: invalid classification %q", a.Family, a.Classification)
		}
		for p, cl := range a.ParamClass {
			if !validClass[cl] {
				return nil, fmt.Errorf("algorithms.json: %s: invalid classification %q for parameter %s", a.Family, cl, p)
			}
		}
		if _, dup := c.byFamily[a.Family]; dup {
			return nil, fmt.Errorf("algorithms.json: duplicate family %s", a.Family)
		}
		c.byFamily[a.Family] = a
		for al, param := range a.Aliases {
			if al != normToken(al) {
				return nil, fmt.Errorf("algorithms.json: %s: alias %q is not normalised (upper-case letters and digits only)", a.Family, al)
			}
			if prev, dup := c.alias[al]; dup {
				return nil, fmt.Errorf("algorithms.json: alias %s is used by both %s and %s", al, prev.family, a.Family)
			}
			c.alias[al] = aliasHit{a.Family, param}
		}
	}
	return c, nil
}

// Classify returns the classification for a family and optional parameter.
// An unknown family is reported as ClassUnknown, never as a pass.
func (c *Catalog) Classify(family, param string) Info {
	a, ok := c.byFamily[family]
	if !ok {
		return Info{Family: family, Param: param, Primitive: "unknown", Classification: ClassUnknown, Basis: "algorithm not in the catalog"}
	}
	cl := a.Classification
	if o, ok := a.ParamClass[param]; ok {
		cl = o
	}
	return Info{Family: family, Param: param, Primitive: a.Primitive, Classification: cl, Basis: a.Basis}
}

// Has reports whether the family is in the catalog.
func (c *Catalog) Has(family string) bool { _, ok := c.byFamily[family]; return ok }

// CanonParam turns a parameter captured from source into its canonical form.
// A recognised curve name becomes "P-256" and so on, digits are kept, and
// anything else becomes "" so that a variable name is never reported as a size.
func (c *Catalog) CanonParam(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	if curve, ok := c.curves[normToken(s)]; ok {
		return curve
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return ""
		}
	}
	return s
}

var tokenSplit = regexp.MustCompile(`[:,;\s"'` + "`" + `]+`)
var partSplit = regexp.MustCompile(`[-_/.\s]+`)
var withAnd = regexp.MustCompile(`(?i)with|and`)

// LookupList resolves a list of names (a cipher string, an SSH algorithm
// list, a Java transformation) into catalog entries. Tokens that start with
// "!" or "-" are exclusions and are skipped; a leading "+" or "^" is dropped.
// Tokens it does not recognise are ignored. The result has no duplicates and
// keeps the order of first appearance.
func (c *Catalog) LookupList(text string) []Info {
	var out []Info
	seen := map[string]bool{}
	for _, tok := range tokenSplit.Split(text, -1) {
		tok = strings.TrimLeft(tok, "+^")
		if tok == "" || tok[0] == '!' || tok[0] == '-' {
			continue
		}
		for _, in := range c.lookupToken(tok) {
			k := in.Family + "\x00" + in.Param
			if !seen[k] {
				seen[k] = true
				out = append(out, in)
			}
		}
	}
	return out
}

// lookupToken resolves one token. A whole-token alias wins; otherwise the
// token is split on - _ / . and walked left to right, trying two parts joined
// before one part.
func (c *Catalog) lookupToken(tok string) []Info {
	if i := strings.IndexByte(tok, '@'); i >= 0 {
		tok = tok[:i]
	}
	if h, ok := c.alias[normToken(tok)]; ok {
		return []Info{c.Classify(h.family, h.param)}
	}
	tok = withAnd.ReplaceAllString(tok, "-")
	parts := partSplit.Split(tok, -1)
	var out []Info
	for i := 0; i < len(parts); i++ {
		if parts[i] == "" {
			continue
		}
		if i+1 < len(parts) {
			if h, ok := c.alias[normToken(parts[i]+parts[i+1])]; ok {
				out = append(out, c.Classify(h.family, h.param))
				i++
				continue
			}
		}
		if h, ok := c.alias[normToken(parts[i])]; ok {
			out = append(out, c.Classify(h.family, h.param))
		}
	}
	return out
}

// Families returns the catalog families, sorted. Used by tests.
func (c *Catalog) Families() []string {
	var out []string
	for f := range c.byFamily {
		out = append(out, f)
	}
	sort.Strings(out)
	return out
}

// worst returns the more severe of two classifications.
func worst(a, b string) string {
	if classRank[b] > classRank[a] {
		return b
	}
	return a
}

// loadFS reads every *.json in dir of fsys, returning the file names sorted.
func jsonFiles(fsys fs.FS, dir string) ([]string, error) {
	ents, err := fs.ReadDir(fsys, dir)
	if err != nil {
		return nil, err
	}
	var names []string
	for _, e := range ents {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".json") {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)
	return names, nil
}
