package scan

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

// The repo uses only the standard library, so there is no JSON Schema library.
// This is a small validator for the subset of JSON Schema that the CycloneDX
// 1.6 schema uses: $ref, type, enum, const, required, properties,
// additionalProperties, items, uniqueItems, minItems, minLength, pattern,
// minimum, maximum, oneOf, anyOf, allOf, if/then/else and not. References to
// the two external schemas (SPDX, JSF) are accepted without checking; aegis
// writes no licenses and no signatures.
type schemaValidator struct {
	root map[string]any
	errs []string
}

func (v *schemaValidator) fail(path, format string, a ...any) {
	if len(v.errs) < 20 {
		v.errs = append(v.errs, path+": "+fmt.Sprintf(format, a...))
	}
}

func (v *schemaValidator) resolve(ref string) (map[string]any, bool) {
	if !strings.HasPrefix(ref, "#/") {
		return nil, false
	}
	var cur any = v.root
	for _, part := range strings.Split(ref[2:], "/") {
		m, ok := cur.(map[string]any)
		if !ok {
			return nil, false
		}
		cur = m[part]
	}
	m, ok := cur.(map[string]any)
	return m, ok
}

// check validates val against schema and reports whether it conforms.
func (v *schemaValidator) check(schema map[string]any, val any, path string) bool {
	before := len(v.errs)
	v.walk(schema, val, path)
	return len(v.errs) == before
}

// quiet runs check without recording errors.
func (v *schemaValidator) quiet(schema map[string]any, val any, path string) bool {
	saved := v.errs
	v.errs = nil
	ok := v.check(schema, val, path)
	v.errs = saved
	return ok
}

func typeOf(val any) string {
	switch x := val.(type) {
	case nil:
		return "null"
	case bool:
		return "boolean"
	case float64:
		if x == math.Trunc(x) {
			return "integer"
		}
		return "number"
	case string:
		return "string"
	case []any:
		return "array"
	case map[string]any:
		return "object"
	}
	return "?"
}

func (v *schemaValidator) walk(s map[string]any, val any, path string) {
	if ref, ok := s["$ref"].(string); ok {
		if t, ok := v.resolve(ref); ok {
			v.walk(t, val, path)
		} else {
			v.fail(path, "cannot resolve $ref %s", ref)
		}
		return
	}
	if t, ok := s["type"]; ok {
		var types []string
		switch tt := t.(type) {
		case string:
			types = []string{tt}
		case []any:
			for _, x := range tt {
				types = append(types, x.(string))
			}
		}
		got := typeOf(val)
		match := false
		for _, want := range types {
			if want == got || (want == "number" && got == "integer") {
				match = true
			}
		}
		if !match {
			v.fail(path, "type %s, want %v", got, types)
			return
		}
	}
	if e, ok := s["enum"].([]any); ok {
		found := false
		for _, x := range e {
			found = found || fmt.Sprint(x) == fmt.Sprint(val)
		}
		if !found {
			v.fail(path, "value %v not in enum %v", val, e)
		}
	}
	if c, ok := s["const"]; ok && fmt.Sprint(c) != fmt.Sprint(val) {
		v.fail(path, "value %v, want const %v", val, c)
	}
	switch x := val.(type) {
	case string:
		if n, ok := s["minLength"].(float64); ok && float64(len([]rune(x))) < n {
			v.fail(path, "string shorter than %v", n)
		}
		if n, ok := s["maxLength"].(float64); ok && float64(len([]rune(x))) > n {
			v.fail(path, "string longer than %v", n)
		}
		if p, ok := s["pattern"].(string); ok {
			if re, err := regexp.Compile(p); err != nil {
				v.fail(path, "schema pattern %s does not compile: %v", p, err)
			} else if !re.MatchString(x) {
				v.fail(path, "%q does not match %s", x, p)
			}
		}
		// Only date-time is checked: it is the one format aegis output uses
		// (metadata.timestamp and certificate validity dates).
		if f, _ := s["format"].(string); f == "date-time" {
			if _, err := time.Parse(time.RFC3339, x); err != nil {
				v.fail(path, "%q is not an RFC 3339 date-time", x)
			}
		}
	case float64:
		if n, ok := s["minimum"].(float64); ok && x < n {
			v.fail(path, "%v below minimum %v", x, n)
		}
		if n, ok := s["maximum"].(float64); ok && x > n {
			v.fail(path, "%v above maximum %v", x, n)
		}
	case []any:
		if n, ok := s["minItems"].(float64); ok && float64(len(x)) < n {
			v.fail(path, "fewer than %v items", n)
		}
		if n, ok := s["maxItems"].(float64); ok && float64(len(x)) > n {
			v.fail(path, "more than %v items", n)
		}
		if it, ok := s["items"].(map[string]any); ok {
			for i, e := range x {
				v.walk(it, e, fmt.Sprintf("%s[%d]", path, i))
			}
		}
		if u, _ := s["uniqueItems"].(bool); u {
			seen := map[string]bool{}
			for _, e := range x {
				b, _ := json.Marshal(e)
				if seen[string(b)] {
					v.fail(path, "duplicate array item %s", b)
				}
				seen[string(b)] = true
			}
		}
	case map[string]any:
		if req, ok := s["required"].([]any); ok {
			for _, r := range req {
				if _, has := x[r.(string)]; !has {
					v.fail(path, "missing required property %q", r)
				}
			}
		}
		props, _ := s["properties"].(map[string]any)
		for k, e := range x {
			if ps, ok := props[k].(map[string]any); ok {
				v.walk(ps, e, path+"."+k)
				continue
			}
			if ap, ok := s["additionalProperties"]; ok {
				switch a := ap.(type) {
				case bool:
					if !a {
						v.fail(path, "property %q is not allowed", k)
					}
				case map[string]any:
					v.walk(a, e, path+"."+k)
				}
			}
		}
	}
	if list, ok := s["allOf"].([]any); ok {
		for _, sub := range list {
			v.walk(sub.(map[string]any), val, path)
		}
	}
	if list, ok := s["anyOf"].([]any); ok {
		n := 0
		for _, sub := range list {
			if v.quiet(sub.(map[string]any), val, path) {
				n++
			}
		}
		if n == 0 {
			v.fail(path, "matches none of anyOf")
		}
	}
	if list, ok := s["oneOf"].([]any); ok {
		n := 0
		for _, sub := range list {
			if v.quiet(sub.(map[string]any), val, path) {
				n++
			}
		}
		if n != 1 {
			v.fail(path, "matches %d of oneOf, want 1", n)
		}
	}
	if n, ok := s["not"].(map[string]any); ok && v.quiet(n, val, path) {
		v.fail(path, "matches a not schema")
	}
	if ifs, ok := s["if"].(map[string]any); ok {
		if v.quiet(ifs, val, path) {
			if th, ok := s["then"].(map[string]any); ok {
				v.walk(th, val, path)
			}
		} else if el, ok := s["else"].(map[string]any); ok {
			v.walk(el, val, path)
		}
	}
}

func loadSchema(t *testing.T) map[string]any {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "tests", "fixtures", "cyclonedx", "bom-1.6.schema.json"))
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

// validateCDX fails the test if doc does not conform to the CycloneDX 1.6 schema.
func validateCDX(t *testing.T, doc []byte) {
	t.Helper()
	var val any
	if err := json.Unmarshal(doc, &val); err != nil {
		t.Fatalf("output is not JSON: %v", err)
	}
	schema := loadSchema(t)
	v := &schemaValidator{root: schema}
	v.walk(schema, val, "$")
	if len(v.errs) > 0 {
		t.Fatalf("CycloneDX 1.6 schema violations:\n  %s", strings.Join(v.errs, "\n  "))
	}
}

func TestValidatorCatchesBadDocuments(t *testing.T) {
	schema := loadSchema(t)
	for name, doc := range map[string]string{
		"no specVersion": `{"bomFormat":"CycloneDX","version":1}`,
		"bad assetType":  `{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"type":"cryptographic-asset","name":"x","cryptoProperties":{"assetType":"nonsense"}}]}`,
		"bad primitive":  `{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"type":"cryptographic-asset","name":"x","cryptoProperties":{"assetType":"algorithm","algorithmProperties":{"primitive":"nope"}}}]}`,
		"extra property": `{"bomFormat":"CycloneDX","specVersion":"1.6","bogus":1}`,
		"quantum level":  `{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"type":"cryptographic-asset","name":"x","cryptoProperties":{"assetType":"algorithm","algorithmProperties":{"primitive":"hash","nistQuantumSecurityLevel":9}}}]}`,
	} {
		var val any
		if err := json.Unmarshal([]byte(doc), &val); err != nil {
			t.Fatal(err)
		}
		v := &schemaValidator{root: schema}
		v.walk(schema, val, "$")
		if len(v.errs) == 0 {
			t.Errorf("%s: validator accepted an invalid document", name)
		}
	}
}

func TestCycloneDXFixtureTreeIsValid(t *testing.T) {
	var b bytes.Buffer
	if err := WriteCycloneDX(&b, scanTree(t), "test"); err != nil {
		t.Fatal(err)
	}
	validateCDX(t, b.Bytes())
	var doc cdxBOM
	if err := json.Unmarshal(b.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	if doc.SpecVersion != "1.6" || doc.BOMFormat != "CycloneDX" || len(doc.Components) == 0 {
		t.Errorf("header: %+v", doc)
	}
	refs := map[string]bool{}
	for _, c := range doc.Components {
		if refs[c.BOMRef] {
			t.Errorf("duplicate bom-ref %s", c.BOMRef)
		}
		refs[c.BOMRef] = true
		if c.Type != "cryptographic-asset" || c.CryptoProperties == nil {
			t.Errorf("%s is not a cryptographic-asset", c.Name)
		}
	}
	// every reference must point at a component in the document
	for _, c := range doc.Components {
		cp := c.CryptoProperties
		for _, ref := range []string{certRef(cp), keyRef(cp), sigRef(cp)} {
			if ref != "" && !refs[ref] {
				t.Errorf("%s refers to missing component %s", c.BOMRef, ref)
			}
		}
	}
}

func certRef(cp *cdxCrypto) string {
	if cp.Certificate != nil {
		return cp.Certificate.SubjectPublicKey
	}
	return ""
}
func sigRef(cp *cdxCrypto) string {
	if cp.Certificate != nil {
		return cp.Certificate.SignatureAlgorithm
	}
	return ""
}
func keyRef(cp *cdxCrypto) string {
	if cp.RelatedMaterial != nil {
		return cp.RelatedMaterial.AlgorithmRef
	}
	return ""
}

func TestCycloneDXEmptyScanIsValid(t *testing.T) {
	res, err := Run(t.TempDir(), Options{Now: fixedNow})
	if err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	if err := WriteCycloneDX(&b, res, "test"); err != nil {
		t.Fatal(err)
	}
	validateCDX(t, b.Bytes())
}

func TestCycloneDXSerialIsStable(t *testing.T) {
	var a, b bytes.Buffer
	if err := WriteCycloneDX(&a, scanTree(t), "test"); err != nil {
		t.Fatal(err)
	}
	if err := WriteCycloneDX(&b, scanTree(t), "test"); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(a.Bytes(), b.Bytes()) {
		t.Error("CycloneDX output differs between runs")
	}
}
