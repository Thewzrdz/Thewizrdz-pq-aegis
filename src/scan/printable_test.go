package scan

import (
	"strings"
	"testing"
	"unicode/utf8"
)

func TestPrintable(t *testing.T) {
	for in, want := range map[string]string{
		"plain/path.go:12":       "plain/path.go:12",
		"caf\u00e9 \u4e16\u754c": "caf\u00e9 \u4e16\u754c",
		"a\tb\nc\rd":             `a\x09b\x0ac\x0dd`,
		"\x1b[31mred\x7f":        `\x1b[31mred\x7f`,
		"c1\u0085\u009b":         `c1\u0085\u009b`,
		"bidi\u202egnp.exe":      `bidi\u202egnp.exe`,
		"zw\u200bsp\ufeff":       `zw\u200bsp\ufeff`,
		"sep\u2028x":             `sep\u2028x`,
		"bad\xffutf8\xc3":        `bad\xffutf8\xc3`,
	} {
		got := Printable(in)
		if got != want {
			t.Errorf("Printable(%q) = %q, want %q", in, got, want)
		}
		if !utf8.ValidString(got) {
			t.Errorf("Printable(%q) is not valid UTF-8", in)
		}
	}
}

func TestPrintableNeverLeaksAControl(t *testing.T) {
	var all []byte
	for i := 0; i < 256; i++ {
		all = append(all, byte(i))
	}
	all = append(all, "\u061c\u200e\u200f\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069"...)
	got := Printable(string(all))
	for _, r := range got {
		if needsEscape(r) {
			t.Fatalf("Printable left %U in %q", r, got)
		}
	}
	if strings.ContainsAny(got, "\x1b\r\n\t") {
		t.Fatalf("raw control left in %q", got)
	}
}
