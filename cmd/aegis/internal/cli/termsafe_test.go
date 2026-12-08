package cli

import "testing"

func TestTermSafe(t *testing.T) {
	cases := []struct{ in, want string }{
		{"plain text 123 ./-_:@", "plain text 123 ./-_:@"},
		{"caf\u00e9 \u65e5\u672c\u8a9e \u043f\u0440\u0438\u0432\u0435\u0442", "caf\u00e9 \u65e5\u672c\u8a9e \u043f\u0440\u0438\u0432\u0435\u0442"},
		{"a\x1b[2Jb", `a\x1b[2Jb`},
		{"a\nb\rc\td", `a\nb\rc\td`},
		{"a\x00b\x07c\x7fd", `a\x00b\x07c\x7fd`},
		{"a\u0085b\u009bc", `a\u0085b\u009bc`},               // C1 controls, including CSI
		{"a\xffb\xc3", `a\xffb\xc3`},                         // invalid UTF-8
		{"a\u202eb\u2066c\u200bd", `a\u202eb\u2066c\u200bd`}, // bidi and zero-width format characters
		{"a\u2028b\u2029c", `a\u2028b\u2029c`},               // line and paragraph separators
		{"a\U000e0041b", `a\U000e0041b`},                     // tag character (Cf)
		{"", ""},
	}
	for _, c := range cases {
		if got := termSafe(c.in); got != c.want {
			t.Errorf("termSafe(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}
