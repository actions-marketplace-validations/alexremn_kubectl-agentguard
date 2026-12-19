package render_test

import (
	"testing"

	"github.com/alexremn/kubectl-agentguard/pkg/render"
)

func TestSanitize_ReplacesOnlyCharactersThatDriveATerminalOrBreakALine(t *testing.T) {
	cases := map[string]struct{ in, want string }{
		"plain text stays":                {"ServiceAccount/agents/ai-agent", "ServiceAccount/agents/ai-agent"},
		"printable unicode stays":         {"агент-智能-é", "агент-智能-é"},
		"newline, carriage return, tab":   {"a\nb\rc\td", "a?b?c?d"},
		"escape sequence":                 {"\x1b[31mred\x1b[0m", "?[31mred?[0m"},
		"delete and C1 control":           {"a\x7fb\u009bc\u0085d", "a?b?c?d"},
		"line and paragraph separator":    {"a\u2028b\u2029c", "a?b?c"},
		"bidi embeddings and overrides":   {"\u202a\u202b\u202c\u202d\u202e", "?????"},
		"bidi isolates":                   {"\u2066\u2067\u2068\u2069", "????"},
		"zero-width and bidi marks":       {"\u200b\u200c\u200d\u200e\u200f\u061c\ufeff", "???????"},
		"neighbors of the ranges stay":    {"\u200a\u2010\u2027\u202f\u2065\u206a", "\u200a\u2010\u2027\u202f\u2065\u206a"},
		"raw C1 byte is not passed along": {"a\x9bb", "a\uFFFDb"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			if got := render.Sanitize(tc.in); got != tc.want {
				t.Errorf("Sanitize(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}
