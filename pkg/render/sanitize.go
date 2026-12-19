package render

import (
	"strings"
	"unicode"
)

// Sanitize replaces control, bidirectional-control and zero-width characters with "?", so that names taken
// from manifests cannot drive a terminal, pass for another name or break out of a YAML comment.
func Sanitize(s string) string {
	return strings.Map(func(r rune) rune {
		if isUnsafe(r) {
			return '?'
		}
		return r
	}, s)
}

func isUnsafe(r rune) bool {
	switch {
	case unicode.IsControl(r),
		r == '\u061C',                  // Arabic letter mark
		r >= '\u200B' && r <= '\u200F', // zero-width characters, left-to-right and right-to-left marks
		r >= '\u2028' && r <= '\u202E', // line and paragraph separator, bidi embeddings and overrides
		r >= '\u2066' && r <= '\u2069', // bidi isolates
		r == '\uFEFF':                  // zero-width no-break space (byte order mark)
		return true
	default:
		return false
	}
}
