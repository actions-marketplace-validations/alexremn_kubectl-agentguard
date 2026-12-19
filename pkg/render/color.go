package render

import (
	"io"
	"os"

	"golang.org/x/term"

	"github.com/alexremn/kubectl-agentguard/pkg/audit"
)

// UseColor reports whether to color output written to w: false when noColor is set, NO_COLOR is set (to any
// value, the empty one included), or w is not a terminal.
func UseColor(noColor bool, w io.Writer) bool {
	if noColor {
		return false
	}
	if _, ok := os.LookupEnv("NO_COLOR"); ok {
		return false
	}
	f, ok := w.(*os.File)
	return ok && term.IsTerminal(int(f.Fd()))
}

// paint wraps s in the color of the severity it names. LOW, and any other text, stays as it is.
func paint(s string) string {
	const reset = "\x1b[0m"
	switch audit.Severity(s) {
	case audit.SeverityCritical:
		return "\x1b[1;31m" + s + reset
	case audit.SeverityHigh:
		return "\x1b[31m" + s + reset
	case audit.SeverityMedium:
		return "\x1b[33m" + s + reset
	default:
		return s
	}
}
