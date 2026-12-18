// Package render writes audit, explain and suggest results as tables, JSON, YAML and SARIF.
package render

import (
	"errors"
	"io"

	"golang.org/x/term"

	"github.com/alexremn/kubectl-agentguard/pkg/audit"
)

// SchemaVersion is the version of the JSON and YAML envelopes.
const SchemaVersion = "v1"

var (
	errNotImplemented = errors.New("render: not implemented")

	_ = term.IsTerminal // stub: keeps the dependency direct until UseColor is written
)

// AuditMeta is what the JSON and YAML envelopes say about the audit run itself.
type AuditMeta struct {
	Mode   string // "offline" or "live"
	FailOn audit.Severity
	Failed bool
}

// Sanitize replaces control and bidirectional-override characters with "?", so that names taken from
// manifests cannot drive a terminal or break out of a YAML comment. Stub: not implemented, returns "".
func Sanitize(s string) string {
	return ""
}

// UseColor reports whether to color output written to w: false when noColor is set, NO_COLOR is set, or w is
// not a terminal. Stub: not implemented, always false.
func UseColor(noColor bool, w io.Writer) bool {
	return false
}

// AuditTable writes the findings as a human-readable table.
func AuditTable(w io.Writer, r *audit.Report, color bool) error {
	return errNotImplemented
}

// AuditJSON writes the report as JSON.
func AuditJSON(w io.Writer, r *audit.Report, m AuditMeta) error {
	return errNotImplemented
}

// AuditYAML writes the report as YAML.
func AuditYAML(w io.Writer, r *audit.Report, m AuditMeta) error {
	return errNotImplemented
}

// SARIF writes the report as a SARIF 2.1.0 log; version is the version of this tool.
func SARIF(w io.Writer, r *audit.Report, version string) error {
	return errNotImplemented
}

// ExplainTable writes one subject's permissions, escalation paths and findings as human-readable sections.
func ExplainTable(w io.Writer, e *audit.Explanation, color bool) error {
	return errNotImplemented
}

// ExplainJSON writes the explanation as JSON.
func ExplainJSON(w io.Writer, e *audit.Explanation) error {
	return errNotImplemented
}

// ExplainYAML writes the explanation as YAML.
func ExplainYAML(w io.Writer, e *audit.Explanation) error {
	return errNotImplemented
}

// SuggestYAML writes the suggested roles as a multi-document manifest that kubectl can apply, with comments
// that say what was removed and why.
func SuggestYAML(w io.Writer, s *audit.Suggestion) error {
	return errNotImplemented
}

// SuggestJSON writes the suggestion as JSON.
func SuggestJSON(w io.Writer, s *audit.Suggestion) error {
	return errNotImplemented
}
