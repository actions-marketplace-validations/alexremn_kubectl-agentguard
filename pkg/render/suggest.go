package render

import (
	"io"
	"strings"

	"github.com/alexremn/kubectl-agentguard/pkg/audit"
)

// SuggestYAML writes the suggested roles as a multi-document manifest that kubectl can apply, with comments
// that say what was removed and why. It does not write the warnings: they belong on stderr.
func SuggestYAML(w io.Writer, s *audit.Suggestion) error {
	var b strings.Builder
	for _, line := range suggestComments(s) {
		b.WriteString(comment(line))
	}
	roles, clusterRoles := typedRoles(s.Roles), typedClusterRoles(s.ClusterRoles)
	objects := make([]any, 0, len(roles)+len(clusterRoles))
	for i := range roles {
		objects = append(objects, &roles[i])
	}
	for i := range clusterRoles {
		objects = append(objects, &clusterRoles[i])
	}
	for i, object := range objects {
		if i > 0 {
			b.WriteString("---\n")
		}
		document, err := marshalYAML(object)
		if err != nil {
			return err
		}
		b.Write(document)
	}
	return flush(w, &b)
}

// comment returns text as one YAML comment line. U+FFFE and U+FFFF are replaced too: they are harmless on a
// terminal, but YAML does not allow them anywhere, so one of them would make the manifest unreadable.
func comment(text string) string {
	if text == "" {
		return "#\n"
	}
	return "# " + strings.NewReplacer("\uFFFE", "?", "\uFFFF", "?").Replace(Sanitize(text)) + "\n"
}

func suggestComments(s *audit.Suggestion) []string {
	lines := []string{
		"Least-privilege proposal for " + s.Subject.String() + ", written by kubectl-agentguard.",
		"It leaves out what the rules flag. It cannot tell which of the remaining permissions are unused.",
		"",
		"Removed:",
	}
	if len(s.Removed) == 0 {
		lines = append(lines, "  nothing")
	}
	for i := range s.Removed {
		r := &s.Removed[i]
		lines = append(lines, removalLines(r)...)
	}
	if len(s.Notes) > 0 {
		lines = append(lines, "", "Notes:")
	}
	for _, note := range s.Notes {
		lines = append(lines, "- "+note)
	}
	if len(s.Roles)+len(s.ClusterRoles) == 0 {
		return append(lines, "", "There is no role to suggest.")
	}
	return append(lines, rebindLines(s)...)
}

func removalLines(r *audit.Removal) []string {
	what := "- " + r.RuleID + ", scope " + r.Scope + ": verbs " + list(r.Verbs) +
		"; resources " + list(r.Resources) + "; API groups " + list(r.APIGroups)
	if len(r.ResourceNames) > 0 {
		what += "; names " + list(r.ResourceNames)
	}
	lines := []string{what, "  why: " + r.Reason}
	if r.Replacement != "" {
		lines = append(lines, "  replaced by: "+r.Replacement)
	}
	return lines
}

// rebindLines says how to put the roles to use. It spells out no kubectl commands: a name from a manifest
// could smuggle shell syntax into a line that people copy.
func rebindLines(s *audit.Suggestion) []string {
	lines := []string{
		"",
		"To use it: the roleRef of a binding is immutable, so an existing binding cannot be pointed at another role.",
		"1. Create the roles below.",
		"2. Create a new binding from each role to " + s.Subject.String() + ":",
	}
	for i := range s.Roles {
		lines = append(lines, "   - a RoleBinding in namespace "+s.Roles[i].Namespace+" to Role "+s.Roles[i].Name)
	}
	for i := range s.ClusterRoles {
		lines = append(lines, "   - a ClusterRoleBinding to ClusterRole "+s.ClusterRoles[i].Name)
	}
	return append(lines,
		"3. Delete the old bindings of the subject. Until then it keeps every permission it has now.",
		"")
}
