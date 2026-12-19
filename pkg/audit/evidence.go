package audit

import (
	"cmp"
	"fmt"
	"slices"
	"strings"
)

// item is one evidence entry and the index of the grant behind it.
type item struct {
	Evidence
	grant int
}

// itemsOf turns hits into evidence. Hits of one grant that share API groups and verbs become one entry, so that
// APIGroups x Resources x Verbs of an entry never covers a combination that no probe asked about.
func itemsOf(grants []grant, hits []hit) []item {
	var items []item
	for i := range hits {
		h := &hits[i]
		same := slices.IndexFunc(items, func(it item) bool {
			return it.grant == h.grant && slices.Equal(it.APIGroups, h.apiGroups) && slices.Equal(it.Verbs, h.verbs)
		})
		if same < 0 {
			items = append(items, newItem(grants, h.grant, h.apiGroups, h.resources, h.verbs))
			continue
		}
		items[same].Resources = sortedUnique(append(items[same].Resources, h.resources...))
	}
	for i := range items {
		items[i].Summary = describeAccess(&items[i].Evidence)
	}
	slices.SortStableFunc(items, compareItems)
	return items
}

func newItem(grants []grant, i int, apiGroups, resources, verbs []string) item {
	g := grants[i] // a copy: the evidence must not point into the caller's slice
	return item{grant: i, Evidence: Evidence{
		Binding: &g.binding, Role: &g.role, Scope: g.scope(), Via: g.via,
		APIGroups: apiGroups, Resources: resources, Verbs: verbs, ResourceNames: slices.Clone(g.rule.ResourceNames),
		Source: g.roleSource, BindingSource: g.bindingSource,
	}}
}

func compareItems(a, b item) int {
	return cmp.Or(
		cmp.Compare(a.Scope, b.Scope),
		compareRefs(*a.Binding, *b.Binding),
		compareRefs(*a.Role, *b.Role),
		slices.Compare(a.Resources, b.Resources),
		slices.Compare(a.APIGroups, b.APIGroups),
		slices.Compare(a.Verbs, b.Verbs),
		slices.Compare(a.ResourceNames, b.ResourceNames),
		cmp.Compare(a.Via, b.Via),
	)
}

// describeAccess writes an RBAC evidence entry as one line, such as "create on pods/exec in namespace agents, through
// RoleBinding/agents/x to Role/agents/y".
func describeAccess(e *Evidence) string {
	var s strings.Builder
	fmt.Fprintf(&s, "%s on %s", strings.Join(e.Verbs, ", "), strings.Join(e.Resources, ", "))
	if !slices.Equal(e.APIGroups, []string{""}) {
		fmt.Fprintf(&s, " (API group %s)", strings.Join(e.APIGroups, ", "))
	}
	if len(e.ResourceNames) > 0 {
		s.WriteString(" named " + nameList(e.ResourceNames))
	}
	if e.Scope == clusterScope {
		s.WriteString(" cluster-wide")
	} else {
		s.WriteString(" in namespace " + e.Scope)
	}
	fmt.Fprintf(&s, ", through %s to %s", e.Binding, e.Role)
	if e.Via != "" {
		s.WriteString(", inherited from " + e.Via)
	}
	return s.String()
}

// nameList makes the empty name visible.
func nameList(names []string) string {
	shown := slices.Clone(names)
	for i := range shown {
		shown[i] = cmp.Or(shown[i], `""`)
	}
	return strings.Join(shown, ", ")
}

// message is the line of a finding: what the subject can do, then the first evidence entry and how many more there are.
func message(ability string, items []item) string {
	return ability + ": " + items[0].Summary + andMore(len(items)-1, "grant")
}

func andMore(n int, noun string) string {
	if n == 0 {
		return ""
	}
	return " (and " + countMore(n, noun) + ")"
}

func countMore(n int, noun string) string {
	if n == 1 {
		return "1 more " + noun
	}
	return fmt.Sprintf("%d more %ss", n, noun)
}
