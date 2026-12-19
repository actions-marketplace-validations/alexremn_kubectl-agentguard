package audit

import (
	"slices"

	rbacv1 "k8s.io/api/rbac/v1"

	"github.com/alexremn/kubectl-agentguard/pkg/kube"
)

// checkWildcards reports the whole rule as evidence: what a * reaches depends on the entries next to it.
func checkWildcards(grants []grant) (string, []item) {
	var items []item
	for i := range grants {
		r := &grants[i].rule
		// A rule with neither resources nor API groups is about nonResourceURLs.
		if len(r.Resources)+len(r.APIGroups) == 0 || !hasWildcard(r) {
			continue
		}
		it := newItem(grants, i, sortedUnique(r.APIGroups), sortedUnique(r.Resources), sortedUnique(r.Verbs))
		it.Summary = describeAccess(&it.Evidence)
		if isClusterAdmin(&it) {
			it.Summary = "bound to cluster-admin: " + it.Summary
		}
		items = append(items, it)
	}
	if len(items) == 0 {
		return "", nil
	}
	slices.SortStableFunc(items, compareItems)
	if i := slices.IndexFunc(items, func(it item) bool { return isClusterAdmin(&it) }); i >= 0 {
		return items[i].Summary + andMore(len(items)-1, "grant"), items
	}
	return message("holds wildcard permissions", items), items
}

func hasWildcard(r *rbacv1.PolicyRule) bool {
	return slices.Contains(r.Verbs, rbacv1.VerbAll) || slices.Contains(r.Resources, rbacv1.ResourceAll) || slices.Contains(r.APIGroups, rbacv1.APIGroupAll)
}

func isClusterAdmin(it *item) bool {
	return *it.Role == kube.ObjectRef{Kind: kindClusterRole, Name: clusterAdmin}
}
