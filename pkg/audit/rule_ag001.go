package audit

import "slices"

var containerInjectionProbes = []probe{
	{resource: "pods/dynamic", verbs: writeVerbs},
	{resource: "pods/ephemeralcontainers", verbs: writeVerbs},
}

func checkContainerInjection(grants []grant) (string, []item) {
	items := itemsOf(grants, scan(grants, containerInjectionProbes))
	if len(items) == 0 {
		return "", nil
	}
	ability := "can add containers to running pods"
	if !slices.ContainsFunc(items, func(it item) bool { return !slices.Equal(it.Verbs, []string{"create"}) }) {
		ability = "may add containers to running pods, although the API server accepts only patch and update there and create has no effect today"
	}
	return message(ability, items), items
}
