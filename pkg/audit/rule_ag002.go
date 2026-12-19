package audit

import (
	"fmt"
	"strings"
)

// podCommandProbes run commands in a pod; podAccessProbes also cover port-forwarding.
var (
	podCommandProbes = []probe{
		{resource: "pods/exec", verbs: []string{"create", "get"}},
		{resource: "pods/attach", verbs: []string{"create", "get"}},
	}
	podAccessProbes  = append([]probe{{resource: "pods/portforward", verbs: []string{"create", "get"}}}, podCommandProbes...)
	secretReadProbes = []probe{{resource: "secrets", verbs: readVerbs}}
)

func checkPodAccess(grants []grant) (string, []item) {
	hits := scan(grants, podAccessProbes)
	pods := itemsOf(grants, hits)
	secrets := itemsOf(grants, scan(grants, secretReadProbes))
	reach := podReach(pods)
	if len(pods) == 0 || len(secrets) == 0 && reach == "" {
		return "", nil
	}
	ability := "can use " + strings.Join(probedResources(hits), ", ") + reach
	if len(secrets) > 0 {
		ability += " and read Secrets"
	}
	text := message(ability, pods)
	for i := range secrets {
		secrets[i].Context = true
	}
	return text, append(pods, secrets...)
}

// podReach says how the pod access spans namespaces; it is empty when it stays in one.
func podReach(pods []item) string {
	namespaces := map[string]bool{}
	for i := range pods {
		if pods[i].Scope == clusterScope {
			return " in every namespace"
		}
		namespaces[pods[i].Scope] = true
	}
	if len(namespaces) < 2 {
		return ""
	}
	return fmt.Sprintf(" in %d namespaces", len(namespaces))
}
