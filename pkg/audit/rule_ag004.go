package audit

import (
	"strings"

	rbacv1 "k8s.io/api/rbac/v1"
)

const (
	authenticationGroup = "authentication.k8s.io"
	admissionGroup      = "admissionregistration.k8s.io"
)

var (
	// bind on other named roles is the documented way to delegate, so only these names count. A RoleBinding can grant
	// bind on clusterroles (it allows binding them in its namespace), but not escalate.
	powerfulRoles   = []string{clusterAdmin, "admin", "edit"}
	rbacBypassProbe = []probe{
		{group: rbacv1.GroupName, resource: "clusterroles", verbs: []string{"bind"}, names: powerfulRoles},
		{group: rbacv1.GroupName, resource: "roles", verbs: []string{"bind"}, names: powerfulRoles},
		{group: rbacv1.GroupName, resource: "clusterroles", verbs: []string{"escalate"}, clusterScoped: true},
		{group: rbacv1.GroupName, resource: "roles", verbs: []string{"escalate"}},
	}

	// The impersonate:<mode> verbs are the constrained impersonation of KEP-5284. They are checked in another API group
	// than plain impersonate. An impersonate-on:<mode>:<verb> permission grants nothing without one of them.
	impersonationProbes = []probe{
		{resource: "users", verbs: []string{"impersonate"}, clusterScoped: true},
		{resource: "groups", verbs: []string{"impersonate"}, clusterScoped: true},
		{resource: "serviceaccounts", verbs: []string{"impersonate"}},
		{group: authenticationGroup, resource: "users", verbs: []string{"impersonate:user-info"}, clusterScoped: true},
		{group: authenticationGroup, resource: "groups", verbs: []string{"impersonate:user-info"}, clusterScoped: true},
		{group: authenticationGroup, resource: "serviceaccounts", verbs: []string{"impersonate:serviceaccount"}},
		{group: authenticationGroup, resource: "nodes", verbs: []string{"impersonate:arbitrary-node", "impersonate:associated-node"}, clusterScoped: true},
	}

	webhookWriteVerbs = []string{"create", "update", "patch", "delete", "deletecollection"}
	webhookProbes     = []probe{
		{group: admissionGroup, resource: "mutatingwebhookconfigurations", verbs: webhookWriteVerbs, clusterScoped: true},
		{group: admissionGroup, resource: "validatingwebhookconfigurations", verbs: webhookWriteVerbs, clusterScoped: true},
	}
)

func checkEscalation(grants []grant) (string, []item) {
	var hits []hit
	var abilities []string
	for _, part := range []struct {
		ability string
		probes  []probe
	}{
		{"bypass the RBAC escalation check", rbacBypassProbe},
		{"impersonate other identities", impersonationProbes},
		{"change admission webhooks", webhookProbes},
	} {
		if found := scan(grants, part.probes); len(found) > 0 {
			hits = append(hits, found...)
			abilities = append(abilities, part.ability)
		}
	}
	items := itemsOf(grants, hits)
	if len(items) == 0 {
		return "", nil
	}
	return message("can "+strings.Join(abilities, " and "), items), items
}
