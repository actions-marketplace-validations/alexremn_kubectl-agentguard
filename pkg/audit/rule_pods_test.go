package audit

import "testing"

var fullWildcard = rule("*", "*", "*")

func TestAG001_ContainerInjectionIntoRunningPods(t *testing.T) {
	runRuleCases(t, "AG001", []ruleCase{
		{"create on pods/dynamic", []option{clusterGrant(agent, rule("", "pods/dynamic", "create"))}, []string{"*: create on pods/dynamic.core"}},
		{"patch on pods/dynamic in one namespace", []option{grantIn("agents", agent, rule("", "pods/dynamic", "get,patch"))}, []string{"agents: patch on pods/dynamic.core"}},
		{"update on pods/ephemeralcontainers", []option{clusterRoleIn("other", agent, rule("", "pods/ephemeralcontainers", "update"))}, []string{"other: update on pods/ephemeralcontainers.core"}},
		{
			"both subresources of one rule are one evidence item",
			[]option{clusterGrant(agent, rule("", "pods/ephemeralcontainers,pods/dynamic,pods/log", "update,patch,delete"))},
			[]string{"*: patch,update on pods/dynamic,pods/ephemeralcontainers.core"},
		},
		{"read access only", []option{clusterGrant(agent, rule("", "pods/dynamic,pods/ephemeralcontainers", "get,list,watch,delete"))}, nil},
		{"write to pods only", []option{clusterGrant(agent, rule("", "pods", "create,patch,update"))}, nil},
		{"another API group", []option{clusterGrant(agent, rule("apps", "pods/dynamic", "patch"))}, nil},
		{"pods/* is not a pattern", []option{clusterGrant(agent, rule("", "pods/*", "patch"))}, nil},
		{"*/dynamic is a pattern", []option{clusterGrant(agent, rule("", "*/dynamic", "patch"))}, []string{"*: patch on */dynamic.core"}},
		{"named pods still count", []option{clusterGrant(agent, rule("", "pods/dynamic", "create,patch", "web-0"))}, []string{"*: create,patch on pods/dynamic.core named web-0"}},
		{"wildcard verb", []option{clusterGrant(agent, rule("", "pods/dynamic", "*"))}, []string{"*: * on pods/dynamic.core"}},
		{"wildcard resource", []option{clusterGrant(agent, rule("", "*", "patch"))}, []string{"*: patch on *.core"}},
		{"wildcard group", []option{clusterGrant(agent, rule("*", "pods/dynamic", "patch"))}, []string{"*: patch on pods/dynamic.*"}},
		{"full wildcard belongs to AG003", []option{clusterGrant(agent, fullWildcard)}, nil},
		{"inherited through a group", []option{clusterGrant(group("system:serviceaccounts"), rule("", "pods/dynamic", "patch"))}, []string{"*: patch on pods/dynamic.core via Group/system:serviceaccounts"}},
	})
}

func TestAG001_MessageNamesTheGrant(t *testing.T) {
	assertMessage(t, "can add containers to running pods: patch on pods/dynamic cluster-wide, through ClusterRoleBinding/binding-0 to ClusterRole/role-0 (and 1 more grant)",
		"AG001", clusterGrant(agent, rule("", "pods/dynamic", "patch")), grantIn("agents", agent, rule("", "pods/dynamic", "patch")))
	assertMessage(t, "may add containers to running pods, although the API server accepts only patch and update there and create has no effect today: "+
		"create on pods/dynamic in namespace agents, through RoleBinding/agents/binding-0 to Role/agents/role-0",
		"AG001", grantIn("agents", agent, rule("", "pods/dynamic", "create")))
}

func TestAG002_PodAccessWithSecretsOrAcrossNamespaces(t *testing.T) {
	exec := rule("", "pods/exec", "create")
	secrets := rule("", "secrets", "get")
	runRuleCases(t, "AG002", []ruleCase{
		{"exec and secrets in one namespace", []option{grantIn("agents", agent, exec, secrets)}, []string{"agents: create on pods/exec.core", "agents: get on secrets.core (context)"}},
		{"secrets in another namespace count", []option{grantIn("agents", agent, exec), grantIn("other", agent, secrets)}, []string{"agents: create on pods/exec.core", "other: get on secrets.core (context)"}},
		{"named secrets count", []option{grantIn("agents", agent, exec, rule("", "secrets", "list", "db"))}, []string{"agents: create on pods/exec.core", "agents: list on secrets.core named db (context)"}},
		{"exec in a single namespace alone", []option{grantIn("agents", agent, exec)}, nil},
		{"writing secrets is not reading them", []option{grantIn("agents", agent, exec, rule("", "secrets", "create,update,patch,delete"))}, nil},
		{"secrets alone", []option{clusterGrant(agent, secrets)}, nil},
		{"cluster-wide exec", []option{clusterGrant(agent, exec)}, []string{"*: create on pods/exec.core"}},
		{"exec in two namespaces", []option{grantIn("agents", agent, exec), grantIn("other", agent, rule("", "pods/attach", "get"))}, []string{"agents: create on pods/exec.core", "other: get on pods/attach.core"}},
		{"two grants in the same namespace are one namespace", []option{grantIn("agents", agent, exec), grantIn("agents", agent, rule("", "pods/attach", "get"))}, nil},
		{
			"all three subresources and both verbs",
			[]option{clusterGrant(agent, rule("", "pods/portforward,pods/exec,pods/attach", "get,create,delete"))},
			[]string{"*: create,get on pods/attach,pods/exec,pods/portforward.core"},
		},
		{"other verbs do not open a session", []option{clusterGrant(agent, rule("", "pods/exec,pods/attach,pods/portforward", "list,watch,update,patch,delete"))}, nil},
		{"pods/* is not a pattern", []option{clusterGrant(agent, rule("", "pods/*", "create"))}, nil},
		{"*/exec is a pattern", []option{clusterGrant(agent, rule("", "*/exec", "create"))}, []string{"*: create on */exec.core"}},
		{"named pods still count", []option{clusterGrant(agent, rule("", "pods/exec", "create", "web-0"))}, []string{"*: create on pods/exec.core named web-0"}},
		{"wildcard verb", []option{grantIn("agents", agent, rule("", "pods/exec,secrets", "*"))}, []string{"agents: * on pods/exec.core", "agents: * on secrets.core (context)"}},
		{"wildcard resource", []option{grantIn("agents", agent, rule("", "*", "get"))}, []string{"agents: get on *.core", "agents: get on *.core (context)"}},
		{"full wildcard belongs to AG003", []option{clusterGrant(agent, fullWildcard)}, nil},
		{"a full wildcard is not the secrets grant", []option{grantIn("agents", agent, exec), clusterGrant(agent, fullWildcard)}, nil},
		{"inherited through a group", []option{clusterGrant(group("system:authenticated"), exec)}, []string{"*: create on pods/exec.core via Group/system:authenticated"}},
	})
}

func TestAG002_MessageSaysWhichConditionApplies(t *testing.T) {
	exec, secrets := rule("", "pods/exec", "create"), rule("", "secrets", "get")
	assertMessage(t, "can use pods/exec and read Secrets: create on pods/exec in namespace agents, through RoleBinding/agents/binding-0 to Role/agents/role-0",
		"AG002", grantIn("agents", agent, exec, secrets))
	assertMessage(t, "can use pods/exec in every namespace: create on pods/exec cluster-wide, through ClusterRoleBinding/binding-0 to ClusterRole/role-0",
		"AG002", clusterGrant(agent, exec))
	assertMessage(t, "can use pods/attach, pods/exec in 2 namespaces and read Secrets: "+
		"create on pods/exec in namespace agents, through RoleBinding/agents/binding-0 to Role/agents/role-0 (and 1 more grant)",
		"AG002", grantIn("agents", agent, exec, secrets), grantIn("other", agent, rule("", "pods/attach", "create")))
}
