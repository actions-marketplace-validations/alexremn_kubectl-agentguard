package audit

import "testing"

func TestAG005_UnscopedSecretsAndTokenMinting(t *testing.T) {
	runRuleCases(t, "AG005", []ruleCase{
		{"list and watch cluster-wide", []option{clusterGrant(agent, rule("", "secrets", "list,watch"))}, []string{"*: list,watch on secrets.core"}},
		{"list in one namespace", []option{grantIn("agents", agent, rule("", "secrets", "list"))}, []string{"agents: list on secrets.core"}},
		{"get without names", []option{grantIn("agents", agent, rule("", "secrets", "get"))}, []string{"agents: get on secrets.core"}},
		{"get, list and watch limited to names", []option{grantIn("agents", agent, rule("", "secrets", "get,list,watch", "db"))}, nil},
		{"writing only", []option{clusterGrant(agent, rule("", "secrets", "create,update,patch,delete"))}, nil},
		{"write verbs are not part of the evidence", []option{clusterGrant(agent, rule("", "secrets,configmaps", "get,create"))}, []string{"*: get on secrets.core"}},
		{"another API group", []option{clusterGrant(agent, rule("external-secrets.io", "secrets", "list"))}, nil},
		{"token minting", []option{grantIn("agents", agent, rule("", "serviceaccounts/token", "create"))}, []string{"agents: create on serviceaccounts/token.core"}},
		{"token minting for a named account still counts", []option{clusterGrant(agent, rule("", "serviceaccounts/token", "create", "deployer"))}, []string{"*: create on serviceaccounts/token.core named deployer"}},
		{"creating serviceaccounts is not minting", []option{clusterGrant(agent, rule("", "serviceaccounts", "create"))}, nil},
		{"*/token is a pattern", []option{clusterGrant(agent, rule("", "*/token", "create"))}, []string{"*: create on */token.core"}},
		{
			"secrets and tokens in one rule keep the evidence exact",
			[]option{clusterGrant(agent, rule("", "secrets,serviceaccounts/token", "create,get"))},
			[]string{"*: get on secrets.core", "*: create on serviceaccounts/token.core"},
		},
		{"wildcard verb", []option{clusterGrant(agent, rule("", "secrets", "*"))}, []string{"*: * on secrets.core"}},
		{"wildcard verb limited to names", []option{clusterGrant(agent, rule("", "secrets", "*", "db"))}, nil},
		{"full wildcard belongs to AG003", []option{clusterGrant(agent, fullWildcard)}, nil},
		{"inherited through a group", []option{grantIn("agents", group("system:serviceaccounts:agents"), rule("", "secrets", "get"))}, []string{"agents: get on secrets.core via Group/system:serviceaccounts:agents"}},
	})
}

func TestAG005_MessageSaysWhatCanBeTaken(t *testing.T) {
	assertMessage(t, "can read Secrets without a name restriction: list on secrets in namespace agents, through RoleBinding/agents/binding-0 to Role/agents/role-0, "+
		"inherited from Group/system:serviceaccounts",
		"AG005", grantIn("agents", group("system:serviceaccounts"), rule("", "secrets", "list")))
	assertMessage(t, "can read Secrets without a name restriction and mint ServiceAccount tokens: get on secrets cluster-wide, "+
		"through ClusterRoleBinding/binding-0 to ClusterRole/role-0 (and 1 more grant)",
		"AG005", clusterGrant(agent, rule("", "secrets", "get"), rule("", "serviceaccounts/token", "create", "deployer")))
	assertMessage(t, "can mint ServiceAccount tokens: create on serviceaccounts/token named deployer cluster-wide, through ClusterRoleBinding/binding-0 to ClusterRole/role-0",
		"AG005", clusterGrant(agent, rule("", "serviceaccounts/token", "create", "deployer")))
}

func TestAG006_DestructiveVerbsOnStatefulResources(t *testing.T) {
	const crdGroup = "apiextensions.k8s.io"
	runRuleCases(t, "AG006", []ruleCase{
		{"statefulsets", []option{grantIn("agents", agent, rule("apps", "statefulsets,deployments", "delete,get"))}, []string{"agents: delete on statefulsets.apps"}},
		{"persistentvolumeclaims", []option{clusterGrant(agent, rule("", "persistentvolumeclaims", "deletecollection"))}, []string{"*: deletecollection on persistentvolumeclaims.core"}},
		{"namespaces through a RoleBinding", []option{clusterRoleIn("agents", agent, rule("", "namespaces", "delete"))}, []string{"agents: delete on namespaces.core"}},
		{"a named claim can still be deleted", []option{clusterGrant(agent, rule("", "persistentvolumeclaims", "delete,deletecollection", "data"))}, []string{"*: delete on persistentvolumeclaims.core named data"}},
		{"deletecollection with names grants nothing", []option{clusterGrant(agent, rule("", "persistentvolumeclaims", "deletecollection", "data"))}, nil},
		{"statefulsets in the core group", []option{clusterGrant(agent, rule("", "statefulsets", "delete"))}, nil},
		{"stateless workloads", []option{clusterGrant(agent, rule("apps,", "deployments,pods", "delete"))}, nil},
		{"other verbs", []option{clusterGrant(agent, rule("apps,", "statefulsets,persistentvolumeclaims,namespaces", "create,update,patch"))}, nil},
		{"subresources", []option{clusterGrant(agent, rule("apps", "statefulsets/scale", "delete"))}, nil},
		{"definitions cluster-wide", []option{clusterGrant(agent, rule(crdGroup, "customresourcedefinitions", "delete"))}, []string{"*: delete on customresourcedefinitions." + crdGroup}},
		{"definitions through a RoleBinding have no effect", []option{clusterRoleIn("agents", agent, rule(crdGroup, "customresourcedefinitions", "delete"))}, nil},
		{"wildcard verb", []option{clusterGrant(agent, rule("apps", "statefulsets", "*"))}, []string{"*: * on statefulsets.apps"}},
		{"full wildcard belongs to AG003", []option{clusterGrant(agent, fullWildcard)}, nil},
		{"inherited through a group", []option{clusterGrant(group("system:authenticated"), rule("", "namespaces", "delete"))}, []string{"*: delete on namespaces.core via Group/system:authenticated"}},
	})
}

func TestAG006_RecognisesDatabaseResourcesByName(t *testing.T) {
	runRuleCases(t, "AG006", []ruleCase{
		{"databases", []option{clusterGrant(agent, rule("databases.example.com", "databases,database", "delete"))}, []string{"*: delete on database,databases.databases.example.com"}},
		{"clusters of CloudNativePG", []option{grantIn("agents", agent, rule("postgresql.cnpg.io", "clusters", "delete"))}, []string{"agents: delete on clusters.postgresql.cnpg.io"}},
		{"clusters of anything else", []option{clusterGrant(agent, rule("cluster.x-k8s.io", "clusters", "delete"))}, nil},
		{"clusters matches only its own group of the rule", []option{clusterGrant(agent, rule("cluster.x-k8s.io,postgresql.cnpg.io", "clusters", "delete"))}, []string{"*: delete on clusters.postgresql.cnpg.io"}},
		{"names containing a product", []option{clusterGrant(agent, rule("acme.io", "postgresqls,perconamysqls,kafkatopics,widgets", "delete"))}, []string{"*: delete on kafkatopics,perconamysqls,postgresqls.acme.io"}},
		{"every product name", []option{clusterGrant(agent, rule("acme.io",
			"postgres,mysql,mariadb,mongo,redis,kafka,elasticsearch,opensearch,cassandra,clickhouse,cockroach,dbcluster,dbinstance", "deletecollection"))},
			[]string{"*: deletecollection on cassandra,clickhouse,cockroach,dbcluster,dbinstance,elasticsearch,kafka,mariadb,mongo,mysql,opensearch,postgres,redis.acme.io"}},
		{"reading databases", []option{clusterGrant(agent, rule("acme.io", "databases", "get,update"))}, nil},
		{"a database subresource", []option{clusterGrant(agent, rule("acme.io", "databases/status", "delete"))}, nil},
		{"a group without a dot", []option{clusterGrant(agent, rule("acme", "databases", "delete"))}, nil},
		{"a Kubernetes group", []option{clusterGrant(agent, rule("metrics.k8s.io", "databases", "delete"))}, nil},
		{"a named database", []option{clusterGrant(agent, rule("acme.io", "databases", "delete,deletecollection", "prod"))}, []string{"*: delete on databases.acme.io named prod"}},
		{"deletecollection on named databases", []option{clusterGrant(agent, rule("acme.io", "databases", "deletecollection", "prod"))}, nil},
	})
}

func TestAG006_MessageNamesTheResources(t *testing.T) {
	assertMessage(t, "can delete persistentvolumeclaims, statefulsets: delete on persistentvolumeclaims in namespace agents, "+
		"through RoleBinding/agents/binding-0 to Role/agents/role-0 (and 1 more grant)",
		"AG006", grantIn("agents", agent, rule("apps", "statefulsets", "delete"), rule("", "persistentvolumeclaims", "delete")))
}
