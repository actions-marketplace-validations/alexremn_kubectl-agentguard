package audit

import (
	_ "embed" // the built-in ClusterRoles are compiled in
	"fmt"
	"sync"

	rbacv1 "k8s.io/api/rbac/v1"
	"sigs.k8s.io/yaml"
)

//go:embed builtin_cluster_roles.yaml
var builtinClusterRolesYAML []byte

// builtinClusterRoles returns the embedded default ClusterRoles of Kubernetes. The slice is shared: do not change it.
var builtinClusterRoles = sync.OnceValues(func() ([]rbacv1.ClusterRole, error) {
	var list rbacv1.ClusterRoleList
	if err := yaml.UnmarshalStrict(builtinClusterRolesYAML, &list); err != nil {
		return nil, fmt.Errorf("decode the embedded ClusterRoles: %w", err)
	}
	return list.Items, nil
})
