package kube

import "testing"

func TestObjectRefString_OmitsTheNamespaceOfClusterScopedObjects(t *testing.T) {
	tests := []struct {
		ref  ObjectRef
		want string
	}{
		{ObjectRef{Kind: "Role", Namespace: "agents", Name: "reader"}, "Role/agents/reader"},
		{ObjectRef{Kind: "ClusterRole", Name: "cluster-admin"}, "ClusterRole/cluster-admin"},
	}
	for _, tt := range tests {
		if got := tt.ref.String(); got != tt.want {
			t.Errorf("String() = %q, want %q", got, tt.want)
		}
	}
}
