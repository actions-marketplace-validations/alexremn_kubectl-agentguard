package kube

import (
	"context"
	"errors"

	"k8s.io/client-go/kubernetes"
)

// LiveOptions limits what LoadLive lists.
type LiveOptions struct {
	Namespace     string // namespace for ServiceAccounts and workloads; "" = all namespaces. RBAC objects are always listed cluster-wide.
	SkipWorkloads bool
}

// LoadLive lists the RBAC objects, ServiceAccounts and workloads of a cluster. It issues no other verb than list.
func LoadLive(ctx context.Context, client kubernetes.Interface, opts LiveOptions) (*Snapshot, error) {
	return nil, errors.New("kube.LoadLive: not implemented")
}
