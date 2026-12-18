package kube

import (
	"errors"
	"io"

	"sigs.k8s.io/yaml"
)

var _ = yaml.YAMLToJSONStrict // stub: keeps the dependency direct until the loader is written

// LoadFiles reads the RBAC objects, ServiceAccounts and workloads defined in paths: manifest files,
// directories, or "-" for stdin. Namespaced objects without a namespace get defaultNamespace.
func LoadFiles(paths []string, stdin io.Reader, defaultNamespace string) (*Snapshot, error) {
	return nil, errors.New("kube.LoadFiles: not implemented")
}
