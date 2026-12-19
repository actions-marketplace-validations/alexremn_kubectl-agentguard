//go:build integration

// Package integration runs the CLI against a real kube-apiserver and etcd, without a controller-manager.
package integration

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/go-logr/logr"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/util/yaml"
	"k8s.io/cli-runtime/pkg/genericiooptions"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	"github.com/alexremn/kubectl-agentguard/pkg/cmd"
)

// The tests share one API server. Each works in namespaces of its own, or only reads.
var (
	testEnv = &envtest.Environment{}
	admin   client.Client // sets the cluster up; the CLI never gets this identity
	workDir string
)

// TestMain sets a logger before envtest starts: otherwise controller-runtime
// dumps a "log.SetLogger(...) was never called" stack trace into the test
// output once a run exceeds 30s (routine under -race).
func TestMain(m *testing.M) {
	logf.SetLogger(logr.Discard())
	os.Exit(withCluster(m.Run))
}

func withCluster(run func() int) (code int) {
	dir, err := os.MkdirTemp("", "agentguard")
	if err == nil {
		workDir = dir
		defer os.RemoveAll(dir)
		err = startCluster()
		defer func() {
			if err := testEnv.Stop(); err != nil {
				fmt.Fprintln(os.Stderr, "stop envtest:", err)
				code = 1
			}
		}()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "start envtest (set KUBEBUILDER_ASSETS):", err)
		return 1
	}
	return run()
}

func startCluster() error {
	config, err := testEnv.Start()
	if err != nil {
		return err
	}
	if admin, err = client.New(config, client.Options{}); err != nil {
		return err
	}
	return create(context.Background(), auditors)
}

// create creates every object of a manifest.
func create(ctx context.Context, manifest string) error {
	documents := yaml.NewYAMLOrJSONDecoder(strings.NewReader(manifest), 4096)
	for {
		object := &unstructured.Unstructured{}
		switch err := documents.Decode(object); {
		case errors.Is(err, io.EOF):
			return nil
		case err != nil:
			return err
		}
		if err := admin.Create(ctx, object); err != nil {
			return fmt.Errorf("create %s %s: %w", object.GetKind(), object.GetName(), err)
		}
	}
}

func mustCreate(t *testing.T, manifest string) {
	t.Helper()
	if err := create(t.Context(), manifest); err != nil {
		t.Fatal(err)
	}
}

// readExample returns an example moved to another namespace.
func readExample(t *testing.T, name, namespace string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "examples", name))
	if err != nil {
		t.Fatal(err)
	}
	return strings.NewReplacer("namespace: agents\n", "namespace: "+namespace+"\n", "name: agents\n", "name: "+namespace+"\n").Replace(string(data))
}

// kubeconfigOf returns the path of a kubeconfig for a new user that is a member of group and of nothing else.
func kubeconfigOf(t *testing.T, group string) string {
	t.Helper()
	user, err := testEnv.AddUser(envtest.User{Name: "somebody", Groups: []string{group}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	data, err := user.KubeConfig()
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "kubeconfig")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

type result struct {
	stdout, stderr string
	err            error
	code           int
}

// runAs executes the CLI with the permissions of group.
func runAs(t *testing.T, group string, args ...string) result {
	t.Helper()
	return runWith(t, kubeconfigOf(t, group), args...)
}

func runWith(t *testing.T, kubeconfig string, args ...string) result {
	t.Helper()
	streams, _, out, errOut := genericiooptions.NewTestIOStreams()
	root := cmd.NewRootCmd(streams)
	root.SetArgs(append(args, "--kubeconfig", kubeconfig))
	err := root.Execute()
	return result{out.String(), errOut.String(), err, exitCode(err)}
}

// exitCode mirrors how cmd/kubectl-agentguard maps errors to exit codes.
func exitCode(err error) int {
	var exit *cmd.ExitError
	switch {
	case err == nil:
		return 0
	case errors.As(err, &exit):
		return exit.Code
	default:
		return 1
	}
}
