//go:build unix

package kube

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// A shell passes `-f <(helm template ...)` as /dev/fd/63, which is a symbolic link to a pipe on Linux.
func TestLoadFiles_ReadsAPipeThroughASymlink(t *testing.T) {
	dir := t.TempDir()
	pipe, link := filepath.Join(dir, "pipe"), filepath.Join(dir, "63")
	if err := syscall.Mkfifo(pipe, 0o600); err != nil {
		t.Skipf("no named pipes here: %v", err)
	}
	if err := os.Symlink(pipe, link); err != nil {
		t.Fatal(err)
	}
	written := make(chan error, 1)
	go func() { written <- os.WriteFile(pipe, []byte(role("piped")), 0o600) }()

	wantRefs(t, mustLoadFiles(t, "", link), "Role/agents/piped")
	if err := <-written; err != nil {
		t.Error(err)
	}
}
