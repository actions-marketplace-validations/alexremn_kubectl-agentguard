package action_test

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

const linuxArchive = "kubectl-agentguard_linux_amd64.tar.gz"

// archive packs one entry named as the tool, the way a release does.
func archive(t *testing.T, header tar.Header, content string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(zw)
	header.Mode, header.Size = 0o755, int64(len(content))
	if err := tw.WriteHeader(&header); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write([]byte(content)); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// publish puts data into the fake release as name and returns its line for
// checksums.txt.
func (s *sandbox) publish(t *testing.T, name string, data []byte) string {
	t.Helper()
	writeFile(t, filepath.Join(s.stubDir, "release", name), string(data), 0o644)
	return fmt.Sprintf("%x  %s\n", sha256.Sum256(data), name)
}

// release publishes the archives of the four supported platforms.
func (s *sandbox) release(t *testing.T) {
	t.Helper()
	data := archive(t, tar.Header{Name: "kubectl-agentguard"}, stubTool)
	var sums strings.Builder
	for _, platform := range []string{"linux_amd64", "linux_arm64", "darwin_amd64", "darwin_arm64"} {
		sums.WriteString(s.publish(t, "kubectl-agentguard_"+platform+".tar.gz", data))
	}
	s.publish(t, "checksums.txt", []byte(sums.String()))
}

func TestAction_InstallsTheReleaseOfTheRunnersPlatform(t *testing.T) {
	tests := []struct{ os, arch, asset string }{
		{"Linux", "X64", "kubectl-agentguard_linux_amd64.tar.gz"},
		{"Linux", "ARM64", "kubectl-agentguard_linux_arm64.tar.gz"},
		{"macOS", "X64", "kubectl-agentguard_darwin_amd64.tar.gz"},
		{"macOS", "ARM64", "kubectl-agentguard_darwin_arm64.tar.gz"},
	}
	for _, tt := range tests {
		t.Run(tt.os+" "+tt.arch, func(t *testing.T) {
			s := newSandbox(t)
			s.release(t)
			s.env["RUNNER_OS"], s.env["RUNNER_ARCH"] = tt.os, tt.arch
			r := s.run(t, map[string]string{"paths": "rbac.yaml"})
			if r.code != 0 {
				t.Fatalf("exit code = %d, want 0\n%s%s", r.code, r.stdout, r.stderr)
			}
			gh := s.ghCalls(t)
			if len(gh) != 1 || len(gh[0]) != 11 {
				t.Fatalf("gh calls = %q, want one release download", gh)
			}
			want := []string{
				"release", "download", "v1.2.3", "--repo", "owner/repo",
				"--pattern", tt.asset, "--pattern", "checksums.txt", "--dir",
			}
			if !reflect.DeepEqual(gh[0][:10], want) {
				t.Errorf("gh arguments = %q, want %q", gh[0][:10], want)
			}
			if got := len(s.toolCalls(t)); got != 3 {
				t.Errorf("the installed tool ran %d times, want version, sarif and table", got)
			}
			left, err := os.ReadDir(s.runnerTemp)
			if err != nil || len(left) != 0 {
				t.Errorf("temporary files left behind: %v (%v)", left, err)
			}
		})
	}
}

func TestAction_GivesTheTokenOnlyToGH(t *testing.T) {
	s := newSandbox(t)
	s.release(t)
	s.context["github.server_url"] = "https://ghes.example.com"
	// What an earlier step of the job may have set has no say in the host.
	s.env["GH_HOST"], s.env["GITHUB_SERVER_URL"] = "other.example", "https://other.example"
	r := s.run(t, map[string]string{"paths": "rbac.yaml"})
	if r.code != 0 {
		t.Fatalf("exit code = %d, want 0\n%s%s", r.code, r.stdout, r.stderr)
	}
	want := "ghes.example.com " + testToken + " " + testToken + "\n"
	if got := readFile(t, filepath.Join(s.stubDir, "gh-env")); got != want {
		t.Errorf("gh saw host and tokens %q, want %q", got, want)
	}
	toolEnv := readFile(t, filepath.Join(s.stubDir, "tool-env"))
	if toolEnv == "" || strings.Contains(toolEnv, testToken) {
		t.Error("the token is in the environment of the tool, or the tool never ran")
	}
	if strings.Contains(r.stdout+r.stderr, testToken) {
		t.Error("the token was printed")
	}
}

func TestAction_AcceptsAPreReleaseVersion(t *testing.T) {
	s := newSandbox(t)
	s.release(t)
	s.env["STUB_VERSION"] = "2.0.0-rc.1"
	r := s.run(t, map[string]string{"paths": "rbac.yaml", "version": "v2.0.0-rc.1"})
	if r.code != 0 {
		t.Errorf("exit code = %d, want 0\n%s%s", r.code, r.stdout, r.stderr)
	}
}

func TestAction_RefusesWhatItCannotDownloadSafely(t *testing.T) {
	set := func(key, value string) func(*sandbox) {
		return func(s *sandbox) { s.context[key] = value }
	}
	const repository = "github.action_repository || github.repository"
	tests := []struct {
		name  string
		setup func(*sandbox)
		want  string
	}{
		{"a branch as the version", set("github.action_ref", "main"), "set the version input"},
		{"a commit as the version", set("github.action_ref", strings.Repeat("a1", 20)), "set the version input"},
		{"no version", set("github.action_ref", ""), "set the version input"},
		{"a version without v", set("github.action_ref", "1.2.3"), "set the version input"},
		{"a version with a shell command", set("github.action_ref", "v1.2.3; id"), "set the version input"},
		{"a version that injects a command", set("github.action_ref", "v1.2.3\n::warning::injected"), "v1.2.3%0A::warning::injected"},
		{"an empty repository", set(repository, ""), "owner/name"},
		{"a repository with a third part", set(repository, "ghes.example.com/owner/repo"), "owner/name"},
		{"a server without https", set("github.server_url", "http://github.com"), "https://<host>"},
		{"a server with a user", set("github.server_url", "https://user@github.com"), "https://<host>"},
		{"Windows", func(s *sandbox) { s.env["RUNNER_OS"] = "Windows" }, "unsupported runner OS 'Windows'"},
		{"32-bit", func(s *sandbox) { s.env["RUNNER_ARCH"] = "X86" }, "unsupported runner architecture 'X86'"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := newSandbox(t)
			s.release(t)
			tt.setup(s)
			r := s.run(t, map[string]string{"paths": "rbac.yaml"})
			assertRefused(t, s, r, tt.want)
			if got := s.ghCalls(t); got != nil {
				t.Errorf("gh was called: %q", got)
			}
		})
	}
}

func TestAction_RefusesAReleaseItCannotVerify(t *testing.T) {
	tool := archive(t, tar.Header{Name: "kubectl-agentguard"}, stubTool)
	sum := fmt.Sprintf("%x", sha256.Sum256(tool))
	// valid publishes data as the Linux archive, listed with its true checksum.
	valid := func(t *testing.T, s *sandbox, data []byte) {
		s.publish(t, "checksums.txt", []byte(s.publish(t, linuxArchive, data)))
	}
	tests := []struct {
		name  string
		setup func(*testing.T, *sandbox)
		want  string
	}{
		{"failed download", func(_ *testing.T, s *sandbox) { s.env["STUB_GH_FAIL"] = "1" }, "could not download"},
		{"archive that differs from checksums.txt", func(t *testing.T, s *sandbox) {
			s.publish(t, linuxArchive, archive(t, tar.Header{Name: "kubectl-agentguard"}, stubTool+"# swapped\n"))
		}, "does not match checksums.txt"},
		{"archive that checksums.txt does not list", func(t *testing.T, s *sandbox) {
			s.publish(t, "checksums.txt", []byte(sum+"  "+linuxArchive+".sbom.json\n"+sum+"  old/"+linuxArchive+"\n"))
		}, "exactly once"},
		{"archive that checksums.txt lists twice", func(t *testing.T, s *sandbox) {
			s.publish(t, "checksums.txt", []byte(strings.Repeat(sum+"  "+linuxArchive+"\n", 2)))
		}, "exactly once"},
		{"release without checksums.txt", func(t *testing.T, s *sandbox) { s.unpublish(t, "checksums.txt") }, "lacks"},
		{"release without the archive", func(t *testing.T, s *sandbox) { s.unpublish(t, linuxArchive) }, "lacks"},
		{"archive without the tool", func(t *testing.T, s *sandbox) {
			valid(t, s, archive(t, tar.Header{Name: "README.md"}, "text"))
		}, "holds no kubectl-agentguard"},
		{"tool that is a symbolic link", func(t *testing.T, s *sandbox) {
			valid(t, s, archive(t, tar.Header{Name: "kubectl-agentguard", Typeflag: tar.TypeSymlink, Linkname: s.tool}, ""))
		}, "not a regular file"},
		{"tool that does not run", func(t *testing.T, s *sandbox) {
			valid(t, s, archive(t, tar.Header{Name: "kubectl-agentguard"}, "#!/bin/sh\nexit 3\n"))
		}, "does not run on this runner"},
		{"tool of another version", func(_ *testing.T, s *sandbox) { s.env["STUB_VERSION"] = "1.2.30" }, "instead of 1.2.3"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := newSandbox(t)
			s.release(t)
			tt.setup(t, s)
			r := s.run(t, map[string]string{"paths": "rbac.yaml"})
			assertRefused(t, s, r, tt.want)
		})
	}
}

func (s *sandbox) unpublish(t *testing.T, name string) {
	t.Helper()
	if err := os.Remove(filepath.Join(s.stubDir, "release", name)); err != nil {
		t.Fatal(err)
	}
}

// assertRefused checks a run that must stop before it audits anything.
func assertRefused(t *testing.T, s *sandbox, r result, want string) {
	t.Helper()
	if r.code != 1 {
		t.Errorf("exit code = %d, want 1", r.code)
	}
	if !strings.Contains(r.stdout, "::error::") || !strings.Contains(r.stdout, want) {
		t.Errorf("log lacks an error annotation with %q:\n%s%s", want, r.stdout, r.stderr)
	}
	if strings.Contains(r.stdout, "\n::warning::injected") {
		t.Errorf("a value started a workflow command of its own:\n%s", r.stdout)
	}
	for _, call := range s.toolCalls(t) {
		if call[0] == "audit" {
			t.Errorf("an unverified tool audited: %q", call)
		}
	}
	if r.outputs != "" {
		t.Errorf("outputs = %q, want none", r.outputs)
	}
}
