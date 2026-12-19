package action_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const leavesWorkspace = "leaves the workspace"

// planted is an outside directory that holds a file of the SARIF file's name.
func planted(t *testing.T) string {
	t.Helper()
	outside := t.TempDir()
	writeFile(t, filepath.Join(outside, "agentguard.sarif"), "kept", 0o644)
	return outside
}

func symlink(t *testing.T, target, link string) {
	t.Helper()
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
}

// assertSARIFPathRefused checks that the run stopped before the audit and
// left the planted directory as it was.
func assertSARIFPathRefused(t *testing.T, s *sandbox, r result, outside, want string) {
	t.Helper()
	assertRefused(t, s, r, "input sarif-file")
	if !strings.Contains(r.stdout, want) {
		t.Errorf("log lacks %q:\n%s%s", want, r.stdout, r.stderr)
	}
	if got := s.toolCalls(t); got != nil {
		t.Errorf("the tool ran: %q", got)
	}
	if got := readFile(t, filepath.Join(outside, "agentguard.sarif")); got != "kept" {
		t.Errorf("the file outside the workspace is now %q", got)
	}
	if entries, err := os.ReadDir(outside); err != nil || len(entries) != 1 {
		t.Errorf("the directory outside the workspace holds %v (%v), want the planted file alone", entries, err)
	}
}

func TestAction_RefusesASARIFPathThatLeavesTheWorkspace(t *testing.T) {
	// A pull request can commit any of these links.
	tests := []struct {
		name  string
		setup func(t *testing.T, s *sandbox, outside string) string // returns sarif-file
	}{
		{"relative, through a symlinked parent", func(t *testing.T, s *sandbox, outside string) string {
			symlink(t, outside, filepath.Join(s.workspace, "reports"))
			return "reports/agentguard.sarif"
		}},
		{"absolute, through a symlinked parent", func(t *testing.T, s *sandbox, outside string) string {
			symlink(t, outside, filepath.Join(s.workspace, "reports"))
			return filepath.Join(s.workspace, "reports", "agentguard.sarif")
		}},
		{"through a link above the parent", func(t *testing.T, s *sandbox, outside string) string {
			symlink(t, filepath.Dir(outside), filepath.Join(s.workspace, "out"))
			return filepath.Join("out", filepath.Base(outside), "agentguard.sarif")
		}},
		{"absolute, in a workspace that is itself reached through a link", func(t *testing.T, s *sandbox, outside string) string {
			symlink(t, outside, filepath.Join(s.workspace, "reports"))
			s.env["GITHUB_WORKSPACE"] = s.workspace + "-link"
			symlink(t, s.workspace, s.env["GITHUB_WORKSPACE"])
			return filepath.Join(s.env["GITHUB_WORKSPACE"], "reports", "agentguard.sarif")
		}},
		{"absolute, by the physical path of a linked workspace", func(t *testing.T, s *sandbox, outside string) string {
			symlink(t, outside, filepath.Join(s.workspace, "reports"))
			s.env["GITHUB_WORKSPACE"] = s.workspace + "-link"
			symlink(t, s.workspace, s.env["GITHUB_WORKSPACE"])
			return filepath.Join(s.workspace, "reports", "agentguard.sarif")
		}},
		{"absolute, spelled with a double slash", func(t *testing.T, s *sandbox, outside string) string {
			symlink(t, outside, filepath.Join(s.workspace, "reports"))
			return filepath.Dir(s.workspace) + "//" + filepath.Base(s.workspace) + "/reports/agentguard.sarif"
		}},
		{"absolute, with a double slash at the start", func(t *testing.T, s *sandbox, outside string) string {
			symlink(t, outside, filepath.Join(s.workspace, "reports"))
			return "/" + filepath.Join(s.workspace, "reports", "agentguard.sarif")
		}},
		{"absolute, from the temp directory into the workspace", func(t *testing.T, s *sandbox, outside string) string {
			symlink(t, outside, filepath.Join(s.workspace, "reports"))
			return s.runnerTemp + "/../" + filepath.Base(s.workspace) + "/reports/agentguard.sarif"
		}},
		{"absolute, through another link to the workspace", func(t *testing.T, s *sandbox, outside string) string {
			symlink(t, outside, filepath.Join(s.workspace, "reports"))
			symlink(t, s.workspace, filepath.Join(s.runnerTemp, "checkout"))
			return filepath.Join(s.runnerTemp, "checkout", "reports", "agentguard.sarif")
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s, outside := newSandbox(t), planted(t)
			r := s.audit(t, map[string]string{"sarif-file": tt.setup(t, s, outside)})
			assertSARIFPathRefused(t, s, r, outside, leavesWorkspace)
		})
	}
}

func TestAction_RefusesADotDotSARIFPathOutOfTheWorkspace(t *testing.T) {
	s := newSandbox(t)
	parent := filepath.Join(filepath.Dir(s.workspace), "x.sarif")
	// A sibling whose name starts like the workspace's is outside of it too.
	sibling := filepath.Join(s.workspace+"-other", "x.sarif")
	for given, path := range map[string]string{"../x.sarif": parent, "../workspace-other/x.sarif": sibling} {
		writeFile(t, path, "kept", 0o644)
		assertRefused(t, s, s.audit(t, map[string]string{"sarif-file": given}), leavesWorkspace)
		if got := readFile(t, path); got != "kept" {
			t.Errorf("%s: the file outside the workspace is now %q", given, got)
		}
	}
}

// "$(pwd)" drops trailing line breaks: "sub\n", inside the workspace, must not
// be taken for "sub", a link out of it.
func TestAction_WritesTheSARIFIntoTheDirectoryItChecked(t *testing.T) {
	s, outside := newSandbox(t), planted(t)
	checked := s.workspace + "/sub\n"
	if err := os.Mkdir(checked, 0o755); err != nil {
		t.Fatal(err)
	}
	symlink(t, outside, filepath.Join(s.workspace, "sub"))
	symlink(t, "sub\n", filepath.Join(s.workspace, "reports"))
	if r := s.audit(t, map[string]string{"sarif-file": "reports/agentguard.sarif"}); r.code != 0 {
		t.Errorf("exit code = %d, want 0\n%s%s", r.code, r.stdout, r.stderr)
	}
	if got := readFile(t, filepath.Join(outside, "agentguard.sarif")); got != "kept" {
		t.Errorf("the file outside the workspace is now %q", got)
	}
	if got := readFile(t, filepath.Join(checked, "agentguard.sarif")); !strings.Contains(got, `{"stub"`) {
		t.Errorf("SARIF file = %q, want the tool's result", got)
	}
}

func TestAction_RefusesASARIFPathWithoutAParentDirectory(t *testing.T) {
	s, outside := newSandbox(t), planted(t)
	r := s.audit(t, map[string]string{"sarif-file": "missing/agentguard.sarif"})
	assertSARIFPathRefused(t, s, r, outside, "the directory of 'missing/agentguard.sarif' does not exist")
	if _, err := os.Lstat(filepath.Join(s.workspace, "missing")); !os.IsNotExist(err) {
		t.Errorf("the missing directory was created (%v)", err)
	}
}

func TestAction_WritesTheSARIFWhereTheWorkflowPutsIt(t *testing.T) {
	s := newSandbox(t)
	reports := filepath.Join(s.workspace, "my reports")
	writeFile(t, filepath.Join(reports, "a.sarif"), "stale", 0o644)
	symlink(t, "my reports", filepath.Join(s.workspace, "inside"))
	tests := []struct{ name, given, want string }{
		{"a subdirectory", "my reports/a.sarif", filepath.Join(reports, "a.sarif")},
		{"a link that stays inside the workspace", "inside/b.sarif", filepath.Join(reports, "b.sarif")},
		{"an absolute path in the workspace", filepath.Join(reports, "c.sarif"), filepath.Join(reports, "c.sarif")},
		{"another spelling of a path in the workspace", s.runnerTemp + "/..//workspace/my reports/e.sarif", filepath.Join(reports, "e.sarif")},
		{"an absolute path outside of it", filepath.Join(s.runnerTemp, "d.sarif"), filepath.Join(s.runnerTemp, "d.sarif")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := s.audit(t, map[string]string{"sarif-file": tt.given})
			if want := "exit-code=0\nsarif-file=" + tt.given + "\n"; r.code != 0 || r.outputs != want {
				t.Errorf("exit code %d, outputs %q; want 0 and %q\n%s", r.code, r.outputs, want, r.stdout)
			}
			if got := readFile(t, tt.want); got != "{\"stub\": \"sarif\"}\n" {
				t.Errorf("%s = %q, want the tool's result", tt.want, got)
			}
		})
	}
}
