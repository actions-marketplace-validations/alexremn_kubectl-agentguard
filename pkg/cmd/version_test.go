package cmd

import (
	"bytes"
	"strings"
	"testing"

	"github.com/alexremn/kubectl-agentguard/internal/buildinfo"
)

func TestVersionCmd_PrintsVersion(t *testing.T) {
	old := buildinfo.Version
	t.Cleanup(func() { buildinfo.Version = old })
	buildinfo.Version = "1.2.3"

	cmd := newVersionCmd()
	cmd.SetArgs([]string{}) // without it cobra parses the flags of the test binary
	var out bytes.Buffer
	cmd.SetOut(&out)
	if err := cmd.Execute(); err != nil {
		t.Fatalf("Execute() error = %v", err)
	}
	if !strings.Contains(out.String(), "kubectl-agentguard 1.2.3") {
		t.Errorf("version output missing version: %q", out.String())
	}
}
