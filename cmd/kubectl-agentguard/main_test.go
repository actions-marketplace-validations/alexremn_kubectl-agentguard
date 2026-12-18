package main

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
	"testing"

	"k8s.io/cli-runtime/pkg/genericiooptions"

	"github.com/alexremn/kubectl-agentguard/pkg/cmd"
)

func TestRun_VersionExitsZero(t *testing.T) {
	streams, _, out, _ := genericiooptions.NewTestIOStreams()
	if code := run([]string{"version"}, streams); code != 0 {
		t.Errorf("version exit = %d, want 0", code)
	}
	if !strings.Contains(out.String(), "kubectl-agentguard") {
		t.Errorf("version output missing program name: %q", out.String())
	}
}

func TestRun_MissingSubjectExitsOne(t *testing.T) {
	for _, command := range []string{"explain", "suggest"} {
		streams, _, _, errOut := genericiooptions.NewTestIOStreams()
		// No subject argument is an error before any file or cluster access.
		if code := run([]string{command}, streams); code != 1 {
			t.Errorf("%s (no args) exit = %d, want 1", command, code)
		}
		if !strings.Contains(errOut.String(), "Error:") {
			t.Errorf("%s: expected an error message on stderr, got %q", command, errOut.String())
		}
	}
}

func TestRun_UnknownCommandExitsOne(t *testing.T) {
	streams, _, _, _ := genericiooptions.NewTestIOStreams()
	if code := run([]string{"bogus-subcommand"}, streams); code != 1 {
		t.Errorf("unknown command exit = %d, want 1", code)
	}
}

func TestExitCode_MapsErrorsToTheDocumentedCodes(t *testing.T) {
	tests := []struct {
		name       string
		err        error
		wantCode   int
		wantStderr string
	}{
		{"success", nil, 0, ""},
		{"findings are reported quietly", &cmd.ExitError{Code: 2}, 2, ""},
		{"wrapped exit error keeps its code", fmt.Errorf("audit: %w", &cmd.ExitError{Code: 2}), 2, ""},
		{"exit error with a cause prints it", &cmd.ExitError{Code: 1, Err: errors.New("boom")}, 1, "Error: boom\n"},
		{"any other error", errors.New("boom"), 1, "Error: boom\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var errOut bytes.Buffer
			if got := exitCode(tt.err, &errOut); got != tt.wantCode {
				t.Errorf("exit code = %d, want %d", got, tt.wantCode)
			}
			if errOut.String() != tt.wantStderr {
				t.Errorf("stderr = %q, want %q", errOut.String(), tt.wantStderr)
			}
		})
	}
}
