package main

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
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

func TestRun_MistypedCommandIsOneCleanLine(t *testing.T) {
	streams, _, _, errOut := genericiooptions.NewTestIOStreams()
	code := run([]string{"audt"}, streams)
	if want := "Error: unknown command \"audt\" for \"kubectl-agentguard\"\n"; code != 1 || errOut.String() != want {
		t.Errorf("exit code = %d, stderr = %q, want 1 and %q", code, errOut.String(), want)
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
		{"control characters of a quoted name", errors.New("no \x1b[2J\nError: fine"), 1, "Error: no ?[2J?Error: fine\n"},
		{"the same in an exit error", &cmd.ExitError{Code: 1, Err: errors.New("a\rb")}, 1, "Error: a?b\n"},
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

// hostileText clears a terminal, and starts a line that a GitHub Actions runner takes as a command.
const hostileText = "x\x1b[2J\r\n::error title=pwned::"

func TestRun_ErrorsQuoteHostileInputOnOneLine(t *testing.T) {
	dir := t.TempDir()
	hostileFile := filepath.Join(dir, hostileText+".yaml")
	if err := os.WriteFile(hostileFile, []byte("a: b: c"), 0o600); err != nil {
		t.Fatal(err)
	}
	hostileKind := filepath.Join(dir, "kind.yaml")
	if err := os.WriteFile(hostileKind, []byte(`{apiVersion: v1, kind: "x\e[2J\r\n::error title=pwned::List", items: 1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{
		{"audit", "-f", hostileFile}, {"audit", "-f", hostileKind}, {"explain", "a/b", "-f", hostileKind}, {"suggest", "a/b", "-f", hostileFile},
		{hostileText}, {"audit", "--" + hostileText},
	} {
		streams, _, _, errOut := genericiooptions.NewTestIOStreams()
		if code := run(args, streams); code != 1 {
			t.Errorf("%q: exit code = %d, want 1", args, code)
		}
		line, isLine := strings.CutSuffix(errOut.String(), "\n")
		if !isLine || !strings.HasPrefix(line, "Error: ") || !strings.Contains(line, "::error title") || strings.ContainsAny(line, "\x1b\r\n") {
			t.Errorf("%q: stderr = %q, want one clean line that quotes the text", args, errOut.String())
		}
	}
}

type panickingWriter struct{}

func (panickingWriter) Write([]byte) (int, error) { panic("boom\n::error::") }

// A Go program that panics exits with 2, which here means findings.
func TestRun_PanicExitsOne(t *testing.T) {
	var errOut bytes.Buffer
	code := run([]string{"version"}, genericiooptions.IOStreams{In: &bytes.Buffer{}, Out: panickingWriter{}, ErrOut: &errOut})
	if want := "Error: internal error: boom?::error::\n"; code != 1 || errOut.String() != want {
		t.Errorf("exit code = %d, stderr = %q, want 1 and %q", code, errOut.String(), want)
	}
}
