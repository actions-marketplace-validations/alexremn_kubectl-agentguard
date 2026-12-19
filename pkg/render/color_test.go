package render_test

import (
	"bytes"
	"io"
	"os"
	"testing"

	"golang.org/x/term"

	"github.com/alexremn/kubectl-agentguard/pkg/render"
)

// terminal opens a pseudo-terminal, which is a real terminal to the program.
func terminal(t *testing.T) *os.File {
	t.Helper()
	f, err := os.OpenFile("/dev/ptmx", os.O_RDWR, 0)
	if err != nil {
		t.Skipf("no pseudo-terminal here: %v", err)
	}
	t.Cleanup(func() { _ = f.Close() })
	if !term.IsTerminal(int(f.Fd())) {
		t.Skip("the pseudo-terminal master is not a terminal on this platform")
	}
	return f
}

// unsetNoColor removes NO_COLOR for the test; t.Setenv restores the original state afterwards.
func unsetNoColor(t *testing.T) {
	t.Helper()
	t.Setenv("NO_COLOR", "")
	if err := os.Unsetenv("NO_COLOR"); err != nil {
		t.Fatal(err)
	}
}

func TestUseColor_IsTrueOnATerminal(t *testing.T) {
	tty := terminal(t)
	unsetNoColor(t)
	if !render.UseColor(false, tty) {
		t.Error("want color on a terminal")
	}
}

func TestUseColor_IsFalseWithTheNoColorFlag(t *testing.T) {
	tty := terminal(t)
	unsetNoColor(t)
	if render.UseColor(true, tty) {
		t.Error("want no color with --no-color")
	}
}

func TestUseColor_IsFalseWhenNoColorIsSetToAnyValue(t *testing.T) {
	tty := terminal(t)
	for _, value := range []string{"", "0", "1"} {
		t.Setenv("NO_COLOR", value)
		if render.UseColor(false, tty) {
			t.Errorf("want no color with NO_COLOR=%q", value)
		}
	}
}

func TestUseColor_IsFalseWhenTheWriterIsNotATerminal(t *testing.T) {
	unsetNoColor(t)
	file, err := os.Create(t.TempDir() + "/out")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = file.Close() })
	for name, w := range map[string]io.Writer{"buffer": &bytes.Buffer{}, "regular file": file} {
		if render.UseColor(false, w) {
			t.Errorf("want no color for a %s", name)
		}
	}
}
