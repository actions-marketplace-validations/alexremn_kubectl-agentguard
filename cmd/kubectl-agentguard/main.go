package main

import (
	"errors"
	"fmt"
	"io"
	"os"

	"k8s.io/cli-runtime/pkg/genericiooptions"

	"github.com/alexremn/kubectl-agentguard/pkg/cmd"
	"github.com/alexremn/kubectl-agentguard/pkg/render"
)

func main() {
	streams := genericiooptions.IOStreams{In: os.Stdin, Out: os.Stdout, ErrOut: os.Stderr}
	os.Exit(run(os.Args[1:], streams))
}

// run is separate (and parameterized) so os.Exit does not skip command defers
// and so the exit code can be unit-tested with injected args/streams.
func run(args []string, streams genericiooptions.IOStreams) (code int) {
	// Left to itself, a panic exits with 2, the code for findings.
	defer func() {
		if v := recover(); v != nil {
			printError(streams.ErrOut, fmt.Errorf("internal error: %v", v))
			code = 1
		}
	}()
	root := cmd.NewRootCmd(streams)
	root.SetArgs(args)
	return exitCode(root.Execute(), streams.ErrOut)
}

// exitCode prints err, if there is anything to print, and maps it to the
// process exit code: nil is 0, an ExitError its own code, anything else 1.
func exitCode(err error, errOut io.Writer) int {
	if err == nil {
		return 0
	}
	var ee *cmd.ExitError
	if errors.As(err, &ee) {
		if ee.Err != nil {
			printError(errOut, ee.Err)
		}
		return ee.Code
	}
	printError(errOut, err)
	return 1
}

// printError sanitizes the message, because it may quote names from an untrusted manifest.
func printError(errOut io.Writer, err error) {
	fmt.Fprintln(errOut, "Error:", render.Sanitize(err.Error()))
}
