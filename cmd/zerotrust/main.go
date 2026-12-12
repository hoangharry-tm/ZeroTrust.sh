// Command zerotrust is the single binary for ZeroTrust.sh v2.
//
// It boots a web application from its source and compose file in an isolated
// sandbox, lets an agent team attack it, and reports only vulnerabilities whose
// exploit a deterministic oracle confirmed. The command surface is `run` (the
// full pipeline) and `doctor` (the dependency preflight).
//
// Exit status mirrors the run's worst stage: 0 complete, 2 partial, 1 failed or
// could-not-start.
package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"

	"github.com/spf13/cobra"
)

// exitCodeError carries the process exit status a command wants. main unwraps it
// so a partial run (exit 2) is distinguishable from a hard failure (exit 1),
// rather than collapsing every error to 1.
type exitCodeError struct {
	code int
	err  error
}

func (e exitCodeError) Error() string {
	if e.err == nil {
		return fmt.Sprintf("exit status %d", e.code)
	}
	return e.err.Error()
}

func (e exitCodeError) Unwrap() error { return e.err }

// exitCode wraps err with a desired process exit status.
func exitCode(code int, err error) error { return exitCodeError{code: code, err: err} }

func main() {
	// Cancel the context on Ctrl-C/SIGTERM so later stages (sandbox boot) can
	// tear down containers instead of orphaning them. A second signal kills the
	// process outright.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()

	if err := newRootCmd().ExecuteContext(ctx); err != nil {
		fmt.Fprintln(os.Stderr, "zerotrust: "+err.Error())
		var ec exitCodeError
		if errors.As(err, &ec) && ec.code != 0 {
			os.Exit(ec.code)
		}
		os.Exit(1)
	}
}

func newRootCmd() *cobra.Command {
	root := &cobra.Command{
		Use:   "zerotrust",
		Short: "White-box agentic penetration tester for web applications",
		Long: "zerotrust boots a web application from its source and compose file in an\n" +
			"isolated sandbox, an LLM agent team attacks it, and only vulnerabilities whose\n" +
			"exploit a deterministic oracle confirms are reported.",
		SilenceUsage:  true, // don't dump usage on a runtime error
		SilenceErrors: true, // main() prints the error itself, once
	}
	root.AddCommand(newRunCmd(), newDoctorCmd())
	return root
}
