// Command zerotrust is the single binary for ZeroTrust.sh v2.
//
// It boots a web application from its source and compose file in an isolated
// sandbox, lets an agent team attack it, and reports only vulnerabilities whose
// exploit a deterministic oracle confirmed. This Wave 0 skeleton wires the
// command surface (run, doctor) and flag parsing; the pipeline itself lands in
// later waves. `run` validates its inputs and then exits non-zero with a clear
// "not implemented" error rather than pretending to scan.
package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"

	"github.com/spf13/cobra"
)

// errNotImplemented is returned by stubs so a half-built pipeline can never be
// mistaken for a successful scan (the "fail loudly" rule).
var errNotImplemented = errors.New("not implemented yet (v2 rewrite in progress)")

func main() {
	// Cancel the context on Ctrl-C/SIGTERM so later stages (sandbox boot) can
	// tear down containers instead of orphaning them. A second signal kills the
	// process outright.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()

	if err := newRootCmd().ExecuteContext(ctx); err != nil {
		fmt.Fprintln(os.Stderr, "zerotrust: "+err.Error())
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
