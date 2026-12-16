// Command zerotrust is the single binary for ZeroTrust.sh v2.
//
// It boots a web application from its source and compose file in an isolated
// sandbox, lets an agent team attack it, and reports only vulnerabilities whose
// exploit a deterministic oracle confirmed. The command surface is `run` (the
// full pipeline), `view` (replay a finished run) and `doctor` (the dependency
// preflight).
//
// Exit status mirrors the run's worst stage: 0 complete, 2 partial, 1 failed or
// could-not-start. `run` also exits 1 when report.html could not be written or
// the tui failed (runExit); run.json, findings.sarif and report.md are complete
// in that case.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"runtime/debug"
	"syscall"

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
	os.Exit(realMain())
}

// realMain runs the CLI and returns the process exit status. It is separate
// from main so the deferred signal and panic handling run before os.Exit.
func realMain() int {
	ctx, stop := signalContext(context.Background())
	defer stop()
	return guardPanics(os.Stderr, func() int {
		return exitStatus(os.Stderr, newRootCmd().ExecuteContext(ctx))
	})
}

// signalContext returns a context cancelled by the first SIGINT (Ctrl-C),
// SIGTERM or SIGHUP, so the run's teardown stage removes the sandbox instead of
// orphaning it (SIGTERM is what `docker stop`, CI runners and process
// supervisors send; SIGHUP is a closed terminal or dropped ssh session). SIGHUP
// is only caught when it is not already ignored: NotifyContext installs a
// handler even over SIG_IGN, which would override nohup and let a HUP cancel a
// nohup'd run. Once the context is done its handlers are released.
//
// Without the tui, a second signal therefore gets the default action and
// kills the process outright. While the tui runs, Bubble Tea catches SIGINT
// and SIGTERM as well and the tui reads each as a quit press: the first
// signal cancels the run (here and in the tui, counted once), the second
// leaves the tui while teardown goes on as plain output, and the third,
// with no handler left, kills the process. Bubble Tea's signal channel
// holds one signal, so a burst can count as fewer. In the tui, ctrl+c is a
// key, not a signal; see executeRun for the handler it leaves armed.
func signalContext(parent context.Context) (context.Context, context.CancelFunc) {
	sigs := []os.Signal{os.Interrupt, syscall.SIGTERM}
	if !signal.Ignored(syscall.SIGHUP) { // honour nohup
		sigs = append(sigs, syscall.SIGHUP)
	}
	ctx, stop := signal.NotifyContext(parent, sigs...)
	go func() {
		<-ctx.Done()
		stop()
	}()
	return ctx, stop
}

// guardPanics runs f and turns a panic into exit status 1 with the stack on
// stderr. An unrecovered Go panic exits 2, which this CLI reserves for a
// partial run; a crash must read as a failure.
func guardPanics(stderr io.Writer, f func() int) (code int) {
	defer func() {
		if p := recover(); p != nil {
			_, _ = fmt.Fprintf(stderr, "zerotrust: internal error: %v\n%s", p, debug.Stack())
			code = 1
		}
	}()
	return f()
}

// exitStatus prints err (if any) and maps it to the process exit status: the
// code an exitCodeError carries, otherwise 1. An exitCodeError without an
// inner error is silent: its command already printed why it failed.
func exitStatus(stderr io.Writer, err error) int {
	if err == nil {
		return 0
	}
	if bare, ok := err.(exitCodeError); !ok || bare.err != nil { // only an unwrapped bare code is silent
		_, _ = fmt.Fprintln(stderr, "zerotrust: "+err.Error())
	}
	var ec exitCodeError
	if errors.As(err, &ec) && ec.code != 0 {
		return ec.code
	}
	return 1
}

// authorisedUse is the notice at the end of the root command's help.
const authorisedUse = "" +
	"ZeroTrust.sh is an offensive security tool. Run it only against software you\n" +
	"own or have explicit written permission to test. It builds and runs the\n" +
	"target's code on your machine inside a container sandbox; the sandbox is\n" +
	"container-level isolation, not a virtual machine. You are responsible for\n" +
	"complying with the law and any agreements that apply to the software you\n" +
	"test."

func newRootCmd() *cobra.Command {
	root := &cobra.Command{
		Use:   "zerotrust",
		Short: "White-box agentic penetration tester for web applications",
		Long: "zerotrust boots a web application from its source and compose file in an\n" +
			"isolated sandbox, an LLM agent team attacks it, and only vulnerabilities whose\n" +
			"exploit a deterministic oracle confirms are reported.\n" +
			"\n" +
			authorisedUse,
		Version:       versionLine(),
		SilenceUsage:  true, // don't dump usage on a runtime error
		SilenceErrors: true, // main() prints the error itself, once
	}
	root.SetVersionTemplate("{{.Version}}\n")
	root.AddCommand(newRunCmd(), newViewCmd(), newDoctorCmd())
	return root
}
