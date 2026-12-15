//go:build unix

package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"syscall"
	"testing"
	"time"
)

// TestSignalHelperProcess is the child half of TestSignalContextSIGTERM, not
// a test on its own.
func TestSignalHelperProcess(t *testing.T) {
	if os.Getenv("ZT_SIGNAL_HELPER") != "1" {
		t.Skip("helper process for TestSignalContextSIGTERM")
	}
	ctx, stop := signalContext(context.Background())
	defer stop()
	fmt.Println("ready")
	<-ctx.Done()
	fmt.Println("cancelled")
	// The handlers are released now: a further SIGTERM must kill the process
	// before this sleep ends.
	time.Sleep(20 * time.Second)
	os.Exit(0)
}

// TestSignalContextSIGTERM runs the helper in a child process: the first
// SIGTERM must cancel its context (so teardown can run), and a later one must
// kill it with the default action rather than be swallowed.
func TestSignalContextSIGTERM(t *testing.T) {
	// The context only bounds a hung helper; it is far longer than the
	// signal checks below, so it never decides the outcome.
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestSignalHelperProcess$") //nolint:gosec // re-executes this test binary
	cmd.Env = append(os.Environ(), "ZT_SIGNAL_HELPER=1")
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill() })
	lines := bufio.NewScanner(stdout)
	expect := func(want string) {
		t.Helper()
		for lines.Scan() {
			if lines.Text() == want {
				return
			}
		}
		t.Fatalf("helper never printed %q", want)
	}

	expect("ready")
	if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	expect("cancelled")

	// Keep signalling: the handler is released right after the cancel, so a
	// signal soon gets the default action. One that races the release is
	// swallowed, hence the retries.
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	deadline := time.After(5 * time.Second)
	for {
		_ = cmd.Process.Signal(syscall.SIGTERM)
		select {
		case err := <-done:
			var ee *exec.ExitError
			if !errors.As(err, &ee) {
				t.Fatalf("helper exited %v, want killed by SIGTERM", err)
			}
			ws, ok := ee.Sys().(syscall.WaitStatus)
			if !ok || !ws.Signaled() || ws.Signal() != syscall.SIGTERM {
				t.Fatalf("helper exit = %v, want killed by SIGTERM", err)
			}
			return
		case <-deadline:
			t.Fatal("a second SIGTERM did not kill the helper: the signal handler was never released")
		case <-time.After(100 * time.Millisecond):
		}
	}
}

// TestSignalHupHelperProcess is the child half of TestSignalContextSIGHUP, not
// a test on its own. With ZT_SIGNAL_IGNORE_HUP=1 it ignores SIGHUP first, as a
// nohup parent would leave it.
func TestSignalHupHelperProcess(t *testing.T) {
	if os.Getenv("ZT_SIGNAL_HUP_HELPER") != "1" {
		t.Skip("helper process for TestSignalContextSIGHUP")
	}
	if os.Getenv("ZT_SIGNAL_IGNORE_HUP") == "1" {
		signal.Ignore(syscall.SIGHUP)
	}
	ctx, stop := signalContext(context.Background())
	defer stop()
	fmt.Println("ready")
	select {
	case <-ctx.Done():
		fmt.Println("cancelled")
	case <-time.After(2 * time.Second):
		fmt.Println("not-cancelled")
	}
}

// TestSignalContextSIGHUP checks that SIGHUP triggers the same cancellation as
// SIGTERM, and that an already-ignored SIGHUP (nohup) is left ignored.
func TestSignalContextSIGHUP(t *testing.T) {
	for _, tc := range []struct {
		name   string
		ignore bool
		want   string
	}{
		{"default cancels", false, "cancelled"},
		{"ignored by parent is honoured", true, "not-cancelled"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
			defer cancel()
			cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestSignalHupHelperProcess$") //nolint:gosec // re-executes this test binary
			cmd.Env = append(os.Environ(), "ZT_SIGNAL_HUP_HELPER=1")
			if tc.ignore {
				cmd.Env = append(cmd.Env, "ZT_SIGNAL_IGNORE_HUP=1")
			}
			stdout, err := cmd.StdoutPipe()
			if err != nil {
				t.Fatal(err)
			}
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
			lines := bufio.NewScanner(stdout)
			next := func() string {
				t.Helper()
				for lines.Scan() {
					switch l := lines.Text(); l {
					case "ready", "cancelled", "not-cancelled":
						return l
					}
				}
				t.Fatal("helper exited without reporting")
				return ""
			}
			if got := next(); got != "ready" {
				t.Fatalf("first line = %q, want ready", got)
			}
			if err := cmd.Process.Signal(syscall.SIGHUP); err != nil {
				t.Fatal(err)
			}
			if got := next(); got != tc.want {
				t.Fatalf("after SIGHUP helper reported %q, want %q", got, tc.want)
			}
		})
	}
}
