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

// TestReleaseInterruptHelperProcess is the child half of
// TestReleaseInterrupt, not a test on its own.
func TestReleaseInterruptHelperProcess(t *testing.T) {
	if os.Getenv("ZT_RELEASE_HELPER") != "1" {
		t.Skip("helper process for TestReleaseInterrupt")
	}
	if signal.Ignored(os.Interrupt) {
		fmt.Println("ignored") // the parent failed to give SIGINT its default action
		os.Exit(3)
	}
	// Stand-in for signalContext's handler while the tui reads ctrl+c as a
	// key: SIGINT is caught, so the process survives it.
	caught := make(chan os.Signal, 1)
	signal.Notify(caught, os.Interrupt)
	fmt.Println("ready")
	<-caught
	fmt.Println("caught")
	releaseInterrupt() // the real one: the seam is not replaced here
	fmt.Println("released")
	// SIGINT now has its default action: the next one must kill the process
	// before this sleep ends.
	time.Sleep(20 * time.Second)
	os.Exit(0)
}

// TestReleaseInterrupt runs the helper in a child process: before
// releaseInterrupt a SIGINT is caught and the child keeps running; after it,
// a SIGINT terminates the child by signal.
func TestReleaseInterrupt(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestReleaseInterruptHelperProcess$") //nolint:gosec // re-executes this test binary
	cmd.Env = append(os.Environ(), "ZT_RELEASE_HELPER=1")
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	// A process started in the background (a shell job, some CI runners)
	// inherits SIGINT ignored, and exec keeps it ignored in the child. exec
	// resets a caught signal to its default action instead, so catching
	// SIGINT here while the child starts gives the child the default
	// disposition, whatever this process inherited.
	parentCatch := make(chan os.Signal, 1)
	signal.Notify(parentCatch, os.Interrupt)
	err = cmd.Start()
	signal.Stop(parentCatch)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill() })
	lines := bufio.NewScanner(stdout)
	expect := func(want string) {
		t.Helper()
		for lines.Scan() {
			switch lines.Text() {
			case want:
				return
			case "ignored":
				t.Fatal("the helper started with SIGINT ignored")
			}
		}
		t.Fatalf("helper never printed %q", want)
	}

	expect("ready")
	if err := cmd.Process.Signal(os.Interrupt); err != nil {
		t.Fatal(err)
	}
	expect("caught") // the first SIGINT was caught: the child is still running
	expect("released")

	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	if err := cmd.Process.Signal(os.Interrupt); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		var ee *exec.ExitError
		if !errors.As(err, &ee) {
			t.Fatalf("helper exited %v, want killed by SIGINT", err)
		}
		ws, ok := ee.Sys().(syscall.WaitStatus)
		if !ok || !ws.Signaled() || ws.Signal() != syscall.SIGINT {
			t.Fatalf("helper exit = %v, want killed by SIGINT", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("SIGINT after releaseInterrupt did not kill the helper")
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
