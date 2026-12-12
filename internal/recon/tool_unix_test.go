//go:build unix

package recon

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"syscall"
	"testing"
	"time"
)

// TestRunToolKillsProcessGroup checks cancellation kills a scanner's own
// children too, not just the scanner process.
func TestRunToolKillsProcessGroup(t *testing.T) {
	pidFile := filepath.Join(t.TempDir(), "child.pid")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Cancel once the grandchild has started and recorded its PID.
	pidc := make(chan int, 1)
	go func() {
		defer cancel()
		for deadline := time.Now().Add(30 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
			if b, err := os.ReadFile(pidFile); err == nil && len(b) > 0 {
				if pid, err := strconv.Atoi(string(b)); err == nil {
					pidc <- pid
					return
				}
			}
		}
	}()

	_, err := runTool(ctx, "", os.Args[0], []int{0}, helperArgs("hang-tree", pidFile)...)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
	var pid int
	select {
	case pid = <-pidc:
	default:
		t.Fatal("helper never reported its child PID")
	}
	t.Cleanup(func() { _ = syscall.Kill(pid, syscall.SIGKILL) })

	// The orphaned grandchild is reaped by init once killed; poll for that.
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
		if err := syscall.Kill(pid, 0); errors.Is(err, syscall.ESRCH) {
			return
		}
	}
	t.Errorf("grandchild %d survived cancellation", pid)
}
