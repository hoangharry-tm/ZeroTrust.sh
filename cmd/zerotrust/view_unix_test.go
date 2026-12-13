//go:build unix

package main

import (
	"bytes"
	"context"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// A FIFO at events.jsonl is refused promptly; opening it must not block
// waiting for a writer.
func TestViewRefusesFIFOEvents(t *testing.T) {
	dir := t.TempDir()
	if err := syscall.Mkfifo(filepath.Join(dir, "events.jsonl"), 0o600); err != nil {
		t.Skipf("mkfifo: %v", err)
	}
	done := make(chan error, 1)
	go func() {
		var out, errOut bytes.Buffer
		done <- runView(context.Background(), &out, &errOut, termEnv{}, dir, fastPlain())
	}()
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "FIFO") {
			t.Fatalf("err = %v, want a FIFO refusal", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("view hung on a FIFO at events.jsonl")
	}
}
