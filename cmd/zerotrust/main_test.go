package main

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
	"testing"
)

func TestExitStatus(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want int
	}{
		{"success", nil, 0},
		{"partial run", exitCode(2, errors.New("run x ended partial")), 2},
		{"failed run", exitCode(1, errors.New("run x ended failed")), 1},
		{"plain error", errors.New("unknown flag"), 1},
		{"zero code still fails", exitCode(0, errors.New("odd")), 1},
		{"wrapped code", fmt.Errorf("outer: %w", exitCode(2, errors.New("inner"))), 2},
	}
	for _, c := range cases {
		var stderr bytes.Buffer
		if got := exitStatus(&stderr, c.err); got != c.want {
			t.Errorf("%s: exitStatus = %d, want %d", c.name, got, c.want)
		}
		if (c.err != nil) != (stderr.Len() > 0) {
			t.Errorf("%s: stderr = %q", c.name, stderr.String())
		}
	}
}

func TestExitCodeErrorUnwraps(t *testing.T) {
	inner := errors.New("boom")
	err := exitCode(2, inner)
	if !errors.Is(err, inner) || err.Error() != "boom" {
		t.Errorf("exitCodeError should wrap and print its cause: %v", err)
	}
	if got := (exitCodeError{code: 3}).Error(); got != "exit status 3" {
		t.Errorf("nil-cause message = %q", got)
	}
}

func TestGuardPanicsExitsOne(t *testing.T) {
	var stderr bytes.Buffer
	code := guardPanics(&stderr, func() int { panic("nil map") })
	if code != 1 {
		t.Errorf("a panic must exit 1 (2 means a partial run), got %d", code)
	}
	if !strings.Contains(stderr.String(), "internal error: nil map") {
		t.Errorf("stderr = %q", stderr.String())
	}
	if got := guardPanics(&stderr, func() int { return 2 }); got != 2 {
		t.Errorf("a normal return must pass through, got %d", got)
	}
}
