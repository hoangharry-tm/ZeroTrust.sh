package runfs

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func TestErrText(t *testing.T) {
	pe := &fs.PathError{Op: "open", Path: "/home/someone/private-folder/run/run.json", Err: syscall.EACCES}
	le := &os.LinkError{Op: "rename", Old: "/home/someone/a", New: "/home/someone/b", Err: syscall.ENOENT}
	for _, tc := range []struct {
		err  error
		want string
	}{
		{nil, ""},
		{pe, "permission denied"},
		{fmt.Errorf("read failed: %w", pe), "read failed: permission denied"},
		{fmt.Errorf("outer: %w", fmt.Errorf("inner: %w", pe)), "outer: inner: permission denied"},
		{le, "no such file or directory"},
		{errors.New("not valid JSON: unexpected end"), "not valid JSON: unexpected end"},
		{fmt.Errorf("%w: it is a FIFO", ErrNotRegular), ErrNotRegular.Error() + ": it is a FIFO"},
	} {
		if got := ErrText(tc.err); got != tc.want {
			t.Errorf("ErrText(%v) = %q, want %q", tc.err, got, tc.want)
		}
	}
	// A real one: a file that cannot be opened.
	dir := t.TempDir()
	_, err := Open(filepath.Join(dir, "missing.json"))
	if got := ErrText(err); strings.Contains(got, dir) || got != "no such file or directory" {
		t.Errorf("Open's error as a note: %q", got)
	}
	if got := ReadNote("pocs/a.json", fmt.Errorf("x: %w", pe)); got != "pocs/a.json could not be read: x: permission denied" {
		t.Errorf("ReadNote: %q", got)
	}
}
