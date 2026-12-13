package runfs

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"testing/iotest"
	"time"
)

func TestOpenRegular(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "f")
	if err := os.WriteFile(p, []byte("ok"), 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	_ = f.Close()
	if _, err := Open(filepath.Join(dir, "missing")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("missing file: %v, want ErrNotExist", err)
	}
	if _, err := Open(dir); !errors.Is(err, ErrNotRegular) || !strings.Contains(err.Error(), "a directory") {
		t.Errorf("directory: %v, want ErrNotRegular naming a directory", err)
	}
}

func TestOpenRefusesSymlink(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target")
	if err := os.WriteFile(target, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symlink: %v", err)
	}
	_, err := Open(link)
	if !errors.Is(err, ErrNotRegular) || !strings.Contains(err.Error(), "symlink") {
		t.Errorf("symlink: %v, want ErrNotRegular naming a symlink", err)
	}
	if _, err := ReadFile(link, 1<<10); !errors.Is(err, ErrNotRegular) {
		t.Errorf("ReadFile of a symlink: %v, want ErrNotRegular", err)
	}
}

func TestOpenRefusesFIFOWithoutBlocking(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no FIFOs on windows")
	}
	p := filepath.Join(t.TempDir(), "fifo")
	if err := mkfifo(p); err != nil {
		t.Skipf("mkfifo: %v", err)
	}
	done := make(chan error, 1)
	go func() {
		f, err := Open(p)
		if f != nil {
			_ = f.Close()
		}
		done <- err
	}()
	select {
	case err := <-done:
		if !errors.Is(err, ErrNotRegular) || !strings.Contains(err.Error(), "FIFO") {
			t.Errorf("FIFO: %v, want ErrNotRegular naming a FIFO", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Open blocked on a FIFO")
	}
}

func TestLimitReader(t *testing.T) {
	for _, tc := range []struct {
		size, limit int
		tooLarge    bool
	}{
		{0, 0, false}, {5, 10, false}, {10, 10, false}, {11, 10, true}, {1, 0, true}, {100000, 4096, true},
	} {
		src := bytes.Repeat([]byte("x"), tc.size)
		// OneByteReader and a plain reader exercise both short and long reads.
		for _, r := range []io.Reader{bytes.NewReader(src), iotest.OneByteReader(bytes.NewReader(src))} {
			got, err := io.ReadAll(LimitReader(r, int64(tc.limit)))
			if tc.tooLarge {
				if !errors.Is(err, ErrTooLarge) {
					t.Errorf("size %d limit %d: err %v, want ErrTooLarge", tc.size, tc.limit, err)
				}
				if len(got) > tc.limit {
					t.Errorf("size %d limit %d: returned %d bytes, more than the cap", tc.size, tc.limit, len(got))
				}
				continue
			}
			if err != nil || len(got) != tc.size {
				t.Errorf("size %d limit %d: %d bytes, %v; want all, nil", tc.size, tc.limit, len(got), err)
			}
		}
	}
}

func TestReadFileCap(t *testing.T) {
	p := filepath.Join(t.TempDir(), "f")
	if err := os.WriteFile(p, []byte("0123456789"), 0o600); err != nil {
		t.Fatal(err)
	}
	if b, err := ReadFile(p, 10); err != nil || string(b) != "0123456789" {
		t.Errorf("at the cap: %q, %v", b, err)
	}
	if _, err := ReadFile(p, 9); !errors.Is(err, ErrTooLarge) {
		t.Errorf("over the cap: %v, want ErrTooLarge", err)
	}
}
