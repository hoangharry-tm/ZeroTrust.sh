// Package runfs opens the files of a run directory for the application
// layer. A run directory is written by the pipeline, but it can be copied
// from anywhere, so a reader must not follow a symlink out of it, block on a
// FIFO or device planted in it, or read a file without bound.
//
// Every run-directory read in the UI layer and the CLI goes through Open,
// ReadFile or LimitReader.
package runfs

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
)

// MaxEventsBytes caps how much of events.jsonl any reader consumes. A file
// larger than this is refused loudly (ErrTooLarge), never silently cut.
const MaxEventsBytes = 256 << 20

// MaxProxyBytes caps how much of proxy.jsonl the TUI and report.html read.
// Both stop at the same byte, so an entry past the cap is missing from both,
// and each says so in a visible note.
const MaxProxyBytes = 256 << 20

// MaxPoCTotalBytes is the budget for every pocs/*.json file together, shared
// by the TUI and report.html. Files are read in name order; once the budget
// is used up the rest are not read, with a visible note.
const MaxPoCTotalBytes = 64 << 20

// ErrNotRegular reports a path that is a symlink, directory, FIFO, socket or
// device rather than a regular file.
var ErrNotRegular = errors.New("not a regular file")

// ErrTooLarge reports a file larger than its read cap.
var ErrTooLarge = errors.New("file exceeds its size cap")

// DescribeType names a non-regular file mode for a message.
func DescribeType(m fs.FileMode) string {
	switch {
	case m&fs.ModeSymlink != 0:
		return "a symlink (not followed)"
	case m.IsDir():
		return "a directory"
	case m&fs.ModeNamedPipe != 0:
		return "a FIFO"
	case m&fs.ModeSocket != 0:
		return "a socket"
	case m&fs.ModeDevice != 0:
		return "a device"
	}
	return "not a regular file"
}

// Open opens path only if it is a regular file in its own right: a symlink
// is not followed (it could point outside the run directory) and a FIFO or
// device is refused without blocking on it. A refusal wraps ErrNotRegular.
func Open(path string) (*os.File, error) {
	st, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: it is %s", ErrNotRegular, DescribeType(st.Mode()))
	}
	f, err := openNoFollow(path)
	if err != nil {
		return nil, err
	}
	if fst, err := f.Stat(); err != nil || !fst.Mode().IsRegular() {
		_ = f.Close()
		if err == nil {
			err = fmt.Errorf("%w: it is %s", ErrNotRegular, DescribeType(fst.Mode()))
		}
		return nil, err
	}
	return f, nil
}

// ReadFile reads a regular file (see Open) of at most limit bytes. A larger
// file is an error wrapping ErrTooLarge.
func ReadFile(path string, limit int64) ([]byte, error) {
	f, err := Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	return io.ReadAll(LimitReader(f, limit))
}

// LimitReader reads r up to limit bytes. Unlike io.LimitReader it does not
// end quietly at the cap: if r holds more than limit bytes, the read that
// crosses the cap returns an error wrapping ErrTooLarge, so a caller cannot
// mistake a cut-off file for a complete one.
func LimitReader(r io.Reader, limit int64) io.Reader {
	return &capReader{r: r, left: limit, limit: limit}
}

type capReader struct {
	r           io.Reader
	left, limit int64 // left < 0 once the cap was crossed
}

func (c *capReader) Read(p []byte) (int, error) {
	if c.left < 0 {
		return 0, c.err()
	}
	if int64(len(p)) > c.left+1 {
		p = p[:c.left+1] // one byte past the cap shows whether there is more
	}
	n, err := c.r.Read(p)
	if int64(n) > c.left {
		n, c.left = int(c.left), -1
		return n, c.err()
	}
	c.left -= int64(n)
	return n, err
}

func (c *capReader) err() error {
	return fmt.Errorf("%w: larger than %d bytes", ErrTooLarge, c.limit)
}
