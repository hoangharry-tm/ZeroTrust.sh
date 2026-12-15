//go:build unix

package runfs

import (
	"os"
	"syscall"
)

// openNoFollow opens path read-only without following a final symlink
// (O_NOFOLLOW) and without blocking on a FIFO or device (O_NONBLOCK); the
// caller (Open) still checks with fstat that what it got is a regular file.
func openNoFollow(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0) //nolint:gosec // G304: a fixed name inside the run directory the caller chose
}

// openNoFollowIn is openNoFollow for name inside root.
func openNoFollowIn(root *os.Root, name string) (*os.File, error) {
	return root.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
}
