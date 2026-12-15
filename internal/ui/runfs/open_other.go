//go:build !unix

package runfs

import (
	"fmt"
	"os"
)

// openNoFollow refuses anything that is not a regular file before opening
// it. Without O_NOFOLLOW this leaves a small window between the check and
// the open; Open re-checks the opened file with fstat.
func openNoFollow(path string) (*os.File, error) {
	st, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: it is %s", ErrNotRegular, DescribeType(st.Mode()))
	}
	return os.Open(path) //nolint:gosec // G304: a fixed name inside the run directory the caller chose
}

// openNoFollowIn is openNoFollow for name inside root; the caller has
// checked with Lstat that it is a regular file and checks the opened file.
func openNoFollowIn(root *os.Root, name string) (*os.File, error) {
	return root.Open(name)
}
