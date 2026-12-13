//go:build !unix

package htmlreport

import (
	"fmt"
	"os"
)

// openNoFollow refuses anything that is not a regular file before opening
// it. Without O_NOFOLLOW this leaves a small window between the check and
// the open; the caller re-checks the opened file with fstat.
func openNoFollow(path string) (*os.File, error) {
	st, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("%w (%s)", errNotRegular, st.Mode().Type())
	}
	return os.Open(path) //nolint:gosec // G304: a fixed name inside the run directory the caller chose
}
