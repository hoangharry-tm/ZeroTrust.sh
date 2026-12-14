package runfs

import (
	"errors"
	"io/fs"
	"os"
	"strings"
)

// ErrText is an error as every view's notes show it: its text with the
// path of each file-system error in it dropped, keeping the operating
// system's cause ("permission denied", "is a directory"). The note itself
// names the file, relative to the run directory ("run.json",
// "pocs/<file>"), so the absolute path of the machine the view ran on, or
// of whoever generated report.html, never reaches a note.
func ErrText(err error) string {
	if err == nil {
		return ""
	}
	s := err.Error()
	for e := err; e != nil; e = errors.Unwrap(e) {
		var cause error
		switch pe := e.(type) {
		case *fs.PathError:
			cause = pe.Err
		case *os.LinkError:
			cause = pe.Err
		default:
			continue
		}
		s = strings.Replace(s, e.Error(), cause.Error(), 1)
	}
	return s
}

// ReadNote is every view's note for a run-directory file or folder that
// could not be read: name as the run directory has it ("run.json",
// "pocs/", "pocs/<file>"), then the cause (ErrText).
func ReadNote(name string, err error) string {
	return name + " could not be read: " + ErrText(err)
}
