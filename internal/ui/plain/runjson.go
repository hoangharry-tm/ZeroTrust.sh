package plain

import (
	"path/filepath"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/ui/runfs"
)

// RunJSON is what a valid run.json decides for a replay: the verdict of
// every candidate it lists, after the rules the TUI and report.html apply
// (runfs.DecodeRunJSON), and the notes those rules make.
type RunJSON struct {
	j *runfs.RunJSON
}

// LoadRunJSON reads runDir/run.json with runfs.ReadRunJSON, the decoder and
// validity rule every view shares. It returns the error of a missing,
// unreadable or invalid file (*runfs.InvalidRunJSON); the caller then
// replays the events' own verdicts and says so.
func LoadRunJSON(runDir string) (*RunJSON, error) {
	j, err := runfs.ReadRunJSON(filepath.Join(runDir, "run.json"))
	if err != nil {
		return nil, err
	}
	return &RunJSON{j: j}, nil
}

// lookup is id's run.json entry; ok is false when run.json does not list
// it, or when there is no run.json (j is nil).
func (j *RunJSON) lookup(id string) (runfs.Listing, bool) {
	if j == nil {
		return runfs.Listing{}, false
	}
	return j.j.Lookup(id)
}
