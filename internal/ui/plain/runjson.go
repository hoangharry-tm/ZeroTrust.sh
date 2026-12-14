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
	// kinds is runfs.PoCOracleKind of each pocs file, by finding ID: the
	// confirming oracle every view prefers (runfs.ConfirmingOracle).
	kinds map[string]string
}

// LoadRunJSON reads runDir/run.json with runfs.ReadRunJSON, the decoder and
// validity rule every view shares. It returns the error of a missing,
// unreadable or invalid file (*runfs.InvalidRunJSON); the caller then
// replays the events' own verdicts and says so.
//
// It also reads runDir/pocs, as the other views do, for the oracle each
// confirmed finding's file names. plain shows no evidence, so a pocs file
// it cannot use only leaves that oracle to the verdict event; the notes
// about it are report.html's and the TUI's.
func LoadRunJSON(runDir string) (*RunJSON, error) {
	j, err := runfs.ReadRunJSON(filepath.Join(runDir, "run.json"))
	if err != nil {
		return nil, err
	}
	kinds, _ := runfs.ReadPoCKinds(filepath.Join(runDir, "pocs"), runfs.MaxPoCTotalBytes, func(string) {})
	return &RunJSON{j: j, kinds: kinds}, nil
}

// oracle is the confirming oracle for id (runfs.ConfirmingOracle), by
// run.json's decision, with ev its verdict event or nil.
func (j *RunJSON) oracle(id string, ev *runfs.VerdictEvent) string {
	l, ok := j.lookup(id)
	o, _ := runfs.ConfirmingOracle(ok && l.Confirmed, j.kinds[id], ev)
	return o
}

// lookup is id's run.json entry; ok is false when run.json does not list
// it, or when there is no run.json (j is nil).
func (j *RunJSON) lookup(id string) (runfs.Listing, bool) {
	if j == nil {
		return runfs.Listing{}, false
	}
	return j.j.Lookup(id)
}
