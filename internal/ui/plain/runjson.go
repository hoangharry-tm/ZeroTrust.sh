package plain

import (
	"encoding/json"
	"fmt"
	"path/filepath"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/ui/runfs"
)

// maxRunJSON caps the run.json a replay reads, as the TUI caps it.
const maxRunJSON = 32 << 20

// maxNote caps one run-directory note, as the TUI caps it; a note is one
// sanitised line.
const maxNote = 2 << 10

// RunJSON is what a decoded run.json decides for a replay: the verdict of
// every candidate it lists, with the rules the TUI and report.html apply
// (runfs.Repeated keeps each list's first entry; runfs.BothListed shows an
// ID in both lists as not confirmed), and the notes those rules make.
type RunJSON struct {
	verdicts  map[string]listed // raw candidate ID -> its run.json entry
	confirmed int               // IDs run.json confirms, after the rules
	notes     []string          // raw; sanitised when written
}

// listed is one run.json entry: the confirmed list's, or the raw verdict
// of the unconfirmed list's, which never shows as CONFIRMED.
type listed struct {
	confirmed bool
	raw       string
}

// LoadRunJSON reads runDir/run.json through runfs (no symlink, no FIFO,
// capped). It returns the error of a missing, unreadable or undecodable
// file; the caller then replays the events' own verdicts and says so.
func LoadRunJSON(runDir string) (*RunJSON, error) {
	b, err := runfs.ReadFile(filepath.Join(runDir, "run.json"), maxRunJSON)
	if err != nil {
		return nil, err
	}
	var r struct {
		Confirmed []struct {
			ID string `json:"id"`
		} `json:"confirmed"`
		Unconfirmed []struct {
			ID      string `json:"id"`
			Verdict string `json:"verdict"`
		} `json:"unconfirmed_candidates"`
	}
	if err := json.Unmarshal(b, &r); err != nil {
		return nil, fmt.Errorf("corrupt: %w", err)
	}
	conf, unc := make([]string, 0, len(r.Confirmed)), make([]string, 0, len(r.Unconfirmed))
	for _, c := range r.Confirmed {
		conf = append(conf, c.ID)
	}
	for _, c := range r.Unconfirmed {
		unc = append(unc, c.ID)
	}
	j := &RunJSON{verdicts: map[string]listed{}}
	if rep := runfs.Repeated(conf, unc); len(rep) > 0 {
		j.notes = append(j.notes, runfs.RepeatNote(rep))
	}
	if both := runfs.BothListed(conf, unc); len(both) > 0 {
		j.notes = append(j.notes, runfs.ContradictionNote(both))
	}
	for _, id := range conf { // a confirmed entry carries nothing else, so a repeat is the same
		j.verdicts[id] = listed{confirmed: true}
	}
	seen := map[string]bool{}
	for _, c := range r.Unconfirmed {
		if seen[c.ID] {
			continue
		}
		seen[c.ID] = true
		j.verdicts[c.ID] = listed{raw: c.Verdict} // replaces a confirmed entry: BothListed
	}
	for _, v := range j.verdicts {
		if v.confirmed {
			j.confirmed++
		}
	}
	return j, nil
}

// lookup is id's run.json entry; ok is false when run.json does not list
// it, or when there is no run.json (j is nil).
func (j *RunJSON) lookup(id string) (listed, bool) {
	if j == nil {
		return listed{}, false
	}
	v, ok := j.verdicts[id]
	return v, ok
}
