package htmlreport

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/core"
	"github.com/hoangharry-tm/ZeroTrust.sh/internal/ui/events"
	"github.com/hoangharry-tm/ZeroTrust.sh/internal/ui/runfs"
)

// Input size caps. A run directory is written by the pipeline, but the
// report must still degrade, not exhaust memory or hang, if a file is huge
// or is not what it should be.
const (
	maxEventsBytes = runfs.MaxEventsBytes // events are streamed, not held; more is a noted error
	maxTraceRows   = 5000                 // timeline rows kept in memory and shown
)

// The PoC and proxy.jsonl budgets are shared with the TUI (runfs), so both
// show the same entries, as are the per-file and file-count caps on pocs/
// (runfs.ReadPoCs). They are variables only so a test can shrink them.
var (
	maxPoCTotalBytes int64 = runfs.MaxPoCTotalBytes // every PoC file together
	maxProxyBytes    int64 = runfs.MaxProxyBytes    // all of proxy.jsonl
)

// inputs is everything read from a run directory, plus a note for every
// file that was missing or could not be read in full.
type inputs struct {
	run       runfs.RunFile           // final.File: run.json after the shared rules
	final     *runfs.RunJSON          // run.json as every view decodes it
	pocs      map[string]core.Finding // by Finding.ID
	evCount   map[string]int          // by Finding.ID: evidence items in the file, when over the cap
	events    []events.Event          // the first maxTraceRows events, for the timeline
	evTotal   int                     // every event read, kept or not
	ix        eventIndex              // what events.jsonl says about each candidate
	hasEvents bool
	unknown   int                           // events of a kind the contract does not define
	proxy     map[string]core.ProxyLogEntry // only the entries evidence refers to
	hasProxy  bool
	notes     []string
}

func (in *inputs) notef(format string, args ...any) {
	in.notes = append(in.notes, fmt.Sprintf(format, args...))
}

// load reads runDir. Only a missing or invalid run.json is an error; every
// other problem becomes a note that the report shows.
func load(runDir string) (*inputs, error) {
	in := &inputs{pocs: map[string]core.Finding{}, evCount: map[string]int{}, proxy: map[string]core.ProxyLogEntry{}, ix: newEventIndex()}

	// run.json is decoded and checked by the rule every view shares
	// (runfs.DecodeRunJSON), which also keeps each list's first entry for
	// an ID it repeats and shows an ID in both lists once, as not
	// confirmed, with the shared notes for both. Without a valid run.json
	// there is no report: it would have no canonical verdicts.
	j, err := runfs.ReadRunJSON(filepath.Join(runDir, "run.json"))
	var bad *runfs.InvalidRunJSON
	switch {
	case errors.As(err, &bad):
		return nil, fmt.Errorf("htmlreport: invalid run.json: %w", err)
	case err != nil:
		return nil, fmt.Errorf("htmlreport: read run.json: %w", err)
	}
	in.final, in.run = j, j.File
	in.notes = append(in.notes, j.Notes...)

	in.loadPoCs(runDir)
	in.loadEvents(runDir)
	in.loadProxy(runDir)
	return in, nil
}

func (in *inputs) loadPoCs(runDir string) {
	dir := filepath.Join(runDir, "pocs")
	st, err := os.Lstat(dir)
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			in.notes = append(in.notes, runfs.ReadNote("pocs/", err))
		} else if len(in.run.Confirmed) > 0 {
			in.notef("pocs/ not present; confirmed findings are shown without their PoC and evidence")
		}
		return
	}
	if !st.IsDir() {
		in.notef("pocs/ was skipped: it is %s, not a directory", runfs.DescribeType(st.Mode()))
		return
	}
	err = runfs.ReadPoCs(dir, maxPoCTotalBytes, func(name string, b []byte) {
		var f core.Finding
		if err := json.Unmarshal(b, &f); err != nil {
			in.notef("pocs/%s is not a valid finding: %s", name, runfs.ErrText(err))
			return
		}
		if f.ID == "" {
			in.notef("pocs/%s has no finding id", name)
			return
		}
		if _, dup := in.pocs[f.ID]; dup {
			in.notef("pocs/%s repeats finding id %s; the first file was kept", name, f.ID)
			return
		}
		if n := len(f.Confirmation.Evidence); n > runfs.MaxEvidenceItems {
			in.notes = append(in.notes, runfs.EvidenceNote(name, n))
			in.evCount[f.ID] = n
			f.Confirmation.Evidence = append([]core.Evidence(nil), f.Confirmation.Evidence[:runfs.MaxEvidenceItems]...)
		}
		in.pocs[f.ID] = f
	}, func(n string) { in.notes = append(in.notes, n) })
	if err != nil {
		in.notes = append(in.notes, runfs.ReadNote("pocs/", err))
	}
}

// loadEvents streams events.jsonl: every event feeds the candidate index,
// and only the first maxTraceRows are kept for the timeline.
func (in *inputs) loadEvents(runDir string) {
	f, err := runfs.Open(filepath.Join(runDir, "events.jsonl"))
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			in.notef("events.jsonl was skipped: %s", runfs.ErrText(err))
		}
		return
	}
	defer func() { _ = f.Close() }()
	in.hasEvents = true
	r := events.NewReader(runfs.LimitReader(f, maxEventsBytes))
	for {
		e, err := r.Next()
		if errors.Is(err, io.EOF) {
			return
		}
		if err != nil {
			in.notef("events.jsonl was read only up to a problem (%d events kept): %s", in.evTotal, runfs.ErrText(err))
			return
		}
		in.evTotal++
		if !events.KnownKind(e.Kind) {
			in.unknown++
		}
		in.ix.add(e)
		if len(in.events) < maxTraceRows {
			in.events = append(in.events, e)
		}
	}
}

// loadProxy streams proxy.jsonl through runfs.ScanProxy, as the TUI does,
// and keeps only the first entry for each ID that some evidence item refers
// to, so a large log costs no more memory than the report shows.
func (in *inputs) loadProxy(runDir string) {
	want := map[string]bool{}
	for _, f := range in.pocs {
		for _, e := range f.Confirmation.Evidence {
			if e.ProxyLogRef != "" {
				want[e.ProxyLogRef] = true
			}
		}
	}
	f, err := runfs.Open(filepath.Join(runDir, "proxy.jsonl"))
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			in.notes = append(in.notes, runfs.ProxyOpenNote(err))
		} else if len(want) > 0 {
			in.notef("proxy.jsonl not present; evidence that cites a proxy log entry is shown without it")
		}
		return
	}
	defer func() { _ = f.Close() }()
	in.hasProxy = true
	runfs.ScanProxy(f, maxProxyBytes, func(id string) bool { return want[id] },
		func(e *core.ProxyLogEntry) { in.proxy[e.ID] = *e }, nil,
		func(n string) { in.notes = append(in.notes, n) })
}
