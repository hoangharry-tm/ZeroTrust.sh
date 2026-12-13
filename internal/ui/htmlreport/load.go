package htmlreport

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/core"
	"github.com/hoangharry-tm/ZeroTrust.sh/internal/report"
	"github.com/hoangharry-tm/ZeroTrust.sh/internal/ui/events"
	"github.com/hoangharry-tm/ZeroTrust.sh/internal/ui/runfs"
)

// Input size caps. A run directory is written by the pipeline, but the
// report must still degrade, not exhaust memory or hang, if a file is huge
// or is not what it should be.
const (
	maxRunJSONBytes = 16 << 20
	maxEventsBytes  = runfs.MaxEventsBytes // events are streamed, not held; more is a noted error
	maxTraceRows    = 5000                 // timeline rows kept in memory and shown
)

// The PoC and proxy.jsonl budgets are shared with the TUI (runfs), so both
// show the same entries, as are the per-file and file-count caps on pocs/
// (runfs.ReadPoCs). They are variables only so a test can shrink them.
var (
	maxPoCTotalBytes int64 = runfs.MaxPoCTotalBytes // every PoC file together
	maxProxyBytes    int64 = runfs.MaxProxyBytes    // all of proxy.jsonl
)

// runFile is the decoded shape of run.json. It mirrors the report package's
// record, with string fields where the engine uses enum types, so an
// unexpected value is shown rather than failing the decode.
type runFile struct {
	RunID            string `json:"run_id"`
	ZeroTrustVersion string `json:"zerotrust_version"`
	Overall          string `json:"overall"`
	Manifest         *struct {
		RunID   string             `json:"run_id"`
		Started time.Time          `json:"started"`
		Ended   time.Time          `json:"ended"`
		Stages  []core.StageResult `json:"stages"`
	} `json:"manifest"`
	Environment struct {
		DockerVersion  string                     `json:"docker_version"`
		ComposeVersion string                     `json:"compose_version"`
		Scanners       map[string]report.ToolInfo `json:"scanners"`
	} `json:"environment"`
	Provider    string            `json:"provider"`
	Model       string            `json:"model"`
	ContextMode string            `json:"context_mode"`
	Settings    report.Settings   `json:"settings"`
	Usage       report.TokenUsage `json:"usage"`
	StopReason  string            `json:"stop_reason"`
	Entry       struct {
		Service string `json:"service"`
		Port    int    `json:"port"`
	} `json:"entry"`
	ReconGaps      []string `json:"recon_gaps"`
	OracleNotes    []string `json:"oracle_notes"`
	AttackGaps     []string `json:"attack_gaps"`
	SafetyChanges  []string `json:"safety_rewrite_changes"`
	CandidateCount int      `json:"candidate_count"`
	ConfirmedCount int      `json:"confirmed_count"`
	Confirmed      []struct {
		ID         string `json:"id"`
		Class      string `json:"class"`
		Title      string `json:"title"`
		Severity   string `json:"severity"`
		CWE        string `json:"cwe"`
		Route      string `json:"route"`
		File       string `json:"file"`
		Line       int    `json:"line"`
		Specialist string `json:"specialist"`
		PoCPath    string `json:"poc_path"`
	} `json:"confirmed"`
	Unconfirmed []report.Unconfirmed `json:"unconfirmed_candidates"`
}

// inputs is everything read from a run directory, plus a note for every
// file that was missing or could not be read in full.
type inputs struct {
	run       runFile
	pocs      map[string]core.Finding // by Finding.ID
	evCount   map[string]int          // by Finding.ID: evidence items in the file, when over the cap
	events    []events.Event          // the first maxTraceRows events, for the timeline
	evTotal   int                     // every event read, kept or not
	ix        eventIndex              // what events.jsonl says about each candidate
	hasEvents bool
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

	b, err := runfs.ReadFile(filepath.Join(runDir, "run.json"), maxRunJSONBytes)
	if err != nil {
		return nil, fmt.Errorf("htmlreport: read run.json: %w", err)
	}
	if err := json.Unmarshal(b, &in.run); err != nil {
		return nil, fmt.Errorf("htmlreport: invalid run.json: %w", err)
	}
	if strings.TrimSpace(in.run.RunID) == "" {
		return nil, errors.New("htmlreport: invalid run.json: no run_id")
	}
	in.dropRepeated()
	in.dropContradicted()

	in.loadPoCs(runDir)
	in.loadEvents(runDir)
	in.loadProxy(runDir)
	return in, nil
}

// dropRepeated keeps only the first entry for an ID run.json's confirmed
// list, or its unconfirmed list, repeats, so the finding is shown once,
// and makes the note the TUI makes for it (runfs.Repeated).
func (in *inputs) dropRepeated() {
	conf, unc := make([]string, 0, len(in.run.Confirmed)), make([]string, 0, len(in.run.Unconfirmed))
	for _, c := range in.run.Confirmed {
		conf = append(conf, c.ID)
	}
	for _, c := range in.run.Unconfirmed {
		unc = append(unc, c.ID)
	}
	rep := runfs.Repeated(conf, unc)
	if len(rep) == 0 {
		return
	}
	seen := map[string]bool{}
	keptC := in.run.Confirmed[:0]
	for _, c := range in.run.Confirmed {
		if !seen[c.ID] {
			seen[c.ID] = true
			keptC = append(keptC, c)
		}
	}
	in.run.Confirmed = keptC
	seen = map[string]bool{}
	keptU := in.run.Unconfirmed[:0]
	for _, c := range in.run.Unconfirmed {
		if !seen[c.ID] {
			seen[c.ID] = true
			keptU = append(keptU, c)
		}
	}
	in.run.Unconfirmed = keptU
	in.notes = append(in.notes, runfs.RepeatNote(rep))
}

// dropContradicted drops from run.json's confirmed list every ID it also
// lists as unconfirmed, so the finding is shown once, as not confirmed
// (its unconfirmed entry), without oracle evidence, and counts as no
// confirmed finding anywhere in the report. The TUI applies the same rule
// (runfs.BothListed) and makes the same note.
func (in *inputs) dropContradicted() {
	conf, unc := make([]string, 0, len(in.run.Confirmed)), make([]string, 0, len(in.run.Unconfirmed))
	for _, c := range in.run.Confirmed {
		conf = append(conf, c.ID)
	}
	for _, c := range in.run.Unconfirmed {
		unc = append(unc, c.ID)
	}
	both := runfs.BothListed(conf, unc)
	if len(both) == 0 {
		return
	}
	drop := make(map[string]bool, len(both))
	for _, id := range both {
		drop[id] = true
	}
	kept := in.run.Confirmed[:0]
	for _, c := range in.run.Confirmed {
		if !drop[c.ID] {
			kept = append(kept, c)
		}
	}
	in.run.Confirmed = kept
	in.notes = append(in.notes, runfs.ContradictionNote(both))
}

func (in *inputs) loadPoCs(runDir string) {
	dir := filepath.Join(runDir, "pocs")
	st, err := os.Lstat(dir)
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			in.notef("pocs/ could not be read: %v", err)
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
			in.notef("pocs/%s is not a valid finding: %v", name, err)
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
		in.notef("pocs/ could not be read: %v", err)
	}
}

// loadEvents streams events.jsonl: every event feeds the candidate index,
// and only the first maxTraceRows are kept for the timeline.
func (in *inputs) loadEvents(runDir string) {
	f, err := runfs.Open(filepath.Join(runDir, "events.jsonl"))
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			in.notef("events.jsonl was skipped: %v", err)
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
			in.notef("events.jsonl was read only up to a problem (%d events kept): %v", in.evTotal, err)
			return
		}
		in.evTotal++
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
