package htmlreport

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/core"
	"github.com/hoangharry-tm/ZeroTrust.sh/internal/report"
	"github.com/hoangharry-tm/ZeroTrust.sh/internal/ui/events"
)

// Input size caps. A run directory is written by the pipeline, but the
// report must still degrade, not exhaust memory, if a file is huge.
const (
	maxRunJSONBytes = 16 << 20
	maxPoCBytes     = 32 << 20
	maxPoCFiles     = 1000
	maxEventsBytes  = 256 << 20
	maxTraceRows    = 5000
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
	events    []events.Event
	hasEvents bool
	proxy     map[string]core.ProxyLogEntry // only the entries evidence refers to
	hasProxy  bool
	notes     []string
}

func (in *inputs) notef(format string, args ...any) {
	in.notes = append(in.notes, fmt.Sprintf(format, args...))
}

// readCapped reads a regular file of at most limit bytes.
func readCapped(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path) //nolint:gosec // G304: path is a fixed name inside the run directory the caller chose
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("not a regular file")
	}
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, fmt.Errorf("larger than %d bytes", limit)
	}
	return b, nil
}

// load reads runDir. Only a missing or invalid run.json is an error; every
// other problem becomes a note that the report shows.
func load(runDir string) (*inputs, error) {
	in := &inputs{pocs: map[string]core.Finding{}, proxy: map[string]core.ProxyLogEntry{}}

	b, err := readCapped(filepath.Join(runDir, "run.json"), maxRunJSONBytes)
	if err != nil {
		return nil, fmt.Errorf("htmlreport: read run.json: %w", err)
	}
	if err := json.Unmarshal(b, &in.run); err != nil {
		return nil, fmt.Errorf("htmlreport: invalid run.json: %w", err)
	}
	if strings.TrimSpace(in.run.RunID) == "" {
		return nil, errors.New("htmlreport: invalid run.json: no run_id")
	}

	in.loadPoCs(runDir)
	in.loadEvents(runDir)
	in.loadProxy(runDir)
	return in, nil
}

func (in *inputs) loadPoCs(runDir string) {
	dir := filepath.Join(runDir, "pocs")
	ents, err := os.ReadDir(dir)
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			in.notef("pocs/ could not be read: %v", err)
		} else if len(in.run.Confirmed) > 0 {
			in.notef("pocs/ not present; confirmed findings are shown without their PoC and evidence")
		}
		return
	}
	names := make([]string, 0, len(ents))
	for _, e := range ents {
		if e.Type().IsRegular() && strings.HasSuffix(e.Name(), ".json") {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)
	if len(names) > maxPoCFiles {
		in.notef("pocs/ holds %d files; only the first %d were read", len(names), maxPoCFiles)
		names = names[:maxPoCFiles]
	}
	for _, name := range names {
		b, err := readCapped(filepath.Join(dir, name), maxPoCBytes)
		if err != nil {
			in.notef("pocs/%s could not be read: %v", name, err)
			continue
		}
		var f core.Finding
		if err := json.Unmarshal(b, &f); err != nil {
			in.notef("pocs/%s is not a valid finding: %v", name, err)
			continue
		}
		if f.ID == "" {
			in.notef("pocs/%s has no finding id", name)
			continue
		}
		if _, dup := in.pocs[f.ID]; dup {
			in.notef("pocs/%s repeats finding id %s; the first file was kept", name, f.ID)
			continue
		}
		in.pocs[f.ID] = f
	}
}

func (in *inputs) loadEvents(runDir string) {
	f, err := os.Open(filepath.Join(runDir, "events.jsonl")) //nolint:gosec // G304: fixed name inside the run directory
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			in.notef("events.jsonl could not be read: %v", err)
		}
		return
	}
	defer func() { _ = f.Close() }()
	in.hasEvents = true
	evs, err := events.ReadJSONL(io.LimitReader(f, maxEventsBytes))
	in.events = evs
	if err != nil {
		in.notef("events.jsonl was read only up to a problem (%d events kept): %v", len(evs), err)
	}
}

// loadProxy streams proxy.jsonl and keeps only the entries that some
// evidence item refers to, so a large log costs no more memory than the
// report shows.
func (in *inputs) loadProxy(runDir string) {
	want := map[string]bool{}
	for _, f := range in.pocs {
		for _, e := range f.Confirmation.Evidence {
			if e.ProxyLogRef != "" {
				want[e.ProxyLogRef] = true
			}
		}
	}
	f, err := os.Open(filepath.Join(runDir, "proxy.jsonl")) //nolint:gosec // G304: fixed name inside the run directory
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			in.notef("proxy.jsonl could not be read: %v", err)
		} else if len(want) > 0 {
			in.notef("proxy.jsonl not present; evidence that cites a proxy log entry is shown without it")
		}
		return
	}
	defer func() { _ = f.Close() }()
	in.hasProxy = true
	dec := json.NewDecoder(f)
	n := 0
	for {
		var e core.ProxyLogEntry
		err := dec.Decode(&e)
		if errors.Is(err, io.EOF) {
			return
		}
		if err != nil {
			in.notef("proxy.jsonl stopped decoding after %d entries: %v", n, err)
			return
		}
		n++
		if want[e.ID] {
			if _, seen := in.proxy[e.ID]; !seen {
				in.proxy[e.ID] = e
			}
		}
	}
}
