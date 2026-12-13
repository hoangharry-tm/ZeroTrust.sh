package htmlreport

import (
	"bufio"
	"bytes"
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
// report must still degrade, not exhaust memory or hang, if a file is huge
// or is not what it should be.
const (
	maxRunJSONBytes  = 16 << 20
	maxPoCBytes      = 16 << 20 // one pocs/*.json file
	maxPoCTotalBytes = 64 << 20 // every PoC file together
	maxPoCFiles      = 1000
	maxEventsBytes   = 256 << 20 // read time bound; events are streamed, not held
	maxTraceRows     = 5000      // timeline rows kept in memory and shown
	maxProxyLine     = 16 << 20  // one proxy.jsonl line (two 4 MiB bodies, base64)
)

var errNotRegular = errors.New("not a regular file")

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

// describeType names a non-regular file mode for a note.
func describeType(m fs.FileMode) string {
	switch {
	case m&fs.ModeSymlink != 0:
		return "a symlink (not followed)"
	case m.IsDir():
		return "a directory"
	case m&fs.ModeNamedPipe != 0:
		return "a FIFO"
	case m&fs.ModeSocket != 0:
		return "a socket"
	case m&fs.ModeDevice != 0:
		return "a device"
	}
	return "not a regular file"
}

// openRegular opens path only if it is a regular file in its own right: a
// symlink is not followed (it could point outside the run directory) and a
// FIFO or device is refused without blocking on it.
func openRegular(path string) (*os.File, error) {
	st, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: it is %s", errNotRegular, describeType(st.Mode()))
	}
	f, err := openNoFollow(path)
	if err != nil {
		return nil, err
	}
	if fst, err := f.Stat(); err != nil || !fst.Mode().IsRegular() {
		_ = f.Close()
		if err == nil {
			err = fmt.Errorf("%w: it is %s", errNotRegular, describeType(fst.Mode()))
		}
		return nil, err
	}
	return f, nil
}

// readCapped reads a regular file of at most limit bytes.
func readCapped(path string, limit int64) ([]byte, error) {
	f, err := openRegular(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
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
	in := &inputs{pocs: map[string]core.Finding{}, proxy: map[string]core.ProxyLogEntry{}, ix: newEventIndex()}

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
		in.notef("pocs/ was skipped: it is %s, not a directory", describeType(st.Mode()))
		return
	}
	ents, err := os.ReadDir(dir)
	if err != nil {
		in.notef("pocs/ could not be read: %v", err)
		return
	}
	names := make([]string, 0, len(ents))
	for _, e := range ents {
		if !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		if !e.Type().IsRegular() {
			in.notef("pocs/%s was skipped: it is %s", e.Name(), describeType(e.Type()))
			continue
		}
		names = append(names, e.Name())
	}
	sort.Strings(names)
	if len(names) > maxPoCFiles {
		in.notef("pocs/ holds %d files; only the first %d were read", len(names), maxPoCFiles)
		names = names[:maxPoCFiles]
	}
	var total int64
	for i, name := range names {
		if total >= maxPoCTotalBytes {
			in.notef("pocs/: the %d MiB budget for PoC files was used up; %d file(s) from %s on were not read",
				maxPoCTotalBytes>>20, len(names)-i, name)
			break
		}
		limit := min(int64(maxPoCBytes), maxPoCTotalBytes-total)
		b, err := readCapped(filepath.Join(dir, name), limit)
		if err != nil {
			in.notef("pocs/%s could not be read: %v", name, err)
			continue
		}
		total += int64(len(b))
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

// loadEvents streams events.jsonl: every event feeds the candidate index,
// and only the first maxTraceRows are kept for the timeline.
func (in *inputs) loadEvents(runDir string) {
	f, err := openRegular(filepath.Join(runDir, "events.jsonl"))
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			in.notef("events.jsonl was skipped: %v", err)
		}
		return
	}
	defer func() { _ = f.Close() }()
	in.hasEvents = true
	r := events.NewReader(io.LimitReader(f, maxEventsBytes))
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

// readLine returns the next line of br without its line ending. A line
// longer than limit is consumed and reported as too long, never buffered.
func readLine(br *bufio.Reader, limit int) (line []byte, tooLong bool, err error) {
	for {
		chunk, err := br.ReadSlice('\n')
		if !tooLong {
			if len(line)+len(chunk) > limit+2 {
				tooLong, line = true, nil
			} else {
				line = append(line, chunk...)
			}
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		if err != nil && (len(line) > 0 || tooLong) && errors.Is(err, io.EOF) {
			err = nil // a last line without a newline
		}
		return bytes.TrimRight(line, "\r\n"), tooLong, err
	}
}

// loadProxy streams proxy.jsonl line by line and keeps only the entries that
// some evidence item refers to, so a large log costs no more memory than the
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
	f, err := openRegular(filepath.Join(runDir, "proxy.jsonl"))
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			in.notef("proxy.jsonl was skipped: %v", err)
		} else if len(want) > 0 {
			in.notef("proxy.jsonl not present; evidence that cites a proxy log entry is shown without it")
		}
		return
	}
	defer func() { _ = f.Close() }()
	in.hasProxy = true
	br := bufio.NewReaderSize(f, 64<<10)
	var bad, long int
	for {
		line, tooLong, err := readLine(br, maxProxyLine)
		if err != nil && !errors.Is(err, io.EOF) {
			in.notef("proxy.jsonl could not be read to the end: %v", err)
			break
		}
		switch {
		case tooLong:
			long++
		case len(bytes.TrimSpace(line)) > 0:
			var head struct {
				ID string `json:"id"`
			}
			if json.Unmarshal(line, &head) != nil {
				bad++
				break
			}
			if !want[head.ID] {
				break
			}
			if _, seen := in.proxy[head.ID]; seen {
				break
			}
			var e core.ProxyLogEntry
			if json.Unmarshal(line, &e) != nil {
				bad++
				break
			}
			in.proxy[e.ID] = e
		}
		if err != nil {
			break
		}
	}
	if bad > 0 {
		in.notef("proxy.jsonl: %d line(s) could not be decoded and were skipped", bad)
	}
	if long > 0 {
		in.notef("proxy.jsonl: %d line(s) longer than %d MiB were skipped", long, maxProxyLine>>20)
	}
}
