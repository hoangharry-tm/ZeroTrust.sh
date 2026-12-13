package tui

import (
	"bufio"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/core"
	"github.com/hoangharry-tm/ZeroTrust.sh/internal/ui/events"
	"github.com/hoangharry-tm/ZeroTrust.sh/internal/ui/runfs"
	"github.com/hoangharry-tm/ZeroTrust.sh/internal/ui/sanitize"
)

// Read caps for run-directory files. They are data from a finished run, but
// a run directory can be copied from anywhere, so nothing is read unbounded,
// and every file is opened through runfs: a symlink is not followed and a
// FIFO is refused without blocking. A file over its cap is a visible note.
const (
	maxRunJSON   = 32 << 20
	maxPoCFile   = 8 << 20
	maxProxyLine = 16 << 20
	maxPoCFiles  = 4096

	// maxPoCLookups caps the evidence items of one PoC file that are looked
	// at for its pane: the pane shows one exchange, so only the items up to
	// the first one that carries a request or response matter.
	maxPoCLookups = 64

	// maxNotes caps the run-directory notes kept; the rest are counted on
	// one closing note. maxNoteText caps one note.
	maxNotes    = 100
	maxNoteText = 2 << 10
)

// The PoC and proxy.jsonl budgets are shared with report.html (runfs), so
// both show the same entries. They are variables only so a test can shrink
// them.
var (
	maxPoCTotalBytes int64 = runfs.MaxPoCTotalBytes
	maxProxyBytes    int64 = runfs.MaxProxyBytes
)

// exchange is one request/response pair, already sanitised for display.
// Head lines are the request or status line plus headers; Body follows a
// blank line.
type exchange struct {
	ReqHead, ReqBody   string
	RespHead, RespBody string
	Source             string // where the exchange came from, one line
}

// artifacts is what a run directory adds to the events: final verdicts,
// oracle evidence and proxy exchanges. Every string in it is sanitised.
type artifacts struct {
	notes     []note
	notesOver int // notes past maxNotes, counted on the last note
	runID     string
	model     string
	target    string
	budget    float64
	final     map[string]finalVerdict
	evidence  map[string]*exchange // candidate ID -> oracle evidence (pocs)
	proxy     map[string]*exchange // "METHOD /path?query" -> last proxy exchange

	// pocs holds each confirmed finding's evidence until proxy.jsonl has
	// been read, so evidence that cites a proxy log entry by ID
	// (proxy_log_ref) gets that entry's request and response, as in
	// report.html.
	pocs   []pocEvidence
	refs   map[string]*core.ProxyLogEntry // proxy_log_ref -> first entry with that ID
	refsOK bool                           // proxy.jsonl was opened
}

// pocEvidence is what one pocs/*.json file offers the evidence pane: the
// evidence items up to the first that carries a request or response (at
// most maxPoCLookups), not the whole file.
type pocEvidence struct {
	id, file string
	evidence []core.Evidence
	more     bool              // items past maxPoCLookups were not looked at
	first    *core.HTTPRequest // the PoC's first request, the last resort
}

type finalVerdict struct {
	Verdict, Raw, Class, Title, Route, Agent string
	Notes                                    []string
}

// runJSON is the subset of run.json the TUI reads.
type runJSON struct {
	RunID    string `json:"run_id"`
	Model    string `json:"model"`
	Settings struct {
		TargetDir string  `json:"target_dir"`
		BudgetUSD float64 `json:"budget_usd"`
	} `json:"settings"`
	Confirmed []struct {
		ID         string `json:"id"`
		Class      string `json:"class"`
		Title      string `json:"title"`
		Route      string `json:"route"`
		Specialist string `json:"specialist"`
	} `json:"confirmed"`
	Unconfirmed []struct {
		ID      string   `json:"id"`
		Class   string   `json:"class"`
		Title   string   `json:"title"`
		Verdict string   `json:"verdict"`
		Notes   []string `json:"notes"`
	} `json:"unconfirmed_candidates"`
}

// loadArtifacts reads run.json, pocs/*.json and proxy.jsonl from dir. It
// never fails: a missing or unreadable file becomes a visible note. evs
// tells it which proxy exchanges matter, so a large proxy log is not held
// in memory whole.
func loadArtifacts(dir string, evs []events.Event) artifacts {
	a := artifacts{final: map[string]finalVerdict{}, evidence: map[string]*exchange{}, proxy: map[string]*exchange{}}
	if dir == "" {
		return a
	}
	pocs := a.pocsDir(dir)
	a.loadRunJSON(filepath.Join(dir, "run.json"), pocs)
	if pocs != "" {
		a.loadPoCs(pocs)
	}
	want := map[string]bool{}
	for _, e := range evs {
		if e.Route != "" {
			want[routeKey(e.Method, e.Route)] = true
		}
	}
	a.refs = map[string]*core.ProxyLogEntry{}
	for _, p := range a.pocs {
		for _, ev := range p.evidence {
			if ev.ProxyLogRef != "" {
				a.refs[ev.ProxyLogRef] = nil
			}
		}
	}
	a.loadProxy(filepath.Join(dir, "proxy.jsonl"), want)
	a.resolvePoCs()
	if a.notesOver > 0 {
		a.notes = append(a.notes, note{Kind: "display", Text: "+" + strconv.Itoa(a.notesOver) + " more run-directory notes not shown"})
	}
	return a
}

// note records a run-directory note on one line: a value in it (a file
// name, a proxy_log_ref) is untrusted and must not start a line of its own.
// Past maxNotes it is only counted.
func (a *artifacts) note(text string) {
	if len(a.notes) >= maxNotes {
		a.notesOver++
		return
	}
	a.notes = append(a.notes, note{Kind: "display", Text: sanitize.LineLimit(text, maxNoteText)})
}

// pocsDir returns dir/pocs if it may be looked into: a real directory, or
// absent (a lookup inside it then fails harmlessly). A symlink is not
// followed out of the run directory, and anything else that is not a
// directory is refused; either returns "" with a note.
func (a *artifacts) pocsDir(dir string) string {
	p := filepath.Join(dir, "pocs")
	st, err := os.Lstat(p)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return p
	case err != nil:
		a.note("pocs/ unreadable: " + err.Error())
		return ""
	case !st.IsDir():
		what := runfs.DescribeType(st.Mode())
		if st.Mode().IsRegular() {
			what = "a file, not a directory"
		}
		a.note("pocs/ is " + what + ": no oracle evidence was read")
		return ""
	}
	return p
}

// loadRunJSON reads run.json at path. pocs is the evidence directory as
// pocsDir returned it; "" skips the per-candidate evidence check.
func (a *artifacts) loadRunJSON(path, pocs string) {
	b, err := runfs.ReadFile(path, maxRunJSON)
	if errors.Is(err, fs.ErrNotExist) {
		a.note("run.json not found: verdicts come from events only")
		return
	}
	if err != nil {
		a.note("run.json unreadable: " + err.Error())
		return
	}
	var r runJSON
	if err := json.Unmarshal(b, &r); err != nil {
		a.note("run.json corrupt: " + err.Error() + "; verdicts come from events only")
		return
	}
	a.runID, a.model, a.target, a.budget = cell(r.RunID), cell(r.Model), cell(r.Settings.TargetDir), r.Settings.BudgetUSD
	for _, c := range r.Confirmed {
		a.final[key(c.ID)] = finalVerdict{Verdict: verdictConfirmed, Class: cell(c.Class), Title: cell(c.Title), Route: cell(c.Route), Agent: word(c.Specialist)}
	}
	for _, c := range r.Unconfirmed {
		// Classified on the raw value. An entry in the unconfirmed list can
		// never show as confirmed, and a missing verdict is not a refutation.
		f := finalVerdict{Verdict: classifyVerdict(c.Verdict), Class: cell(c.Class), Title: cell(c.Title)}
		if f.Verdict == verdictConfirmed {
			f.Verdict = verdictUnknown
		}
		if f.Verdict == verdictUnknown {
			f.Raw = rawVerdict(c.Verdict)
		}
		for _, n := range c.Notes {
			f.Notes = append(f.Notes, body(n))
		}
		a.final[key(c.ID)] = f
	}
	for id, f := range a.final {
		if pocs != "" && f.Verdict == verdictConfirmed && id != "" && !strings.ContainsAny(id, `/\.`) {
			if st, err := os.Lstat(filepath.Join(pocs, id+".json")); err != nil || !st.Mode().IsRegular() {
				a.note("pocs/" + id + ".json missing or not a regular file: no oracle evidence for this confirmed candidate")
			}
		}
	}
}

// loadPoCs reads pocs/*.json in name order, as report.html does: within the
// shared byte budget, and keeping the first file for a finding ID that
// several files repeat.
func (a *artifacts) loadPoCs(dir string) {
	ents, err := os.ReadDir(dir)
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			a.note("pocs/ unreadable: " + err.Error())
		}
		return
	}
	var names []string
	for _, de := range ents {
		if de.Type().IsRegular() && strings.HasSuffix(de.Name(), ".json") {
			names = append(names, de.Name()) // skip directories and symlinks
		}
	}
	if len(names) > maxPoCFiles {
		a.note("pocs/: more than " + strconv.Itoa(maxPoCFiles) + " files; the rest were not read")
		names = names[:maxPoCFiles]
	}
	seen := map[string]string{} // finding ID -> the file kept for it
	var total int64
	for i, name := range names {
		file := cell(name)
		if total >= maxPoCTotalBytes {
			a.note("pocs/: the " + strconv.FormatInt(maxPoCTotalBytes>>20, 10) + " MiB budget for PoC files was used up; " +
				strconv.Itoa(len(names)-i) + " file(s) from " + file + " on were not read")
			return
		}
		b, err := runfs.ReadFile(filepath.Join(dir, name), min(maxPoCFile, maxPoCTotalBytes-total))
		if err != nil {
			a.note("pocs/" + file + " unreadable: " + err.Error())
			continue
		}
		total += int64(len(b))
		var f core.Finding
		if err := json.Unmarshal(b, &f); err != nil {
			a.note("pocs/" + file + " corrupt: " + err.Error())
			continue
		}
		id := key(f.ID)
		if id == "" {
			a.note("pocs/" + file + " has no finding id")
			continue
		}
		if kept, dup := seen[id]; dup {
			a.note("pocs/" + file + " repeats finding id " + cell(f.ID) + "; the first file, " + kept + ", was kept")
			continue
		}
		seen[id] = file
		a.pocs = append(a.pocs, newPoCEvidence(id, file, f))
	}
}

// newPoCEvidence keeps what the pane can show of one finding, copied out so
// the decoded file is not held.
func newPoCEvidence(id, file string, f core.Finding) pocEvidence {
	ev := f.Confirmation.Evidence
	n := 0
	for n < len(ev) && n < maxPoCLookups {
		n++
		if ev[n-1].Request != nil || ev[n-1].Response != nil {
			break
		}
	}
	p := pocEvidence{id: id, file: file, evidence: append([]core.Evidence(nil), ev[:n]...)}
	p.more = n < len(ev) && p.evidence[n-1].Request == nil && p.evidence[n-1].Response == nil
	if len(f.PoC.Requests) > 0 {
		r := f.PoC.Requests[0]
		p.first = &r
	}
	return p
}

// resolvePoCs turns each finding's evidence into the exchange the evidence
// pane shows, once proxy.jsonl has been read. loadPoCs kept one file per
// finding ID.
func (a *artifacts) resolvePoCs() {
	for _, p := range a.pocs {
		if x := a.pocExchange(p); x != nil {
			a.evidence[p.id] = x
		}
	}
	a.pocs, a.refs = nil, nil
}

// pocExchange picks the oracle's own evidence, in order: the first item
// with a request or response, where a part the item leaves out comes from
// the proxy log entry it cites (proxy_log_ref), as report.html shows it.
// Without such an item it falls back to the PoC's first request. A cited
// entry proxy.jsonl lacks is counted on one note per file.
func (a *artifacts) pocExchange(p pocEvidence) *exchange {
	file := "pocs/" + cell(p.file)
	missing, firstMissing := 0, ""
	defer func() {
		if missing > 0 {
			a.refNote(file, missing, firstMissing)
		}
	}()
	for _, ev := range p.evidence {
		req, resp := ev.Request, ev.Response
		noResp := false
		var fromReq, fromResp bool
		var pe *core.ProxyLogEntry
		if ev.ProxyLogRef != "" {
			if pe = a.refs[ev.ProxyLogRef]; pe != nil {
				if req == nil {
					req, fromReq = &pe.Request, true
				}
				if resp == nil {
					resp, fromResp = pe.Response, true
					noResp = resp == nil
				}
			} else {
				if missing == 0 {
					firstMissing = ev.ProxyLogRef
				}
				missing++
			}
		}
		if req == nil && resp == nil {
			continue
		}
		x := &exchange{}
		if req != nil {
			x.ReqHead, x.ReqBody = formatRequest(*req)
		}
		switch {
		case resp != nil:
			x.RespHead, x.RespBody = formatResponse(*resp)
		case noResp:
			x.RespHead = "(no response recorded)"
		}
		// What came from proxy.jsonl leads: a narrow pane cuts the end.
		switch {
		case fromReq && fromResp:
			x.Source = "request and response from proxy.jsonl " + cell(pe.ID) + " · oracle evidence, " + file
		case fromResp:
			x.Source = "response from proxy.jsonl " + cell(pe.ID) + " · oracle evidence, " + file
		case fromReq:
			x.Source = "request from proxy.jsonl " + cell(pe.ID) + " · oracle evidence, " + file
		default:
			x.Source = "oracle evidence, " + file
		}
		return x
	}
	if p.more {
		a.note(file + ": only its first " + strconv.Itoa(maxPoCLookups) + " evidence items were looked at, and none carries a request or response")
	}
	if p.first != nil {
		x := &exchange{Source: "PoC request 1, agent-written · " + file}
		x.ReqHead, x.ReqBody = formatRequest(*p.first)
		return x
	}
	return nil
}

// refNote is one file's note for the proxy_log_refs its shown evidence
// cites that proxy.jsonl did not supply.
func (a *artifacts) refNote(file string, n int, first string) {
	ref := cell(first)
	switch {
	case n == 1 && a.refsOK:
		a.note(file + ": proxy_log_ref " + ref + " was not found in proxy.jsonl")
	case n == 1:
		a.note(file + ": proxy_log_ref " + ref + " cites proxy.jsonl, which was not read")
	case a.refsOK:
		a.note(file + ": " + strconv.Itoa(n) + " proxy_log_refs were not found in proxy.jsonl (the first: " + ref + ")")
	default:
		a.note(file + ": " + strconv.Itoa(n) + " proxy_log_refs cite proxy.jsonl, which was not read (the first: " + ref + ")")
	}
}

func (a *artifacts) loadProxy(path string, want map[string]bool) {
	f, err := runfs.Open(path)
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			a.note("proxy.jsonl unreadable: " + err.Error())
		}
		return
	}
	defer func() { _ = f.Close() }()
	a.refsOK = true
	r := bufio.NewReaderSize(runfs.LimitReader(f, maxProxyBytes), 64<<10)
	bad, long := 0, 0
	for {
		line, complete, err := readProxyLine(r)
		if errors.Is(err, runfs.ErrTooLarge) {
			a.note("proxy.jsonl is larger than its " + strconv.FormatInt(maxProxyBytes>>20, 10) + " MiB read cap; entries past the cap were not read")
			break
		}
		if err != nil && !errors.Is(err, io.EOF) {
			a.note("proxy.jsonl read error: " + err.Error())
			break
		}
		if len(line) > 0 {
			switch {
			case !complete:
				long++
			default:
				var e core.ProxyLogEntry
				if json.Unmarshal(line, &e) != nil {
					bad++
					continue
				}
				if pe, cited := a.refs[e.ID]; cited && pe == nil {
					a.refs[e.ID] = &e
				}
				k := routeKey(e.Request.Method, requestURI(e.Request.URL))
				if want[k] {
					x := &exchange{Source: "proxy.jsonl " + cell(e.ID) + " · the last exchange on this route"}
					x.ReqHead, x.ReqBody = formatRequest(e.Request)
					if e.Response != nil {
						x.RespHead, x.RespBody = formatResponse(*e.Response)
					} else {
						x.RespHead = "(no response recorded)"
					}
					a.proxy[k] = x
				}
			}
		}
		if err != nil {
			break
		}
	}
	if bad > 0 {
		a.note("proxy.jsonl: " + strconv.Itoa(bad) + " line(s) corrupt and skipped")
	}
	if long > 0 {
		a.note("proxy.jsonl: " + strconv.Itoa(long) + " line(s) over the size cap skipped")
	}
}

// readProxyLine reads one line, keeping at most maxProxyLine bytes. complete
// is false when the line was longer than that.
func readProxyLine(r *bufio.Reader) (line []byte, complete bool, err error) {
	complete = true
	for {
		chunk, isPrefix, e := r.ReadLine()
		if len(line)+len(chunk) > maxProxyLine {
			complete = false
		} else {
			line = append(line, chunk...)
		}
		if e != nil {
			return line, complete, e
		}
		if !isPrefix {
			return line, complete, nil
		}
	}
}

// requestURI is the path and query of a raw URL, or the raw value if it does
// not parse.
func requestURI(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || (u.Path == "" && u.RawQuery == "") {
		return raw
	}
	return u.RequestURI()
}

func routeKey(method, route string) string {
	return strings.ToUpper(strings.TrimSpace(method)) + " " + requestURI(strings.TrimSpace(route))
}

func formatRequest(r core.HTTPRequest) (head, bodyText string) {
	var b strings.Builder
	b.WriteString(r.Method)
	b.WriteByte(' ')
	b.WriteString(requestURI(r.URL))
	hasHost := false
	for k := range r.Headers {
		if strings.EqualFold(k, "Host") {
			hasHost = true
		}
	}
	if u, err := url.Parse(r.URL); err == nil && u.Host != "" && !hasHost {
		b.WriteString("\nHost: " + u.Host)
	}
	writeHeaders(&b, r.Headers)
	return body(b.String()), body(string(r.Body))
}

func formatResponse(r core.HTTPResponse) (head, bodyText string) {
	var b strings.Builder
	b.WriteString("HTTP " + strconv.Itoa(r.Status))
	if t := http.StatusText(r.Status); t != "" {
		b.WriteString(" " + t)
	}
	writeHeaders(&b, r.Headers)
	return body(b.String()), body(string(r.Body))
}

func writeHeaders(b *strings.Builder, h map[string][]string) {
	keys := make([]string, 0, len(h))
	for k := range h {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		b.WriteString("\n" + k + ": " + strings.Join(h[k], ", "))
	}
}

// merge applies the run directory's final verdicts to the state. Candidates
// that run.json lists but no event mentioned are added, so a replay of a
// truncated events.jsonl still shows every candidate.
func (s *runState) merge(a artifacts) {
	ids := make([]string, 0, len(a.final))
	for id := range a.final {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		f := a.final[id]
		c := s.candidateFor(id)
		c.Final, c.FinalRaw, c.Notes = f.Verdict, f.Raw, f.Notes
		if c.Class == "" {
			c.Class = f.Class
		}
		if c.Title == "" {
			c.Title = f.Title
		}
		if c.Route == "" {
			c.Route = f.Route
		}
		if c.Agent == "" {
			c.Agent = f.Agent
		}
	}
	if s.runID == "" {
		s.runID = a.runID
	}
}

// exchangeFor finds the best request/response for a candidate: the oracle's
// evidence, then the proxy log, then what the events carried.
func exchangeFor(c *candidate, a artifacts) *exchange {
	if x := a.evidence[c.ID]; x != nil {
		return x
	}
	if c.Route != "" {
		if x := a.proxy[routeKey(c.Method, c.Route)]; x != nil {
			return x
		}
	}
	if c.Call != nil {
		return callExchange(c.Call, a)
	}
	if c.Route != "" {
		return &exchange{ReqHead: strings.TrimSpace(c.Method + " " + c.Route), Source: "events.jsonl · the route only"}
	}
	return nil
}

// callExchange is a tool call's request and response: the proxy log's copy
// when there is one, else the event fields.
func callExchange(k *toolCall, a artifacts) *exchange {
	if k.Route != "" {
		if x := a.proxy[routeKey(k.Method, k.Route)]; x != nil {
			return x
		}
	}
	x := &exchange{Source: "events.jsonl · the agent's tool call", ReqBody: k.Args, RespBody: k.Result}
	if k.Route != "" {
		x.ReqHead = strings.TrimSpace(k.Method + " " + k.Route)
	} else {
		x.ReqHead = k.Tool
	}
	switch {
	case k.Status > 0:
		x.RespHead = "HTTP " + strconv.Itoa(k.Status)
		if t := http.StatusText(k.Status); t != "" {
			x.RespHead += " " + t
		}
	case !k.Done:
		x.RespHead = "(waiting for the tool)"
	case k.Route != "":
		x.RespHead = "(no HTTP status)"
	}
	return x
}
