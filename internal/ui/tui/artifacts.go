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
)

// Read caps for run-directory files. They are data from a finished run, but
// a run directory can be copied from anywhere, so nothing is read unbounded,
// and every file is opened through runfs: a symlink is not followed and a
// FIFO is refused without blocking. A file over its cap is a visible note.
const (
	maxRunJSON    = 32 << 20
	maxPoCFile    = 8 << 20
	maxProxyLine  = 16 << 20
	maxProxyTotal = 256 << 20
	maxPoCFiles   = 4096
)

// exchange is one request/response pair, already sanitised for display.
// Head lines are the request or status line plus headers; Body follows a
// blank line.
type exchange struct {
	ReqHead, ReqBody   string
	RespHead, RespBody string
	Source             string // pocs | proxy | events
}

// artifacts is what a run directory adds to the events: final verdicts,
// oracle evidence and proxy exchanges. Every string in it is sanitised.
type artifacts struct {
	notes    []note
	runID    string
	model    string
	target   string
	budget   float64
	final    map[string]finalVerdict
	evidence map[string]*exchange // candidate ID -> oracle evidence (pocs)
	proxy    map[string]*exchange // "METHOD /path?query" -> last proxy exchange

	// pocs holds each confirmed finding's evidence until proxy.jsonl has
	// been read, so evidence that cites a proxy log entry by ID
	// (proxy_log_ref) gets that entry's request and response, as in
	// report.html.
	pocs   []pocEvidence
	refs   map[string]*core.ProxyLogEntry // proxy_log_ref -> first entry with that ID
	refsOK bool                           // proxy.jsonl was opened
}

// pocEvidence is what one pocs/*.json file offers the evidence pane.
type pocEvidence struct {
	id, file string
	evidence []core.Evidence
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
	return a
}

func (a *artifacts) note(text string) {
	a.notes = append(a.notes, note{Kind: "display", Text: body(text)})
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

func (a *artifacts) loadPoCs(dir string) {
	ents, err := os.ReadDir(dir)
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			a.note("pocs/ unreadable: " + err.Error())
		}
		return
	}
	n := 0
	for _, de := range ents {
		if !de.Type().IsRegular() || !strings.HasSuffix(de.Name(), ".json") {
			continue // skip directories and symlinks
		}
		if n++; n > maxPoCFiles {
			a.note("pocs/: more than " + strconv.Itoa(maxPoCFiles) + " files; the rest were not read")
			return
		}
		b, err := runfs.ReadFile(filepath.Join(dir, de.Name()), maxPoCFile)
		if err != nil {
			a.note("pocs/" + de.Name() + " unreadable: " + err.Error())
			continue
		}
		var f core.Finding
		if err := json.Unmarshal(b, &f); err != nil {
			a.note("pocs/" + de.Name() + " corrupt: " + err.Error())
			continue
		}
		p := pocEvidence{id: key(f.ID), file: de.Name(), evidence: f.Confirmation.Evidence}
		if len(f.PoC.Requests) > 0 {
			p.first = &f.PoC.Requests[0]
		}
		a.pocs = append(a.pocs, p)
	}
}

// resolvePoCs turns each finding's evidence into the exchange the evidence
// pane shows, once proxy.jsonl has been read.
func (a *artifacts) resolvePoCs() {
	for _, p := range a.pocs {
		if x := a.pocExchange(p); x != nil {
			a.evidence[p.id] = x
		}
	}
	a.pocs = nil
}

// pocExchange picks the oracle's own evidence, in order: the first item
// with a request or response, where a part the item leaves out comes from
// the proxy log entry it cites (proxy_log_ref), as report.html shows it.
// Without such an item it falls back to the PoC's first request.
func (a *artifacts) pocExchange(p pocEvidence) *exchange {
	for _, ev := range p.evidence {
		req, resp := ev.Request, ev.Response
		noResp := false
		if ev.ProxyLogRef != "" {
			switch pe := a.refs[ev.ProxyLogRef]; {
			case pe != nil:
				if req == nil {
					req = &pe.Request
				}
				if resp == nil {
					resp = pe.Response
					noResp = resp == nil
				}
			case a.refsOK:
				a.note("pocs/" + p.file + ": proxy_log_ref " + ev.ProxyLogRef + " was not found in proxy.jsonl")
			default:
				a.note("pocs/" + p.file + ": proxy_log_ref " + ev.ProxyLogRef + " cites proxy.jsonl, which was not read")
			}
		}
		if req == nil && resp == nil {
			continue
		}
		x := &exchange{Source: "pocs"}
		if req != nil {
			x.ReqHead, x.ReqBody = formatRequest(*req)
		}
		switch {
		case resp != nil:
			x.RespHead, x.RespBody = formatResponse(*resp)
		case noResp:
			x.RespHead = "(no response recorded)"
		}
		return x
	}
	if p.first != nil {
		x := &exchange{Source: "pocs"}
		x.ReqHead, x.ReqBody = formatRequest(*p.first)
		return x
	}
	return nil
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
	r := bufio.NewReaderSize(runfs.LimitReader(f, maxProxyTotal), 64<<10)
	bad, long := 0, 0
	for {
		line, complete, err := readProxyLine(r)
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
					x := &exchange{Source: "proxy"}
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
			if !errors.Is(err, io.EOF) {
				a.note("proxy.jsonl read error: " + err.Error())
			}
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
		return &exchange{ReqHead: strings.TrimSpace(c.Method + " " + c.Route), Source: "events"}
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
	x := &exchange{Source: "events", ReqBody: k.Args, RespBody: k.Result}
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
