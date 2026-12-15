package tui

import (
	"encoding/json"
	"errors"
	"io/fs"
	"maps"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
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
//
// The caps on run.json, pocs/ and proxy.jsonl are runfs's, shared with
// report.html, so both views read the same files and lines and note what
// they skip alike.
const (
	// maxNotes caps the run-directory notes a frame shows; the rest it
	// shows are counted on one closing note (model.eachNote). maxNoteText
	// caps one note.
	maxNotes    = 100
	maxNoteText = runfs.MaxNoteBytes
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
	// Empty, when set, is why there is no exchange: the request side
	// shows it, faint, and the response side says none is recorded.
	Empty string
	// RespNote, when set, is in fixed words what the evidence is when it is
	// not a response (runfs.NoResponseText): the response side shows it,
	// faint, above RespBody, which is then the oracle's description.
	RespNote string
	// RecordLabel heads RespBody under a RespNote: what the oracle's
	// record is of, by the evidence kind (recordLabelFor). It is set with
	// RespNote.
	RecordLabel string
	// EntryStatus is the status of the proxy.jsonl entry's response, when
	// the exchange is one with a response; the call pane's STATUS says
	// where each status comes from when the tool's differs.
	EntryStatus int
	// Brief is Source for a one-line foot, with what matters most first (a
	// proxy log entry's ID), so a narrow pane cuts the least useful words.
	// Empty means Source.
	Brief string
}

// brief is the exchange's source for a one-line foot.
func (x *exchange) brief() string {
	if x.Brief != "" {
		return x.Brief
	}
	return x.Source
}

// artifacts is what a run directory adds to the events: final verdicts,
// oracle evidence and proxy exchanges. Every string in it is sanitised.
type artifacts struct {
	// notes are the run-directory notes kept, in order: at most maxNotes
	// per hold key, since a frame shows at most maxNotes and a key's notes
	// are held or shown together. keyIdx indexes them by key, so a frame
	// visits only the notes it may show (model.eachNote); notesOver
	// counts, per key, the notes only counted (addNote, loadRunJSON).
	//
	// The bound: maxNotes notes for each key. The keys are the zero key,
	// the merge's, and one per candidate: a pocs file's (runfs caps how
	// many are read), a candidate an event names, and the first maxNotes
	// confirmed IDs with no pocs file (loadRunJSON counts the rest, as
	// run.json's confirmed list may be long).
	notes     []note
	keyIdx    map[noteKey][]int
	notesOver map[noteKey]int
	// grants are run.json's capability grants, as HARDENING notes: their
	// own list (runfs.MaxGrants and one note for the rest), so they never
	// take the place of a run-directory note.
	grants []note
	runID  string
	model  string
	target string
	budget float64
	// manifest and usage are run.json's record of the run's course, for a
	// run directory with no events.jsonl (runState.useManifest).
	manifest *runfs.RunManifest
	usage    *events.Usage
	final    map[string]finalVerdict
	finalOK  bool // run.json was valid: final holds every final verdict
	dirRead  bool // a run directory was read: pocs/ was looked for
	// displayNote is runfs's note on run.json's display fields of the
	// wrong type, made by merge after the orphan note, in every view's
	// order of the shared notes.
	displayNote string
	evidence    map[string]*exchange // candidate ID -> oracle evidence (pocs), confirmed candidates only
	evCount     map[string]int       // candidate ID -> evidence items in its pocs file, when over the cap
	pocKind     map[string]string    // candidate ID -> runfs.PoCOracleKind of its pocs file, when it names one
	pocDetail   map[string]string    // candidate ID -> runfs.ConfirmingDetail of its pocs file, sanitised, when it has one
	pocRoute    map[string][2]string // candidate ID -> runfs.PoCRoute (method, path) of its pocs file, raw (runfs.RawRoute; runfs.CandidateRoute sanitises), when it has one
	// calls holds, for each HTTP tool call of the events loadArtifacts was
	// given, the proxy.jsonl entries logged while it ran with its method
	// and route (callMatch); matched is set once that was done, by plan
	// (callmatch.go).
	calls   map[*toolCall]*callMatch // by the plan's call
	matched bool
	plan    callPlan

	// pocs holds each confirmed finding's evidence until proxy.jsonl has
	// been read, so evidence that cites a proxy log entry by ID
	// (proxy_log_ref) gets that entry's request and response, as in
	// report.html.
	pocs   []pocEvidence
	refs   map[string]*core.ProxyLogEntry // proxy_log_ref -> first entry with that ID
	refsOK bool                           // proxy.jsonl was opened
	// cited is every proxy_log_ref among the first runfs.MaxEvidenceItems
	// evidence items of each finding kept, the entries report.html decodes
	// in full: runfs.ScanProxy counts a corrupt line by it, so both views
	// count the same lines. refs holds only the ones the pane needs.
	cited map[string]bool
}

// pocEvidence is what one pocs/*.json file offers the evidence pane: the
// evidence items up to the first that carries a request or response, among
// the first runfs.MaxEvidenceItems that report.html shows, not the whole
// file.
type pocEvidence struct {
	id, file string
	evidence []core.Evidence
	first    *core.HTTPRequest // the PoC's first request, the last resort
}

type finalVerdict struct {
	// Route is raw (runfs.RawRoute): runfs.CandidateRoute sanitises it,
	// as it does for report.html.
	Verdict, Raw, Class, Title, Route, Agent string
	Notes                                    []string
	// RawClass and RawTitle are a confirmed entry's class and title, raw,
	// cut as candidate's rawClass and rawTitle are (groupCut), for
	// grouping. Never displayed.
	RawClass, RawTitle string
	// RawPoCRoute is the URL runfs.ReadRunJSON took from the entry's PoC
	// for a finding with no route (runfs.RunConfirmed.PoCRoute), raw,
	// for grouping. Never displayed here.
	RawPoCRoute string
}

// loadArtifacts reads run.json, pocs/*.json and proxy.jsonl from dir. It
// never fails: a missing or unreadable file becomes a visible note. evs
// tells it which proxy exchanges matter, so a large proxy log is not held
// in memory whole.
func loadArtifacts(dir string, evs []events.Event) artifacts {
	a := artifacts{final: map[string]finalVerdict{}, evidence: map[string]*exchange{}, evCount: map[string]int{}, pocKind: map[string]string{}, pocDetail: map[string]string{}, pocRoute: map[string][2]string{}, calls: map[*toolCall]*callMatch{}, cited: map[string]bool{}}
	if dir == "" {
		return a
	}
	a.dirRead = true
	pocs := a.pocsDir(dir)
	named := map[string]bool{} // the key of every candidate an event names
	for _, e := range evs {
		if e.CandidateID != "" {
			named[key(e.CandidateID)] = true
		}
	}
	a.loadRunJSON(filepath.Join(dir, "run.json"), pocs, named)
	if pocs != "" {
		a.loadPoCs(pocs)
	}
	a.plan = newCallPlan(evs)
	a.matched = evs != nil
	a.refs = map[string]*core.ProxyLogEntry{}
	for _, p := range a.pocs {
		for _, ev := range p.evidence {
			if ev.ProxyLogRef != "" {
				a.refs[ev.ProxyLogRef] = nil
			}
		}
	}
	a.loadProxy(filepath.Join(dir, "proxy.jsonl"))
	a.resolvePoCs()
	return a
}

// note records a run-directory note on one line: a value in it (a file
// name, a proxy_log_ref) is untrusted and must not start a line of its own.
// Past maxNotes for its hold key it is only counted (addNote).
func (a *artifacts) note(text string) { a.addNote(note{Kind: "display", Text: text}) }

// noteFor is a note that tells of candidate id's verdict or evidence (a
// pocs file is written for confirmed findings only): a replay holds it
// back until that candidate's verdict event (model.held).
func (a *artifacts) noteFor(id, text string) {
	a.addNote(note{Kind: "display", Text: text, holdID: id})
}

// noteHeld is such a note that names no candidate the view knows (run.json's
// own notes, a pocs file that names none): a replay holds it back until
// the merge.
func (a *artifacts) noteHeld(text string) {
	a.addNote(note{Kind: "display", Text: text, holdAll: true})
}

// noteKey is what holds a run-directory note back (model.held): its
// candidate's key, or the merge; the zero key is a note never held.
type noteKey struct {
	id  string
	all bool
}

// note is a note that a key holds back.
func (k noteKey) note() note { return note{holdID: k.id, holdAll: k.all} }

// addNote keeps a note, or only counts it once its hold key has maxNotes:
// a frame shows at most maxNotes notes, and a key's notes are held or
// shown together, so a counted note is shown only after maxNotes others
// and the frame counts it then (model.eachNote). A held note so takes no
// shown note's place, and is not counted while it is held.
func (a *artifacts) addNote(n note) {
	k := noteKey{id: n.holdID, all: n.holdAll}
	if len(a.keyIdx[k]) >= maxNotes {
		a.countNote(k)
		return
	}
	if a.keyIdx == nil {
		a.keyIdx = map[noteKey][]int{}
	}
	a.keyIdx[k] = append(a.keyIdx[k], len(a.notes))
	n.Text = sanitize.LineLimit(n.Text, maxNoteText)
	a.notes = append(a.notes, n)
}

// ownNotes gives a its own copy of the notes and their index: the merge
// adds notes, and a copy of the artifacts (one load shown by two models)
// must not add them to the other's.
func (a *artifacts) ownNotes() {
	a.notes = slices.Clone(a.notes)
	idx := make(map[noteKey][]int, len(a.keyIdx))
	for k, v := range a.keyIdx {
		idx[k] = slices.Clone(v)
	}
	a.keyIdx = idx
	a.notesOver = maps.Clone(a.notesOver)
}

// countNote counts a note under key k without keeping it. It must follow
// maxNotes kept notes that are shown whenever it would be: then a frame
// that would show it has shown maxNotes already, and only counts it.
func (a *artifacts) countNote(k noteKey) {
	if a.notesOver == nil {
		a.notesOver = map[noteKey]int{}
	}
	a.notesOver[k]++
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
		a.note(runfs.ReadNote("pocs/", err))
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

// loadRunJSON reads run.json at path with runfs.ReadRunJSON, the decoder
// and validity rule every view shares, which has already applied the
// shared rules: an ID a list repeats keeps that list's first entry, and an
// ID in both lists is shown once, as not confirmed (the unconfirmed
// entry), with no oracle evidence, no cap line and no missing-evidence
// note. pocs is the evidence directory as pocsDir returned it; "" skips
// the per-candidate evidence check. named holds the key of every
// candidate an event names.
func (a *artifacts) loadRunJSON(path, pocs string, named map[string]bool) {
	j, err := runfs.ReadRunJSON(path)
	var bad *runfs.InvalidRunJSON
	switch {
	case errors.Is(err, fs.ErrNotExist):
		a.note("run.json not found: verdicts come from events only")
		return
	case errors.As(err, &bad):
		a.note("run.json unusable: " + bad.Reason + "; verdicts come from events only")
		return
	case err != nil:
		a.note(runfs.ReadNote("run.json", err))
		return
	}
	r := &j.File
	a.finalOK = true
	a.runID, a.model, a.target, a.budget = runfs.RunIDText(r.RunID), cell(r.Model), cell(runfs.SettingsPath(r.Settings.TargetDir)), r.Settings.BudgetUSD
	a.manifest = r.Manifest
	a.usage = &events.Usage{
		PromptTokens: r.Usage.PromptTokens, OutputTokens: r.Usage.OutputTokens,
		LLMCalls: int64(r.Usage.LLMCalls), USD: r.Usage.USD, BudgetUSD: r.Settings.BudgetUSD,
	}
	for _, n := range j.Notes {
		a.noteHeld(n)
	}
	// Every capability grant that relaxed a service's default hardening is
	// shown, up to runfs.MaxGrants, as report.html and a plain replay show
	// it.
	grants, more := runfs.CapGrants(r.CapabilityOptIns)
	for _, g := range grants {
		a.grants = append(a.grants, note{Kind: "hardening", Text: g.Text})
	}
	if more > 0 {
		a.grants = append(a.grants, note{Kind: "hardening", Text: runfs.MoreGrantsNote(more)})
	}
	a.displayNote = j.DisplayNote()
	for _, c := range r.Confirmed {
		a.final[key(c.ID)] = finalVerdict{Verdict: verdictConfirmed, Class: cell(c.Class), Title: cell(c.Title), Route: runfs.RawRoute(c.Route), Agent: word(c.Specialist), RawClass: groupCut(c.Class), RawTitle: groupCut(c.Title), RawPoCRoute: c.PoCRoute}
	}
	for _, c := range r.Unconfirmed {
		// Classified on the raw value. An entry in the unconfirmed list can
		// never show as confirmed.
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
	// A pocs file that is there but not a regular file is noted when pocs/
	// is read, as report.html notes it.
	checked := map[string]bool{}
	kept := 0 // missing-evidence notes kept
	for _, c := range r.Confirmed {
		id := c.ID
		if pocs == "" || checked[id] || a.final[key(id)].Verdict != verdictConfirmed || id == "" || strings.ContainsAny(id, `/\.`) {
			continue
		}
		checked[id] = true
		// A permission error here is pocs/'s own (it cannot be searched),
		// which loadPoCs notes once, rather than once per candidate as
		// "missing". Anything else (not there, a name too long to exist)
		// is this file's.
		if _, err := os.Lstat(filepath.Join(pocs, id+".json")); err != nil && !errors.Is(err, fs.ErrPermission) {
			// The untrusted ID goes last, so the note's cap cuts it, not
			// the words that say what is wrong.
			//
			// A replay shows such a note at its candidate's verdict event
			// or at the merge. Past maxNotes of them, one for an ID no
			// event names has no verdict event: it is held until the
			// merge, which shows the maxNotes before it first, so it is
			// only ever counted, and is counted under the merge's key.
			if kept < maxNotes || named[key(id)] {
				a.noteFor(key(id), "no oracle evidence for a confirmed candidate: pocs/"+id+".json is missing")
				kept++
			} else {
				a.countNote(noteKey{all: true})
			}
		}
	}
}

// loadPoCs reads pocs/*.json through runfs.ReadPoCs, as report.html does:
// in name order, within the shared caps, and keeping the first file for a
// finding ID that several files repeat.
func (a *artifacts) loadPoCs(dir string) {
	seen := map[string]string{} // finding ID -> the file kept for it
	err := runfs.ReadPoCs(dir, maxPoCTotalBytes, func(name string, b []byte) {
		file := cell(name)
		var f core.Finding
		if err := json.Unmarshal(b, &f); err != nil {
			a.noteHeld("pocs/" + file + " corrupt: " + runfs.ErrText(err))
			return
		}
		if f.ID == "" {
			a.noteHeld("pocs/" + file + " has no finding id")
			return
		}
		// Repeats are found on the full ID, as report.html finds them; key
		// keeps IDs that share a long prefix apart.
		if kept, dup := seen[f.ID]; dup {
			a.noteFor(key(f.ID), "pocs/"+file+" repeats finding id "+cell(f.ID)+"; the first file, "+kept+", was kept")
			return
		}
		seen[f.ID] = file
		ev := f.Confirmation.Evidence
		if k := runfs.PoCOracleKind(ev); k != "" {
			a.pocKind[key(f.ID)] = cell(k)
		}
		if d := runfs.ConfirmingDetail(ev, ""); d != "" {
			a.pocDetail[key(f.ID)] = body(d)
		}
		if m, p := runfs.PoCRoute(f); p != "" {
			a.pocRoute[key(f.ID)] = [2]string{runfs.RawRoute(m), runfs.RawRoute(p)}
		}
		if n := len(ev); n > runfs.MaxEvidenceItems {
			a.noteFor(key(f.ID), runfs.EvidenceNote(name, n))
			a.evCount[key(f.ID)] = n
			ev = ev[:runfs.MaxEvidenceItems]
		}
		for _, e := range ev {
			if e.ProxyLogRef != "" {
				a.cited[e.ProxyLogRef] = true
			}
		}
		a.pocs = append(a.pocs, newPoCEvidence(key(f.ID), file, f))
	}, a.noteHeld)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		a.note(runfs.ReadNote("pocs/", err))
	}
}

// newPoCEvidence keeps what the pane can show of one finding, copied out so
// the decoded file is not held.
func newPoCEvidence(id, file string, f core.Finding) pocEvidence {
	ev := f.Confirmation.Evidence
	n := 0
	for n < len(ev) && n < runfs.MaxEvidenceItems {
		n++
		if ev[n-1].Request != nil || ev[n-1].Response != nil {
			break
		}
	}
	p := pocEvidence{id: id, file: file, evidence: append([]core.Evidence(nil), ev[:n]...)}
	if len(f.PoC.Requests) > 0 {
		r := f.PoC.Requests[0]
		p.first = &r
	}
	return p
}

// resolvePoCs turns each finding's evidence into the exchange the evidence
// pane shows, once proxy.jsonl has been read. loadPoCs kept one file per
// finding ID.
//
// As in report.html, which shows a pocs file only inside a finding that
// run.json confirms, a file for a candidate whose final verdict is not
// confirmed (finalAllows) gives the pane nothing, no evidence-item count
// and no proxy_log_ref note; the pane then shows what it shows for any
// candidate without oracle evidence. Its lines still count among the cited
// ones (loadPoCs), as report.html cites every pocs file it keeps. Without a
// decoded run.json every file is kept here, and the pane checks the
// candidate's verdict from the events instead (pocsShown).
func (a *artifacts) resolvePoCs() {
	for _, p := range a.pocs {
		if !a.finalAllows(p.id) {
			delete(a.evCount, p.id)
			continue
		}
		if x := a.pocExchange(p); x != nil {
			a.evidence[p.id] = x
		}
	}
	a.pocs, a.refs, a.cited = nil, nil, nil
}

// pocExchange picks the oracle's own evidence: of the first
// runfs.MaxEvidenceItems items, the same ones report.html shows, the first
// with a request or response, where a part the item leaves out comes from
// the proxy log entry it cites (proxy_log_ref), as report.html fills it in.
// Without such an item it falls back to the PoC's first request. A cited
// entry proxy.jsonl lacks is counted on one note per file.
func (a *artifacts) pocExchange(p pocEvidence) *exchange {
	file := "pocs/" + cell(p.file)
	missing, firstMissing := 0, ""
	defer func() {
		if missing > 0 {
			a.refNote(p.id, file, missing, firstMissing)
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
		default:
			if t := runfs.NoResponseText(ev.Kind); t != "" {
				// One field, as DETAIL is: a line break shows as ␤.
				x.RespNote, x.RespBody = t, sanitize.Line(body(ev.Description))
				x.RecordLabel = recordLabelFor(ev.Kind)
			}
		}
		// What came from proxy.jsonl leads: a narrow pane cuts the end.
		switch {
		case fromReq && fromResp:
			x.Source = "request and response from proxy.jsonl " + cell(pe.ID) + " · oracle evidence, " + file
			x.Brief = cell(pe.ID) + " · request and response from proxy.jsonl"
		case fromResp:
			x.Source = "response from proxy.jsonl " + cell(pe.ID) + " · oracle evidence, " + file
			x.Brief = cell(pe.ID) + " · response from proxy.jsonl"
		case fromReq:
			x.Source = "request from proxy.jsonl " + cell(pe.ID) + " · oracle evidence, " + file
			x.Brief = cell(pe.ID) + " · request from proxy.jsonl"
		default:
			x.Source = "oracle evidence, " + file
			x.Brief = file
		}
		return x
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
func (a *artifacts) refNote(id, file string, n int, first string) {
	ref := cell(first)
	switch {
	case n == 1 && a.refsOK:
		a.noteFor(id, file+": proxy_log_ref "+ref+" was not found in proxy.jsonl")
	case n == 1:
		a.noteFor(id, file+": proxy_log_ref "+ref+" cites proxy.jsonl, which was not read")
	case a.refsOK:
		a.noteFor(id, file+": "+strconv.Itoa(n)+" proxy_log_refs were not found in proxy.jsonl (the first: "+ref+")")
	default:
		a.noteFor(id, file+": "+strconv.Itoa(n)+" proxy_log_refs cite proxy.jsonl, which was not read (the first: "+ref+")")
	}
}

// loadProxy reads proxy.jsonl through runfs.ScanProxy, as report.html
// does, so both skip and count the same lines. A cited entry fills the
// proxy_log_ref its evidence needs; every entry, cited or not, may be the
// one exchange of a tool call (matchEntry). An uncited line that does not
// decode as a whole entry is not used for that, and not counted:
// report.html never decodes it either.
func (a *artifacts) loadProxy(path string) {
	f, err := runfs.Open(path)
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			a.note(runfs.ProxyOpenNote(err))
		}
		return
	}
	defer func() { _ = f.Close() }()
	a.refsOK = true
	runfs.ScanProxy(f, maxProxyBytes, func(id string) bool { return a.cited[id] },
		func(e *core.ProxyLogEntry) {
			if _, needed := a.refs[e.ID]; needed {
				a.refs[e.ID] = e
			}
			a.matchEntry(e)
		},
		func(line []byte) {
			var e core.ProxyLogEntry
			if json.Unmarshal(line, &e) == nil {
				a.matchEntry(&e)
			}
		}, a.note)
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

// formatRequest is a request's head and body for a pane. The method is
// within runfs.MaxMethodBytes (runfs.MethodField), as report.html shows
// it, so a long one cannot push the URL out of the head.
func formatRequest(r core.HTTPRequest) (head, bodyText string) {
	var b strings.Builder
	b.WriteString(runfs.MethodField(r.Method))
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
//
// When run.json decoded, it is canonical: a candidate it does not list is
// dropped from the state whatever verdict its events gave it, as report.html
// lists only run.json's candidates, and those events.jsonl submitted are
// named on report.html's note (runfs.OrphanNote), added to a. A live run
// shows the events' verdicts while it runs and merges once run.json is
// written after the run ends. A replay has run.json from its first frame
// (useFinal, called by setArts before the first event): it folds the
// events in at their recorded pace, and a candidate's verdict appears when
// its first verdict event does, but as run.json's verdict, or as pending
// for a candidate run.json does not list; it never shows CONFIRMED for an
// ID run.json does not confirm, nor a pocs file run.json does not confirm
// (pocsShown). The merge, when the last event is in, adds what run.json
// lists that no event mentioned and drops the unlisted, so the final state
// is report.html's. merge may run more than once: a second run finds
// nothing to drop and makes no second note.
func (s *runState) merge(a *artifacts) {
	if a.finalOK {
		s.final = a.final
		var orphans []string
		kept := s.cands[:0]
		for _, c := range s.cands {
			if _, ok := a.final[c.ID]; ok {
				kept = append(kept, c)
				continue
			}
			if c.submitted {
				orphans = append(orphans, c.rawID)
			}
			delete(s.candByID, c.ID)
		}
		clear(s.cands[len(kept):])
		s.cands = kept
		if len(orphans) > 0 {
			a.note(runfs.OrphanNote(orphans))
		}
		if a.displayNote != "" {
			a.note(a.displayNote)
			a.displayNote = "" // made once, however often merge runs
		}
	}
	ids := make([]string, 0, len(a.final))
	for id := range a.final {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		f := a.final[id]
		c := s.candidateForKey(id) // a.final is keyed already
		c.Final, c.FinalRaw, c.Notes = f.Verdict, f.Raw, f.Notes
		if c.Class == "" {
			c.Class = f.Class
		}
		if c.Title == "" {
			c.Title = f.Title
		}
		c.finalRoute = f.Route
		if c.Agent == "" {
			c.Agent = f.Agent
		}
	}
	if s.runID == "" {
		s.runID = a.runID
	}
	for _, c := range s.cands {
		c.settled = true
	}
	s.settled = true
}

// finalAllows is the run.json half of the rule for using a candidate's
// pocs file, shared by resolvePoCs and pocsShown: with run.json decoded,
// only a candidate it confirms (an ID it also lists as unconfirmed is not:
// loadRunJSON); without it, any candidate, and the events decide.
func (a *artifacts) finalAllows(id string) bool {
	return !a.finalOK || a.final[id].Verdict == verdictConfirmed
}

// pocsShown reports whether the evidence pane may use c's pocs file (its
// oracle evidence and evidence-item count, DETAIL and the route taken from
// its PoC request), as report.html shows a pocs file only inside a finding
// run.json confirms. Never while c is awaiting its verdict: in a replay
// the file is the confirm stage's, which the replay has not reached. Then,
// with run.json decoded, run.json must confirm c (the verdict shown is
// run.json's too, useFinal), so a candidate only the events confirm never
// shows the file.
// Without it (missing, corrupt, or not yet written by a live run) c's
// verdict from the events must be confirmed. report.html has no such
// fallback: it is not written without a valid run.json.
func (a *artifacts) pocsShown(c *candidate) bool {
	if c.awaiting() {
		return false
	}
	if a.finalOK {
		return a.finalAllows(c.ID)
	}
	return c.verdictOf() == verdictConfirmed
}

// exchangeFor is a candidate's request and response: its oracle evidence,
// which only a confirmed candidate has (pocs/), as report.html shows
// exchanges only inside a confirmed finding. Nothing else in a run
// directory links a candidate to an exchange: a proxy.jsonl entry names no
// candidate, and the agent's last tool call on the candidate's route need
// not be its PoC, so neither is matched by route; a misattributed exchange
// would be worse than none. Without evidence the pane says why, in words
// (noExchange), never with a bare dash.
func exchangeFor(c *candidate, a artifacts) *exchange {
	if c.awaiting() {
		return &exchange{Empty: awaitingText, Source: "none · no verdict yet", Brief: "no verdict yet"}
	}
	if a.pocsShown(c) {
		if x := a.evidence[c.ID]; x != nil {
			return x
		}
		if !a.dirRead {
			return &exchange{Empty: noRunDirText, Source: "none · no run directory read", Brief: "no exchange · no run directory read"}
		}
		return &exchange{Empty: noEvidenceText, Source: "none · pocs/ gave no exchange for this finding; see the notes",
			Brief: "no exchange · see the notes"}
	}
	return &exchange{Empty: runfs.NoExchangeText, Source: "none · pocs/ is written for confirmed findings only",
		Brief: "no exchange recorded"}
}

// awaitingText fills the request side of the pane for a candidate whose
// verdict has not arrived: no oracle has reported on it yet.
const awaitingText = "No verdict yet: no oracle has reported on this candidate. A confirmed finding's PoC and oracle exchange are shown once its verdict arrives."

// noEvidenceText fills the request side of the pane for a candidate that
// may show its pocs file but has no exchange from it: the file is missing,
// unreadable or records no request or response, which the notes name.
const noEvidenceText = "No request or response can be shown: this confirmed finding's pocs file is missing, could not be read or records neither. The notes say which."

// noRunDirText fills it for a confirmed candidate when no run directory
// has been read: an events-only replay, or a live run before its report.
const noRunDirText = "No request or response is shown: a confirmed finding's exchange comes from its pocs file in the run directory, which this view has not read."
