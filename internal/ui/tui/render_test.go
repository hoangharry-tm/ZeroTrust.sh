package tui

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/core"
	"github.com/hoangharry-tm/ZeroTrust.sh/internal/ui/events"
	"github.com/hoangharry-tm/ZeroTrust.sh/internal/ui/runfs"
	"github.com/hoangharry-tm/ZeroTrust.sh/internal/ui/sanitize"
)

// sgr matches the styling sequences the TUI itself emits (SGR only).
var sgr = regexp.MustCompile(`\x1b\[[0-9;:]*m`)

// assertInert fails if out carries anything but SGR styling and safe text:
// no other escape sequence, no C0 control except newline, no DEL, no C1,
// no bidi or other invisible format character.
func assertInert(t *testing.T, where, out string) {
	t.Helper()
	rest := sgr.ReplaceAllString(out, "")
	for i, r := range rest {
		if r == '\n' {
			continue
		}
		if r == 0x1b || sanitize.IsUnsafe(r) || r == '\t' {
			lo, hi := max(0, i-30), min(len(rest), i+30)
			t.Fatalf("%s: unsafe rune %U at byte %d near %q", where, r, i, rest[lo:hi])
		}
	}
}

// everyView walks every selectable item in both lists (with every agent
// expanded) and every pane focus, rendering each frame.
func everyView(m *model, visit func(where string)) {
	for _, a := range m.st.agents {
		a.Expanded = true
	}
	for _, show := range []bool{false, true} {
		m.showAgents = show
		m.leftActive = true
		for _, r := range m.leftRows() {
			if !r.selectable() {
				continue
			}
			m.leftSel, m.detailSrc, m.focus = r.key(), paneLeft, paneLeft
			visit("left " + r.key())
		}
	}
	m.focus = paneDetail
	visit("detail focus")
	for _, c := range m.st.cands {
		m.candSel, m.detailSrc, m.focus = c.ID, paneCands, paneCands
		visit("candidate " + c.ID)
	}
	m.help = true
	visit("help")
	m.help = false
}

func TestAdversarialOutputIsInert(t *testing.T) {
	for _, fx := range []string{"adversarial", "vulnapp-full", "partial-failed"} {
		sizes := [][2]int{{100, 30}}
		if fx == "adversarial" {
			sizes = [][2]int{{80, 24}, {100, 30}, {200, 60}}
		}
		for _, sz := range sizes {
			for _, mode := range []colorMode{modeTrue, modeANSI, modeNone} {
				m := replayModel(t, fixture(t, fx), sz[0], sz[1], mode, true)
				m.title = sanitize.Line("evil\x1b]0;pwned\x07title\u202e")
				everyView(m, func(where string) {
					out := m.render()
					assertInert(t, fx+" "+where, out)
					checkFrame(t, plain(out), sz[0], sz[1])
				})
			}
		}
	}
}

// TestAdversarialMarkersVisible: an injection attempt shows up as a visible
// placeholder, not as nothing.
func TestAdversarialMarkersVisible(t *testing.T) {
	m := replayModel(t, fixture(t, "adversarial"), 200, 60, modeNone, true)
	var all strings.Builder
	everyView(m, func(string) { all.WriteString(plain(m.render())) })
	for _, want := range []string{"⟦OSC⟧", "␍", "⟦U+202E⟧"} {
		if !strings.Contains(all.String(), want) {
			t.Errorf("no %q anywhere in the rendered adversarial run", want)
		}
	}
	// The agent's title claims CONFIRMED; the verdict column must not.
	c := m.st.cands[0]
	if v := c.verdictOf(); v != verdictUnconfirmed {
		t.Fatalf("verdict %q, want unconfirmed", v)
	}
}

// evil is an injection payload for every string field of a run directory.
const evil = "\x1b]0;pwned\x07\x1b[2J\x1b]52;c;cHduZWQ=\x07\u202eevil\r\x9b31m\u200d\ufe0f"

// adversarialRunDir writes run.json, pocs/ and proxy.jsonl whose every
// string carries terminal-escape and bidi payloads, for the adversarial
// events fixture's candidate and for a candidate only run.json knows.
func adversarialRunDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	id := "20261212-171744-0bad-001"
	writeJSON(t, filepath.Join(dir, "run.json"), map[string]any{
		"run_id": "run" + evil, "model": "model" + evil,
		"settings": map[string]any{"target_dir": "target" + evil, "budget_usd": 1},
		"confirmed": []map[string]any{{"id": "x-002", "class": "xss" + evil, "title": "title" + evil,
			"route": "/r?q=" + evil, "specialist": "agent" + evil}},
		"unconfirmed_candidates": []map[string]any{
			{"id": id, "class": "xss", "title": "t" + evil, "verdict": "unconfirmed", "notes": []string{"note" + evil}},
			{"id": "x-003", "class": "c" + evil, "title": "only" + evil, "verdict": "weird" + evil, "notes": []string{evil}},
		},
	})
	if err := os.MkdirAll(filepath.Join(dir, "pocs"), 0o700); err != nil {
		t.Fatal(err)
	}
	ex := core.Evidence{
		Kind:     core.OracleBrowser,
		Request:  &core.HTTPRequest{Method: "GET" + evil, URL: "http://h" + evil + "/r?q=" + evil, Headers: map[string][]string{"X" + evil: {evil}}, Body: []byte(evil)},
		Response: &core.HTTPResponse{Status: 200, Headers: map[string][]string{"Y" + evil: {evil}}, Body: []byte(evil)},
	}
	writeJSON(t, filepath.Join(dir, "pocs", "x-002.json"), core.Finding{ID: "x-002", Confirmation: core.Confirmation{Verdict: core.VerdictConfirmed, Evidence: []core.Evidence{ex}}})
	writeJSON(t, filepath.Join(dir, "pocs", id+".json"), core.Finding{ID: id, PoC: core.PoC{Requests: []core.HTTPRequest{*ex.Request}}})
	var proxy []string
	for _, e := range fixture(t, "adversarial") {
		if e.Route == "" {
			continue
		}
		b, err := json.Marshal(core.ProxyLogEntry{ID: "p", Request: core.HTTPRequest{Method: e.Method, URL: "http://web" + e.Route, Headers: map[string][]string{"Z": {evil}}},
			Response: &core.HTTPResponse{Status: 200, Headers: map[string][]string{"W" + evil: {evil}}, Body: []byte("proxy" + evil)}})
		if err != nil {
			t.Fatal(err)
		}
		proxy = append(proxy, string(b))
	}
	proxy = append(proxy, evil)
	if err := os.WriteFile(filepath.Join(dir, "proxy.jsonl"), []byte(strings.Join(proxy, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "pocs", "bad\x1b]0;pwned\x07\x1b[2J\u202e.json"), []byte(evil), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

// TestAdversarialRunDirIsInert: what run.json, pocs/*.json and proxy.jsonl
// carry is as inert as event text, in every view, size and mode, including
// the title column and the CLAIM row that only wide and tall frames show.
func TestAdversarialRunDirIsInert(t *testing.T) {
	evs := fixture(t, "adversarial")
	dir := adversarialRunDir(t)
	for _, sz := range [][2]int{{80, 24}, {100, 30}, {200, 60}} {
		for _, mode := range []colorMode{modeTrue, modeANSI, modeNone} {
			m := replayModel(t, evs, sz[0], sz[1], mode, false)
			m.title = ""
			m.opts.RunDir = dir
			m.arts = loadArtifacts(dir, evs)
			m.done = true
			m.st.merge(&m.arts)
			if len(m.st.cands) != 3 {
				t.Fatalf("want 3 candidates from events and run.json, got %d", len(m.st.cands))
			}
			saw := false
			everyView(m, func(where string) {
				out := m.render()
				assertInert(t, "rundir "+where, out)
				checkFrame(t, plain(out), sz[0], sz[1])
				if strings.Contains(plain(out), "⟦OSC⟧") {
					saw = true
				}
			})
			if !saw {
				t.Fatal("the run directory's payloads never showed as visible markers")
			}
		}
	}
}

// TestResponseCaptionKeepsAGap: at every evidence-pane width a supported
// terminal gives, the response well's caption keeps a blank between
// RESPONSE (cut to fit) and UNTRUSTED, and UNTRUSTED is never cut.
func TestResponseCaptionKeepsAGap(t *testing.T) {
	for iw := computeLayout(minWidth, minHeight).RightW - 2; iw <= 140; iw++ {
		head, _, _ := exchangeRows(nil, iw, false)
		txt := lineText(head)
		i := strings.Index(txt, "UNTRUSTED")
		if i <= 0 || txt[i-1] != ' ' {
			t.Fatalf("width %d: caption %q, want a blank before UNTRUSTED", iw, txt)
		}
		if !strings.Contains(txt, "RESP") {
			t.Fatalf("width %d: caption %q lacks RESPONSE", iw, txt)
		}
		if width(txt) != iw {
			t.Fatalf("width %d: caption is %d cells", iw, width(txt))
		}
	}
	// The minimum terminal: the call detail of the 64x18 agent tree.
	m := replayModel(t, fixture(t, "vulnapp-full"), minWidth, minHeight, modeANSI, true)
	m.modeFixed = false
	out := drive(t, m, minWidth, minHeight, strings.Fields("a j enter j j"))
	if row := lines(out)[2]; !strings.Contains(row, "RESP… UNTRUSTED") {
		t.Errorf("64x18 response caption: %q", row)
	}
}

// TestResponseNoteRows: a RespNote, and the label over the oracle's
// description, are broken between words, every word kept, and faint, as
// the view's own words; the description under them is body text, broken
// between words too.
func TestResponseNoteRows(t *testing.T) {
	x := &exchange{ReqHead: "GET /fetch", RespNote: runfs.NoResponseText(core.OracleOOB), RecordLabel: recordLabelFor(core.OracleOOB), RespBody: "sink record 3 " + strings.Repeat("abcdefghij ", 6)}
	_, rows, _ := exchangeRows(x, 60, false)
	var note, body []string
	for _, r := range rows {
		c := r[4] // the response cell
		txt := strings.TrimSpace(c.text)
		switch {
		case txt == "":
		case c.role == rBody:
			body = append(body, txt)
		default:
			note = append(note, txt)
			if c.role != rFaint {
				t.Errorf("note row %q is role %v, want faint", txt, c.role)
			}
		}
	}
	if got := strings.Join(note, " "); got != x.RespNote+" "+recordLabelOOB || len(note) < 2 {
		t.Errorf("note rows %q, want %q over several rows", note, x.RespNote)
	}
	// The label follows the note with no blank row: it is all the view's
	// own words, and the well is short.
	for i, r := range rows {
		if strings.HasSuffix(strings.TrimSpace(r[4].text), "evidence.") {
			if i+1 >= len(rows) || !strings.HasPrefix(strings.TrimSpace(rows[i+1][4].text), "the oracle's") {
				t.Error("a blank row parts the note from the label")
			}
		}
	}
	// The description, too, is broken between words, every word kept.
	if got := strings.Join(body, " "); got != strings.TrimSpace(x.RespBody) || len(body) < 2 {
		t.Errorf("description rows %q", body)
	}
}

// TestResponseNoteRowsCompact: in a compact pane one faint lead stands
// for the note and the label, so the well's few rows still say it holds
// no response and show the record's first words under it.
func TestResponseNoteRowsCompact(t *testing.T) {
	// The words, as the demo shows them. They read with the engine's text
	// after them: an oob record is of the callback that followed the
	// request at left, a browser record is of the visit, whose request is
	// at left ("the request below" in report.html).
	for kind, want := range map[core.OracleKind]string{
		core.OracleOOB:     "the oracle's record of the callback that followed the request at left:",
		core.OracleBrowser: "the oracle's record of the visit (the request it sent is the one at left):",
		core.OracleCanary:  "the oracle's record:",
		"":                 "the oracle's record:",
	} {
		if got := recordLabelFor(kind); got != want {
			t.Errorf("label for %q: %q, want %q", kind, got, want)
		}
	}
	if recordShown != "see the oracle's record in the response well above" {
		t.Errorf("DETAIL %q", recordShown)
	}
	for _, kind := range []core.OracleKind{core.OracleOOB, core.OracleBrowser} {
		x := &exchange{ReqHead: "GET /fetch", RespNote: runfs.NoResponseText(kind), RecordLabel: recordLabelFor(kind), RespBody: "sink record 3 from 172.24.0.3"}
		_, rows, _ := exchangeRows(x, 50, true)
		var note, body []string
		for _, r := range rows {
			c := r[4]
			switch txt := strings.TrimSpace(c.text); {
			case txt == "":
			case c.role == rFaint:
				note = append(note, txt)
			default:
				body = append(body, txt)
			}
		}
		if got, want := strings.Join(note, " "), "Not a response: "+recordLabelFor(kind); got != want {
			t.Errorf("%s: lead rows %q, want %q", kind, note, want)
		}
		if got := strings.Join(body, " "); got != x.RespBody || len(note)+len(body) > 7 {
			t.Errorf("%s: record rows %q, want %q; %d rows in all, more than an 80x24 well holds", kind, body, x.RespBody, len(note)+len(body))
		}
	}
}

// TestDetailFieldsBreakBetweenWords: the evidence pane's DETAIL and CLAIM
// rows break between words, so a word is never split across two rows.
func TestDetailFieldsBreakBetweenWords(t *testing.T) {
	t0 := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	const id = "20261212-120000-cafe-001"
	words := strings.Repeat("exfiltration ", 6) + strings.Repeat("secrets ", 2)
	title, detail := "claim "+words, "detail "+words
	m := replayModel(t, []events.Event{
		{Seq: 1, Kind: events.EventCandidateSubmitted, Time: t0, Stage: "attack", CandidateID: id, Class: "injection", Title: title},
		{Seq: 2, Kind: events.EventOracleVerdict, Time: t0.Add(time.Second), Stage: "confirm", CandidateID: id, Class: "injection", Verdict: "unconfirmed", Detail: detail},
	}, 120, 44, modeNone, true)
	m.candSel = id
	rows := lines(plain(m.render()))
	// A field's value is its row's text right of the label column, and
	// that of each row under it whose label column is blank.
	field := func(label string) string {
		var got []string
		for i, r := range rows {
			rr := []rune(r)
			j := strings.Index(string(rr), label+" ")
			if j < 0 {
				continue
			}
			col := len([]rune(r[:j])) // the label's column, in cells
			value := func(rr []rune) string {
				return strings.TrimSpace(strings.TrimRight(string(rr[col+labelW:]), "│ "))
			}
			got = append(got, value(rr))
			for _, n := range rows[i+1:] {
				nr := []rune(n)
				if strings.TrimSpace(string(nr[col:col+labelW])) != "" || value(nr) == "" {
					break
				}
				got = append(got, value(nr))
			}
			break
		}
		return strings.Join(got, " ")
	}
	if got := field("DETAIL"); got != strings.TrimSpace(detail) {
		t.Errorf("DETAIL rows read %q", got)
	}
	if got := field("CLAIM"); got != strings.TrimSpace(title) {
		t.Errorf("CLAIM rows read %q", got)
	}
}

// TestNotesBreakBetweenWords: a note is broken between words, as DETAIL
// is, every word kept; a word cut across two rows reads as two words.
func TestNotesBreakBetweenWords(t *testing.T) {
	m := newModel(Options{}, false, nil)
	m.setMode(modeNone, true)
	text := "pocs/20261214-063740-2560-002.json could not be read: permission denied; confirmed findings are shown without their PoC and evidence"
	m.arts.note(text)
	var rows []string
	for _, l := range m.notesDetail(60).main {
		rows = append(rows, strings.TrimSpace(l[len(l)-1].text))
	}
	if len(rows) < 2 || strings.Join(rows, " ") != text {
		t.Fatalf("note rows %q, want %q over several rows", rows, text)
	}
	words := map[string]bool{}
	for _, w := range strings.Fields(text) {
		words[w] = true
	}
	for _, r := range rows {
		for _, w := range strings.Fields(r) {
			if !words[w] {
				t.Errorf("row %q cuts a word: %q", r, w)
			}
		}
	}
}
