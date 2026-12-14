package tui

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/core"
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
		head, _, _ := exchangeRows(nil, iw)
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

// TestResponseNoteRows: a RespNote is broken between words, every word
// kept, and faint, as the view's own words; the oracle's description
// under it is body text.
func TestResponseNoteRows(t *testing.T) {
	x := &exchange{ReqHead: "GET /fetch", RespNote: runfs.NoResponseText(core.OracleOOB), RespBody: "sink record 3"}
	_, rows, _ := exchangeRows(x, 60)
	var note []string
	sawBody := false
	for _, r := range rows {
		c := r[4] // the response cell
		txt := strings.TrimSpace(c.text)
		switch {
		case txt == "sink record 3":
			sawBody = true
			if c.role != rBody {
				t.Errorf("the description is role %v, want body", c.role)
			}
		case txt != "":
			note = append(note, txt)
			if c.role != rFaint {
				t.Errorf("note row %q is role %v, want faint", txt, c.role)
			}
		}
	}
	if got := strings.Join(note, " "); got != x.RespNote || len(note) < 2 {
		t.Errorf("note rows %q, want %q over several rows", note, x.RespNote)
	}
	if !sawBody {
		t.Error("no description row")
	}
}
