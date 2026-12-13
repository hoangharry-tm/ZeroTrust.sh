package tui

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/core"
	"github.com/hoangharry-tm/ZeroTrust.sh/internal/ui/events"
	"github.com/hoangharry-tm/ZeroTrust.sh/internal/ui/htmlreport"
	"github.com/hoangharry-tm/ZeroTrust.sh/internal/ui/runfs"
)

// The tests here hold the TUI and report.html to the same evidence and the
// same notes for one run directory, at the edges of the caps they share.

// reportPage writes report.html for dir and returns it.
func reportPage(t *testing.T, dir string) string {
	t.Helper()
	path, err := htmlreport.Write(dir)
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// pocFinding is a confirmed finding whose PoC requests path, with the
// given evidence.
func pocFinding(id, path string, ev ...core.Evidence) core.Finding {
	return core.Finding{
		ID:           id,
		PoC:          core.PoC{Requests: []core.HTTPRequest{{Method: "GET", URL: "http://zt-target" + path}}},
		Confirmation: core.Confirmation{Verdict: core.VerdictConfirmed, Evidence: ev},
	}
}

// confirmedRun writes a run.json that confirms ids, and an empty pocs/.
func confirmedRun(t *testing.T, dir string, ids ...string) {
	t.Helper()
	var cs []map[string]any
	for _, id := range ids {
		cs = append(cs, map[string]any{"id": id, "class": "injection"})
	}
	writeJSON(t, filepath.Join(dir, "run.json"), map[string]any{"run_id": "r1", "confirmed": cs})
	if err := os.MkdirAll(filepath.Join(dir, "pocs"), 0o700); err != nil {
		t.Fatal(err)
	}
}

// bothHave fails unless the TUI's notes and report.html both hold want.
func bothHave(t *testing.T, a artifacts, page, want string) {
	t.Helper()
	if !strings.Contains(noteTexts(a), want) {
		t.Errorf("TUI notes lack %q:\n%s", want, noteTexts(a))
	}
	if !strings.Contains(page, want) {
		t.Errorf("report.html lacks %q", want)
	}
}

// TestPoCOverCapFileParity: a pocs file over runfs.MaxPoCFileBytes is
// refused by both views with the same note, and does not use up the shared
// byte budget: the file after it is read by both. The TUI's budget is cut
// to exactly MaxPoCFileBytes, so an over-cap file that used any of it
// would leave too little for the next.
func TestPoCOverCapFileParity(t *testing.T) {
	defer func(v int64) { maxPoCTotalBytes = v }(maxPoCTotalBytes)
	maxPoCTotalBytes = runfs.MaxPoCFileBytes
	dir := t.TempDir()
	confirmedRun(t, dir, "a", "b")
	big := pocFinding("a", "/over-cap", core.Evidence{Kind: core.OracleCanary, Description: strings.Repeat("x", runfs.MaxPoCFileBytes)})
	writeJSON(t, filepath.Join(dir, "pocs", "a.json"), big)
	writeJSON(t, filepath.Join(dir, "pocs", "b.json"), pocFinding("b", "/under-cap"))

	a := loadArtifacts(dir, nil)
	page := reportPage(t, dir)
	want := fmt.Sprintf("pocs/a.json could not be read: file exceeds its size cap: larger than %d bytes", runfs.MaxPoCFileBytes)
	bothHave(t, a, page, want)
	if a.evidence["a"] != nil || strings.Contains(page, "/over-cap") {
		t.Error("the over-cap file was used")
	}
	if x := a.evidence["b"]; x == nil || !strings.HasPrefix(x.ReqHead, "GET /under-cap") {
		t.Errorf("TUI: the file after the over-cap one should be read: %+v", x)
	}
	if !strings.Contains(page, "GET http://zt-target/under-cap") {
		t.Error("report.html: the file after the over-cap one should be read")
	}
}

// TestPoCFileCountParity: past runfs.MaxPoCFiles files, both views read the
// same first files in name order and say so in the same words.
func TestPoCFileCountParity(t *testing.T) {
	dir := t.TempDir()
	n := runfs.MaxPoCFiles + 1
	last, kept := fmt.Sprintf("f%04d", n-1), fmt.Sprintf("f%04d", n-2)
	confirmedRun(t, dir, kept, last)
	for i := range n {
		id := fmt.Sprintf("f%04d", i)
		writeJSON(t, filepath.Join(dir, "pocs", id+".json"), pocFinding(id, "/"+id))
	}
	a := loadArtifacts(dir, nil)
	page := reportPage(t, dir)
	bothHave(t, a, page, fmt.Sprintf("pocs/ holds %d files; only the first %d were read", n, runfs.MaxPoCFiles))
	if a.evidence[last] != nil || strings.Contains(page, "zt-target/"+last) {
		t.Errorf("the file past the count cap, %s, was used", last)
	}
	if a.evidence[kept] == nil || !strings.Contains(page, "GET http://zt-target/"+kept) {
		t.Errorf("the last file within the count cap, %s, should be used by both", kept)
	}
}

// TestEvidenceItemCapParity: both views use the same first
// runfs.MaxEvidenceItems evidence items of a finding and note the cap in the
// same words, so an exchange only a later item carries is in neither.
func TestEvidenceItemCapParity(t *testing.T) {
	dir := t.TempDir()
	confirmedRun(t, dir, "a")
	var ev []core.Evidence
	for i := range runfs.MaxEvidenceItems {
		ev = append(ev, core.Evidence{Kind: core.OracleCanary, ProxyLogRef: fmt.Sprintf("px-gone-%d", i)})
	}
	ev = append(ev, core.Evidence{Kind: core.OracleCanary, Request: &core.HTTPRequest{Method: "GET", URL: "http://zt-target/past-the-cap"}})
	writeJSON(t, filepath.Join(dir, "pocs", "a.json"), pocFinding("a", "/poc", ev...))
	mustWriteFile(t, filepath.Join(dir, "proxy.jsonl"), `{"id":"px-other","request":{"method":"GET","url":"http://zt-target/"}}`+"\n")

	a := loadArtifacts(dir, nil)
	page := reportPage(t, dir)
	bothHave(t, a, page, runfs.EvidenceNote("a.json", runfs.MaxEvidenceItems+1))
	if strings.Contains(page, "/past-the-cap") {
		t.Error("report.html shows an evidence item past the cap")
	}
	if x := a.evidence["a"]; x == nil || !strings.HasPrefix(x.ReqHead, "GET /poc") {
		t.Errorf("TUI: want the PoC request, as no item within the cap carries an exchange: %+v", x)
	}
}

// TestProxyCapCutsALineParity: when the shared proxy.jsonl read cap cuts an
// entry, inside it or exactly on its newline, the TUI does not use it and
// does not count it as corrupt; report.html's own test
// (htmlreport.TestProxyCapCutsALine) holds it to the same outcome on the
// same lines.
func TestProxyCapCutsALineParity(t *testing.T) {
	defer func(v int64) { maxProxyBytes = v }(maxProxyBytes)
	dir := parityRun(t)
	b, err := os.ReadFile(filepath.Join(dir, "proxy.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	nl := int64(bytes.IndexByte(b, '\n'))
	for name, limit := range map[string]int64{"mid-line": nl / 2, "at the newline": nl} {
		t.Run(name, func(t *testing.T) {
			maxProxyBytes = limit
			a := loadArtifacts(dir, nil)
			joined := noteTexts(a)
			for _, want := range []string{
				fmt.Sprintf("proxy.jsonl is larger than its %d bytes read cap; entries past the cap were not read", limit),
				"pocs/1.json: proxy_log_ref px-1 was not found in proxy.jsonl",
			} {
				if !strings.Contains(joined, want) {
					t.Errorf("notes lack %q:\n%s", want, joined)
				}
			}
			if strings.Contains(joined, "could not be decoded") {
				t.Errorf("a line cut by the cap was counted as corrupt:\n%s", joined)
			}
			if x := a.evidence["a"]; x == nil || x.RespHead != "" || !strings.HasPrefix(x.ReqHead, "GET /first") {
				t.Errorf("a: want the PoC request with no response, as px-1 was cut: %+v", x)
			}
		})
	}
}

// TestProxyCorruptLineParity: both views count a proxy.jsonl line as
// corrupt by the same rule (runfs.ScanProxy). A line with a decodable ID
// that no evidence cites is never decoded in full, so neither view counts
// it, even though the TUI looks at every line for its route lookup. A cited
// entry that does not decode is counted by both, also when only an
// evidence item after the one the TUI's pane shows cites it. Only the
// first runfs.MaxEvidenceItems items of a kept file cite: an item past
// them, or a file dropped as a repeat of a finding ID, cites nothing in
// either view.
func TestProxyCorruptLineParity(t *testing.T) {
	const uncited = `{"id":"zz","request":5}`
	// citeAt is n evidence items of which only item at (from 0) cites ref.
	citeAt := func(n, at int, ref string) []core.Evidence {
		ev := make([]core.Evidence, n)
		for i := range ev {
			ev[i].Kind = core.OracleCanary
		}
		ev[at].ProxyLogRef = ref
		return ev
	}
	const late = `{"id":"px-late","request":5}` + "\n"
	for _, tc := range []struct {
		name, proxy string
		ev          []core.Evidence
		extra       map[string]core.Finding // more pocs files, by name
		want        string                  // the corrupt-line note, or "" for none
	}{
		{"malformed line cited only past item 64", late,
			citeAt(runfs.MaxEvidenceItems+1, runfs.MaxEvidenceItems, "px-late"), nil, ""},
		{"malformed line cited at item 64", late,
			citeAt(runfs.MaxEvidenceItems+1, runfs.MaxEvidenceItems-1, "px-late"), nil,
			"proxy.jsonl: 1 line(s) could not be decoded and were skipped"},
		{"malformed line cited only by a dropped duplicate file", `{"id":"px-dup","request":5}` + "\n",
			[]core.Evidence{{Kind: core.OracleCanary}},
			map[string]core.Finding{"b.json": pocFinding("a", "/dup", core.Evidence{Kind: core.OracleCanary, ProxyLogRef: "px-dup"})}, ""},
		{"uncited malformed", uncited + "\n", []core.Evidence{{Kind: core.OracleCanary, ProxyLogRef: "px-1"}}, nil, ""},
		{"cited malformed", `{"id":"px-1","request":5}` + "\n" + uncited + "\n",
			[]core.Evidence{{Kind: core.OracleCanary, ProxyLogRef: "px-1"}}, nil,
			"proxy.jsonl: 1 line(s) could not be decoded and were skipped"},
		{"cited past the shown item", `{"id":"px-2","response":"no"}` + "\n",
			[]core.Evidence{
				{Kind: core.OracleCanary, Request: &core.HTTPRequest{Method: "GET", URL: "http://zt-target/shown"}},
				{Kind: core.OracleCanary, ProxyLogRef: "px-2"},
			}, nil,
			"proxy.jsonl: 1 line(s) could not be decoded and were skipped"},
		{"head not decodable", `{"id":5}` + "\n" + `not json` + "\n", nil, nil,
			"proxy.jsonl: 2 line(s) could not be decoded and were skipped"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			confirmedRun(t, dir, "a")
			writeJSON(t, filepath.Join(dir, "pocs", "a.json"), pocFinding("a", "/poc", tc.ev...))
			for name, f := range tc.extra {
				writeJSON(t, filepath.Join(dir, "pocs", name), f)
			}
			mustWriteFile(t, filepath.Join(dir, "proxy.jsonl"), tc.proxy)
			// The TUI's route lookup looks at the uncited line too.
			evs := []events.Event{{Method: "GET", Route: "/"}}
			a := loadArtifacts(dir, evs)
			page := reportPage(t, dir)
			if tc.want == "" {
				if strings.Contains(noteTexts(a), "proxy.jsonl:") || strings.Contains(page, "proxy.jsonl:") {
					t.Errorf("a proxy.jsonl line was counted:\nTUI:\n%s", noteTexts(a))
				}
				return
			}
			bothHave(t, a, page, tc.want)
		})
	}
}

// evidenceCapRun is a run directory whose one finding, id, in pocs/a.json,
// holds n evidence items, each citing a proxy log entry that is not there.
func evidenceCapRun(t *testing.T, id string, n int) string {
	t.Helper()
	dir := t.TempDir()
	confirmedRun(t, dir, id)
	var ev []core.Evidence
	for i := range n {
		ev = append(ev, core.Evidence{Kind: core.OracleCanary, ProxyLogRef: fmt.Sprintf("px-gone-%d", i)})
	}
	writeJSON(t, filepath.Join(dir, "pocs", "a.json"), pocFinding(id, "/poc", ev...))
	mustWriteFile(t, filepath.Join(dir, "proxy.jsonl"), `{"id":"px-other","request":{"method":"GET","url":"http://zt-target/"}}`+"\n")
	return dir
}

// candFrame renders the TUI's evidence pane for candidate id (the raw ID)
// at w×h.
func candFrame(t *testing.T, a artifacts, id string, w, h int) string {
	t.Helper()
	m := replayModel(t, nil, w, h, modeNone, false)
	m.arts = a
	m.done = true
	m.st.merge(&m.arts)
	m.candSel = key(id)
	return plain(m.render())
}

// TestEvidenceCapLineParity: inside the finding, not only in the notes,
// both views say when its file holds more evidence items than they use,
// with the real count; at exactly runfs.MaxEvidenceItems items neither
// says anything and report.html shows every item. A finding ID longer than
// the TUI's cell cap gets its cap line too.
func TestEvidenceCapLineParity(t *testing.T) {
	long := strings.Repeat("L", maxCell+100)
	for _, tc := range []struct {
		id string
		n  int
	}{
		{"a", runfs.MaxEvidenceItems}, {"a", runfs.MaxEvidenceItems + 1}, {"a", 3 * runfs.MaxEvidenceItems},
		{long, runfs.MaxEvidenceItems + 1},
	} {
		n := tc.n
		name := strconv.Itoa(n)
		if tc.id != "a" {
			name = "long id/" + name
		}
		t.Run(name, func(t *testing.T) {
			dir := evidenceCapRun(t, tc.id, n)
			a := loadArtifacts(dir, nil)
			page := reportPage(t, dir)
			capLine := runfs.EvidenceCapLine(n)
			over := n > runfs.MaxEvidenceItems
			wide, compact := candFrame(t, a, tc.id, 100, 34), candFrame(t, a, tc.id, 80, 24)
			shown := fmt.Sprintf("%d of %d evidence items shown", runfs.MaxEvidenceItems, n)
			if got := strings.Contains(page, `<p class="callout warn evcap">`+capLine+`</p>`); got != over {
				t.Errorf("report.html in-finding cap line present = %v, want %v", got, over)
			}
			if got := strings.Contains(wide, "EVIDENCE   "+shown); got != over {
				t.Errorf("TUI detail cap row present = %v, want %v:\n%s", got, over, wide)
			}
			if got := strings.Contains(compact, " "+shown); got != over {
				t.Errorf("TUI compact cap line present = %v, want %v:\n%s", got, over, compact)
			}
			if got := strings.Contains(noteTexts(a), runfs.EvidenceNote("a.json", n)); got != over {
				t.Errorf("TUI cap note present = %v, want %v", got, over)
			}
			if got := strings.Contains(page, runfs.EvidenceNote("a.json", n)); got != over {
				t.Errorf("report.html cap note present = %v, want %v", got, over)
			}
			last := fmt.Sprintf("Evidence %d · canary", runfs.MaxEvidenceItems)
			past := fmt.Sprintf("Evidence %d · canary", runfs.MaxEvidenceItems+1)
			if !strings.Contains(page, last) || strings.Contains(page, past) {
				t.Errorf("report.html should show items 1 to %d and no more", runfs.MaxEvidenceItems)
			}
		})
	}
}

// TestEvidenceCapFromDroppedDuplicateParity: the evidence-item count comes
// from the file kept for a finding ID. A later file that repeats the ID is
// dropped whole, so its larger count gives neither view a cap line or a
// cap note.
func TestEvidenceCapFromDroppedDuplicateParity(t *testing.T) {
	dir := evidenceCapRun(t, "a", runfs.MaxEvidenceItems)
	n := runfs.MaxEvidenceItems + 6
	var ev []core.Evidence
	for range n {
		ev = append(ev, core.Evidence{Kind: core.OracleCanary})
	}
	writeJSON(t, filepath.Join(dir, "pocs", "b.json"), pocFinding("a", "/dup", ev...))
	a := loadArtifacts(dir, nil)
	page := reportPage(t, dir)
	bothHave(t, a, page, "pocs/b.json repeats finding id a")
	shown := fmt.Sprintf("of %d evidence items shown", n)
	if strings.Contains(page, shown) || strings.Contains(page, `class="callout warn evcap"`) {
		t.Error("report.html shows a cap line taken from the dropped duplicate")
	}
	if wide, compact := candFrame(t, a, "a", 100, 34), candFrame(t, a, "a", 80, 24); strings.Contains(wide, shown) || strings.Contains(compact, shown) {
		t.Errorf("TUI shows a cap line taken from the dropped duplicate:\n%s\n%s", wide, compact)
	}
	note := runfs.EvidenceNote("b.json", n)
	if strings.Contains(noteTexts(a), note) || strings.Contains(page, note) {
		t.Error("a cap note was made for the dropped duplicate")
	}
}

// TestUnconfirmedPoCEvidenceParity: report.html shows a pocs file only
// inside a finding run.json confirms, so for a candidate run.json lists as
// unconfirmed neither view shows the file's oracle evidence or its
// evidence-item cap line, and the TUI makes no proxy_log_ref note for it.
// The notes both make while reading pocs/ and proxy.jsonl (the cap note, a
// corrupt cited proxy line) are the same in both. When run.json confirms
// the same candidate, both show the evidence and the cap line.
func TestUnconfirmedPoCEvidenceParity(t *testing.T) {
	n := runfs.MaxEvidenceItems + 6
	ev := []core.Evidence{
		{Kind: core.OracleCanary, ProxyLogRef: "px-gone"},
		{Kind: core.OracleCanary, ProxyLogRef: "px-bad"},
	}
	for i := len(ev); i < n; i++ {
		ev = append(ev, core.Evidence{Kind: core.OracleCanary, Request: &core.HTTPRequest{Method: "GET", URL: fmt.Sprintf("http://zt-target/u%d", i)}})
	}
	for _, confirmed := range []bool{false, true} {
		name := "unconfirmed"
		if confirmed {
			name = "confirmed control"
		}
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			if confirmed {
				confirmedRun(t, dir, "u")
			} else {
				writeJSON(t, filepath.Join(dir, "run.json"), map[string]any{"run_id": "r1",
					"unconfirmed_candidates": []map[string]any{{"id": "u", "verdict": "unconfirmed"}}})
				if err := os.MkdirAll(filepath.Join(dir, "pocs"), 0o700); err != nil {
					t.Fatal(err)
				}
			}
			writeJSON(t, filepath.Join(dir, "pocs", "u.json"), pocFinding("u", "/poc", ev...))
			mustWriteFile(t, filepath.Join(dir, "proxy.jsonl"), `{"id":"px-bad","request":5}`+"\n")

			a := loadArtifacts(dir, nil)
			page := reportPage(t, dir)
			bothHave(t, a, page, runfs.EvidenceNote("u.json", n))
			bothHave(t, a, page, "proxy.jsonl: 1 line(s) could not be decoded and were skipped")
			wide, compact := candFrame(t, a, "u", 100, 34), candFrame(t, a, "u", 80, 24)
			shown := fmt.Sprintf("%d of %d evidence items shown", runfs.MaxEvidenceItems, n)
			for _, c := range []struct {
				what string
				got  bool
			}{
				{"report.html in-finding cap line", strings.Contains(page, `<p class="callout warn evcap">`+runfs.EvidenceCapLine(n)+`</p>`)},
				{"report.html evidence request", strings.Contains(page, "GET http://zt-target/u2")},
				{"TUI detail cap row", strings.Contains(wide, "EVIDENCE   "+shown)},
				{"TUI compact cap line", strings.Contains(compact, " "+shown)},
				{"TUI oracle evidence source", strings.Contains(wide, "SOURCE     oracle evidence, pocs/u.json")},
				{"TUI evidence request", strings.Contains(wide, "GET /u2")},
				{"TUI proxy_log_ref note", strings.Contains(noteTexts(a), "pocs/u.json: 2 proxy_log_refs were not found in proxy.jsonl (the first: px-gone)")},
			} {
				if c.got != confirmed {
					t.Errorf("%s present = %v, want %v", c.what, c.got, confirmed)
				}
			}
			if t.Failed() {
				t.Logf("TUI wide:\n%s\nTUI notes:\n%s", wide, noteTexts(a))
			}
		})
	}
}
