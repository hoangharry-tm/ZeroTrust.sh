package tui

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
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
// evidence item after the one the TUI's pane shows cites it.
func TestProxyCorruptLineParity(t *testing.T) {
	const uncited = `{"id":"zz","request":5}`
	for _, tc := range []struct {
		name, proxy string
		ev          []core.Evidence
		want        string // the corrupt-line note, or "" for none
	}{
		{"uncited malformed", uncited + "\n", []core.Evidence{{Kind: core.OracleCanary, ProxyLogRef: "px-1"}}, ""},
		{"cited malformed", `{"id":"px-1","request":5}` + "\n" + uncited + "\n",
			[]core.Evidence{{Kind: core.OracleCanary, ProxyLogRef: "px-1"}},
			"proxy.jsonl: 1 line(s) could not be decoded and were skipped"},
		{"cited past the shown item", `{"id":"px-2","response":"no"}` + "\n",
			[]core.Evidence{
				{Kind: core.OracleCanary, Request: &core.HTTPRequest{Method: "GET", URL: "http://zt-target/shown"}},
				{Kind: core.OracleCanary, ProxyLogRef: "px-2"},
			},
			"proxy.jsonl: 1 line(s) could not be decoded and were skipped"},
		{"head not decodable", `{"id":5}` + "\n" + `not json` + "\n", nil,
			"proxy.jsonl: 2 line(s) could not be decoded and were skipped"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			confirmedRun(t, dir, "a")
			writeJSON(t, filepath.Join(dir, "pocs", "a.json"), pocFinding("a", "/poc", tc.ev...))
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
