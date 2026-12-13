package htmlreport

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/core"
)

// proxyRun is a run directory with two cited proxy entries: px-1 logged
// twice, and px-2 whose first copy is corrupt.
func proxyRun(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	writeJSON(t, filepath.Join(dir, "run.json"), map[string]any{"run_id": "r1"})
	if err := os.MkdirAll(filepath.Join(dir, "pocs"), 0o700); err != nil {
		t.Fatal(err)
	}
	writeJSON(t, filepath.Join(dir, "pocs", "a.json"), core.Finding{ID: "a", Confirmation: core.Confirmation{Evidence: []core.Evidence{
		{Kind: core.OracleCanary, ProxyLogRef: "px-1"}, {Kind: core.OracleCanary, ProxyLogRef: "px-2"}}}})
	proxy := strings.Join([]string{
		`{"id":"px-1","request":{"method":"GET","url":"http://zt-target/first"},"response":{"status":201}}`,
		`{"id":"px-2","request":5}`,
		`{"id":"px-1","request":{"method":"GET","url":"http://zt-target/second"},"response":{"status":202}}`,
		`{"id":"px-2","request":{"method":"GET","url":"http://zt-target/b"},"response":{"status":203}}`,
	}, "\n") + "\n"
	if err := os.WriteFile(filepath.Join(dir, "proxy.jsonl"), []byte(proxy), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

// TestProxyFirstOccurrence: a proxy log ID logged twice resolves to its
// first entry; one whose first copy is corrupt resolves to its first valid
// copy, as in the TUI.
func TestProxyFirstOccurrence(t *testing.T) {
	in, err := load(proxyRun(t))
	if err != nil {
		t.Fatal(err)
	}
	if e := in.proxy["px-1"]; e.Response == nil || e.Response.Status != 201 {
		t.Errorf("px-1: want the first entry (201), got %+v", e.Response)
	}
	if e := in.proxy["px-2"]; e.Response == nil || e.Response.Status != 203 {
		t.Errorf("px-2: want the first valid entry (203), got %+v", e.Response)
	}
	if want := "proxy.jsonl: 1 line(s) could not be decoded and were skipped"; strings.Join(in.notes, "\n") != want {
		t.Errorf("notes = %q, want %q", in.notes, want)
	}
}

// TestProxyReadCapIsNoted: report.html reads proxy.jsonl up to the cap it
// shares with the TUI and says so when the file is longer.
func TestProxyReadCapIsNoted(t *testing.T) {
	defer func(v int64) { maxProxyBytes = v }(maxProxyBytes)
	dir := proxyRun(t)
	b, err := os.ReadFile(filepath.Join(dir, "proxy.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	maxProxyBytes = int64(strings.IndexByte(string(b), '\n') + 1) // only the first entry
	in, err := load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := in.proxy["px-1"]; !ok {
		t.Error("the entry before the cap should be read")
	}
	if _, ok := in.proxy["px-2"]; ok {
		t.Error("an entry past the cap was read")
	}
	if want := fmt.Sprintf("proxy.jsonl is larger than its %d bytes read cap; entries past the cap were not read", maxProxyBytes); !strings.Contains(strings.Join(in.notes, "\n"), want) {
		t.Errorf("notes %q lack %q", in.notes, want)
	}
}

// TestProxyCapCutsALine: when the shared read cap cuts an entry, inside it
// or exactly on its newline, report.html does not use it and does not count
// it as undecodable, as the TUI's tui.TestProxyCapCutsALineParity requires
// of the TUI on the same lines.
func TestProxyCapCutsALine(t *testing.T) {
	defer func(v int64) { maxProxyBytes = v }(maxProxyBytes)
	dir := proxyRun(t)
	b, err := os.ReadFile(filepath.Join(dir, "proxy.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	nl := int64(strings.IndexByte(string(b), '\n'))
	for name, limit := range map[string]int64{"mid-line": nl / 2, "at the newline": nl} {
		t.Run(name, func(t *testing.T) {
			maxProxyBytes = limit
			in, err := load(dir)
			if err != nil {
				t.Fatal(err)
			}
			if len(in.proxy) != 0 {
				t.Errorf("an entry the cap cut was used: %v", in.proxy)
			}
			joined := strings.Join(in.notes, "\n")
			if want := fmt.Sprintf("proxy.jsonl is larger than its %d bytes read cap; entries past the cap were not read", limit); !strings.Contains(joined, want) {
				t.Errorf("notes %q lack %q", in.notes, want)
			}
			if strings.Contains(joined, "could not be decoded") {
				t.Errorf("a line cut by the cap was counted as undecodable: %q", in.notes)
			}
		})
	}
}

// TestPoCBudgetNote: a pocs file larger than what is left of the shared
// byte budget is skipped with the note the TUI gives it (runfs words it),
// and a smaller file after it is still read.
func TestPoCBudgetNote(t *testing.T) {
	defer func(v int64) { maxPoCTotalBytes = v }(maxPoCTotalBytes)
	dir := t.TempDir()
	writeJSON(t, filepath.Join(dir, "run.json"), map[string]any{"run_id": "r1"})
	if err := os.MkdirAll(filepath.Join(dir, "pocs"), 0o700); err != nil {
		t.Fatal(err)
	}
	size := func(name, id string, pad int) int64 {
		p := filepath.Join(dir, "pocs", name)
		writeJSON(t, p, core.Finding{ID: id, Title: strings.Repeat("x", pad)})
		st, err := os.Stat(p)
		if err != nil {
			t.Fatal(err)
		}
		return st.Size()
	}
	sa, sc := size("a.json", "a", 10), size("c.json", "c", 10)
	size("b.json", "b", 500)
	maxPoCTotalBytes = sa + sc
	in, err := load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := in.pocs["b"]; ok {
		t.Error("b.json was read past the budget")
	}
	if _, ok := in.pocs["c"]; !ok {
		t.Error("c.json, which fits what is left, was not read")
	}
	want := fmt.Sprintf("pocs/b.json was not read: it is larger than the %d bytes left of the %d bytes budget for PoC files; later files are read while they fit", sc, sa+sc)
	if got := strings.Join(in.notes, "\n"); got != want {
		t.Errorf("notes:\n%s\nwant:\n%s", got, want)
	}
}
