package tui

import (
	"crypto/sha256"
	"encoding/hex"
	"path/filepath"
	"strings"
	"testing"
)

// TestLongIDsStayApartParity: two finding IDs that share a prefix longer
// than the TUI's cell cap are two findings in both views, not a repeat.
func TestLongIDsStayApartParity(t *testing.T) {
	dir := t.TempDir()
	prefix := strings.Repeat("p", maxCell+100)
	id1, id2 := prefix+"-1", prefix+"-2"
	confirmedRun(t, dir, id1, id2)
	writeJSON(t, filepath.Join(dir, "pocs", "1.json"), pocFinding(id1, "/one"))
	writeJSON(t, filepath.Join(dir, "pocs", "2.json"), pocFinding(id2, "/two"))

	a := loadArtifacts(dir, nil)
	page := reportPage(t, dir)
	if strings.Contains(noteTexts(a), "repeats finding id") || strings.Contains(page, "repeats finding id") {
		t.Errorf("IDs that differ past the cell cap were taken as a repeat:\n%s", noteTexts(a))
	}
	x1, x2 := a.evidence[key(id1)], a.evidence[key(id2)]
	if x1 == nil || x2 == nil || !strings.HasPrefix(x1.ReqHead, "GET /one") || !strings.HasPrefix(x2.ReqHead, "GET /two") {
		t.Errorf("TUI evidence: %+v, %+v", x1, x2)
	}
	for _, want := range []string{"GET http://zt-target/one", "GET http://zt-target/two"} {
		if !strings.Contains(page, want) {
			t.Errorf("report.html lacks %q", want)
		}
	}
	s := newRunState()
	s.merge(&a)
	if len(s.cands) != 2 {
		t.Errorf("TUI shows %d candidates, want 2", len(s.cands))
	}
	// The candidates run.json adds carry the same key as the evidence, so
	// the pane finds it: a key is not keyed a second time.
	for id, want := range map[string]string{id1: "GET /one", id2: "GET /two"} {
		c := s.candByID[key(id)]
		if c == nil {
			t.Fatalf("no candidate under the key of %.8s…", id)
		}
		if x := exchangeFor(c, a); x == nil || !strings.HasPrefix(x.ReqHead, want) {
			t.Errorf("pane for %.8s…%s: %+v, want %q", id, id[len(id)-2:], x, want)
		}
	}
	if k := key(id1); len(k) > maxCell+65 {
		t.Errorf("key of a long ID is %d bytes, want it bounded", len(k))
	}
	// The key carries the whole SHA-256 of the ID, in hex, not a cut of it.
	sum := sha256.Sum256([]byte(id1))
	if k := key(id1); !strings.HasSuffix(k, "#"+hex.EncodeToString(sum[:])) {
		t.Errorf("key of a long ID does not end in its full digest: %q", k[maxCell:])
	}
}
