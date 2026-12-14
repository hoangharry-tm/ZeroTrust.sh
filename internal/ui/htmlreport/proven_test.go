package htmlreport

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// provenCell is a findings row's "Proven by" cell for the candidate whose
// short number is short.
func provenCell(t *testing.T, page, short string) string {
	t.Helper()
	re := regexp.MustCompile(`<span class="vh">Candidate: </span>` + short + `</span>.*?<span class="c-o[^"]*"><span class="vh">Proven by: </span>([^<]*)</span>`)
	m := re.FindStringSubmatch(page)
	if m == nil {
		t.Fatalf("no Proven by cell for %s", short)
	}
	return m[1]
}

// TestProvenByNamesOnlyTheConfirmingOracle: the column is headed "Proven
// by" and names the oracle of a confirmed finding only. The fixture's
// verdict events name an oracle beside error, unconfirmed and
// not_evaluated too; none of those is shown. A confirmed finding whose
// pocs file is missing falls back to its verdict event's oracle only when
// that event is itself a confirmed verdict.
func TestProvenByNamesOnlyTheConfirmingOracle(t *testing.T) {
	page := writeReport(t, copyDir(t, fixtureDir))
	if !strings.Contains(page, `<span class="c-o">Proven by</span>`) || strings.Contains(page, `<span class="c-o">Oracle</span>`) {
		t.Error(`the findings table is not headed "Proven by"`)
	}
	for short, want := range map[string]string{"001": "canary", "003": "browser", "002": "—", "004": "—", "005": "—"} {
		if got := provenCell(t, page, short); got != want {
			t.Errorf("%s: Proven by %q, want %q", short, got, want)
		}
	}

	for _, tc := range []struct{ verdict, want string }{{"confirmed", "canary"}, {"unconfirmed", "—"}} {
		dir := copyDir(t, fixtureDir)
		if err := os.Remove(filepath.Join(dir, "pocs", "20261212-153000-a1b2-006.json")); err != nil {
			t.Fatal(err)
		}
		ev := filepath.Join(dir, "events.jsonl")
		b, err := os.ReadFile(ev)
		if err != nil {
			t.Fatal(err)
		}
		old := `"candidate_id":"20261212-153000-a1b2-006","class":"authz","oracle":"canary","verdict":"confirmed"`
		if !strings.Contains(string(b), old) {
			t.Fatal("the fixture's verdict event for 006 changed")
		}
		b = []byte(strings.Replace(string(b), old, strings.Replace(old, `"confirmed"`, `"`+tc.verdict+`"`, 1), 1))
		if err := os.WriteFile(ev, b, 0o644); err != nil {
			t.Fatal(err)
		}
		if got := provenCell(t, writeReport(t, dir), "006"); got != tc.want {
			t.Errorf("006 without its pocs file, event verdict %s: Proven by %q, want %q", tc.verdict, got, tc.want)
		}
	}
}
