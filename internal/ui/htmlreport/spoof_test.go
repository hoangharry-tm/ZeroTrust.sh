package htmlreport

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/ui/events"
)

// spoofedVerdicts differ from "confirmed" only by bytes the sanitiser drops.
var spoofedVerdicts = []string{
	"\x1b[32mconfirmed",
	"confirmed\x1b[0m",
	"con\x1b[1mfirmed",
}

func TestSpoofedVerdictIsUnknown(t *testing.T) {
	for _, v := range append(append([]string{}, spoofedVerdicts...), "CONFIRMED", "Confirmed") {
		if key, word := verdictView(v); key != "unknown" || word != "UNKNOWN" {
			t.Errorf("verdictView(%q) = %q, %q; want unknown, UNKNOWN", v, key, word)
		}
		lead, class, txt := describe(events.Event{Kind: events.EventOracleVerdict, Verdict: v})
		if lead != "UNKNOWN" || class != "v-unknown" || !strings.Contains(txt, "verdict=") {
			t.Errorf("trace for %q = %q %q %q; want UNKNOWN with the raw value", v, lead, class, txt)
		}
	}
	if lead, _, _ := describe(events.Event{Kind: events.EventStageEnded, Status: "\x1b[32mcomplete"}); lead == "complete" {
		t.Error("a spoofed stage status shows as complete")
	}

	// End to end: run.json's unconfirmed entries carry the spoofed values and
	// one claims "confirmed" exactly. None may render as a confirmed finding.
	base := writeReport(t, copyDir(t, fixtureDir))
	dir := copyDir(t, fixtureDir)
	path := filepath.Join(dir, "run.json")
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var r map[string]any
	if err := json.Unmarshal(b, &r); err != nil {
		t.Fatal(err)
	}
	unconf, _ := r["unconfirmed_candidates"].([]any)
	if len(unconf) < 3 {
		t.Fatalf("fixture has %d unconfirmed candidates, want at least 3", len(unconf))
	}
	for i, u := range unconf {
		m, _ := u.(map[string]any)
		m["verdict"] = spoofedVerdicts[i%len(spoofedVerdicts)]
	}
	extra := map[string]any{}
	for k, v := range unconf[0].(map[string]any) {
		extra[k] = v
	}
	extra["id"], extra["verdict"] = "20261212-153000-a1b2-099", "confirmed"
	r["unconfirmed_candidates"] = append(unconf, extra)
	writeJSON(t, path, r)
	page := writeReport(t, dir)

	confirmed := regexp.MustCompile(`\bCONFIRMED\b`)
	if got, want := len(confirmed.FindAllString(page, -1)), len(confirmed.FindAllString(base, -1)); got != want {
		t.Errorf("CONFIRMED appears %d times, want %d as in the unspoofed report", got, want)
	}
	if got, want := strings.Count(page, "v-confirmed"), strings.Count(base, "v-confirmed"); got != want {
		t.Errorf("v-confirmed appears %d times, want %d", got, want)
	}
	if !strings.Contains(page, `UNKNOWN`) || !strings.Contains(page, `\x1b[32mconfirmed`) {
		t.Error("the spoofed verdicts are not shown as UNKNOWN with their raw value")
	}
}
