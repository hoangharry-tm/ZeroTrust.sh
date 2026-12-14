package htmlreport

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A long stage or status name that the engine did not define wraps inside
// its cell instead of widening the table, so every column of the Stages and
// Trace tables stays in view at 1440px. The capability table reflows at
// 860px like the others, and a short cell in the reflow is not centred by
// the page's .wrap margin. The layout itself was checked in real renders;
// this pins the markup and the rules it depends on. An engine name is marked
// known and never breaks mid-word; only a name from the run directory alone
// may wrap anywhere.
func TestNameCellsWrap(t *testing.T) {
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
	long := strings.Repeat("x", 60)
	stages := r["manifest"].(map[string]any)["stages"].([]any)
	stages[0].(map[string]any)["stage"] = long
	stages[0].(map[string]any)["status"] = long
	r["capability_opt_ins"] = []string{"service db: granted cap_add [CHOWN] and relaxed no-new-privileges"}
	writeJSON(t, path, r)
	page := writeReport(t, dir)

	q := `&#34;` + long + `&#34;`
	for _, want := range []string{
		`<tr><td class="mono name">` + q + `</td><td class="mono name st-pending">` + q + `</td>`,
		`<td class="mono name known stage">sandbox</td>`,
		`<tr><td class="mono name known">recon</td><td class="mono name known st-complete">complete</td>`,
		`<table class="grid flow caps">`,
	} {
		if !strings.Contains(page, want) {
			t.Errorf("report lacks %s", want)
		}
	}
	css := stylesheet()
	for _, want := range []string{
		`table.grid td.name { white-space: normal; overflow-wrap: anywhere; min-width: calc(10ch + 24px); max-width: 16rem; }`,
		`table.flow td, table.flow td.mono.brk { border: 0; margin: 0;`,
		`table.flow td.name { max-width: none; }`,
		`@media (max-width: 860px) {`,
		`.lab.raw { text-transform: none; overflow-wrap: anywhere; }`,
		`table.grid td.name.known { white-space: nowrap; overflow-wrap: normal; min-width: max-content; }`,
	} {
		if !strings.Contains(css, want) {
			t.Errorf("style.css lacks %s", want)
		}
	}
}
