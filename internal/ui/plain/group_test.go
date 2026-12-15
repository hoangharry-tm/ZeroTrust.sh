package plain

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/ui/events"
	"github.com/hoangharry-tm/ZeroTrust.sh/internal/ui/runfs"
	"github.com/hoangharry-tm/ZeroTrust.sh/internal/ui/sanitize"
)

// groupDir is one of the synthetic run directories for candidate groups
// (internal/ui/runfs/testdata/groups, see its README).
func groupDir(name string) string { return filepath.Join("..", "runfs", "testdata", "groups", name) }

// replayGroupDir is a plain replay of groupDir(name), as `zerotrust view
// --ui plain` writes it: run.json, pocs/ and, when there is one,
// events.jsonl.
func replayGroupDir(t *testing.T, name string, color bool) string {
	t.Helper()
	dir := groupDir(name)
	var evs []events.Event
	if f, err := os.Open(filepath.Join(dir, "events.jsonl")); err == nil {
		evs, err = events.ReadJSONL(f)
		f.Close()
		if err != nil {
			t.Fatal(err)
		}
	}
	j, err := LoadRunJSON(dir)
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	r := New(&buf, color)
	r.UsePoCKinds(LoadPoCKinds(dir))
	r.UseRunJSON(j)
	if evs == nil {
		// As `zerotrust view` shows a run directory with no events.jsonl.
		r.Notice("results", runfs.NoEventsNote)
		r.Recorded()
	}
	for _, e := range evs {
		r.Handle(e)
	}
	r.Close()
	return buf.String()
}

// TestGroupGolden: a group prints its line and then every member's full
// ID on a line of its own, never cut to a count, under the summary line;
// a run where nothing groups prints neither.
func TestGroupGolden(t *testing.T) {
	for _, name := range []string{"mixed", "hostile", "many", "noevents", "none", "pocroute"} {
		for _, color := range []bool{false, true} {
			if color && name != "mixed" {
				continue
			}
			file := "groups-" + name + ".golden"
			if color {
				file = "groups-" + name + ".color.golden"
			}
			t.Run(file, func(t *testing.T) {
				got := visibleESC(replayGroupDir(t, name, color))
				path := filepath.Join("testdata", file)
				if *update {
					if err := os.WriteFile(path, []byte(got), 0o644); err != nil {
						t.Fatal(err)
					}
					return
				}
				want, err := os.ReadFile(path)
				if err != nil {
					t.Fatalf("%v (run go test ./internal/ui/plain -update)", err)
				}
				if got != string(want) {
					t.Errorf("output differs from %s (rerun with -update to accept):\n--- got\n%s\n--- want\n%s", path, got, want)
				}
			})
		}
	}
}

// TestGroupLinesNeverCountAsVerdicts: the group lines carry no verdict
// word, so a log reader counting CONFIRMED lines counts each candidate
// once, and every member is listed in full.
func TestGroupLinesNeverCountAsVerdicts(t *testing.T) {
	out := replayGroupDir(t, "many", false)
	if n := strings.Count(out, "CONFIRMED"); n != 56 {
		t.Errorf("%d CONFIRMED words, want one per confirmed candidate (56)", n)
	}
	members := 0
	for _, l := range strings.Split(out, "\n") {
		if strings.TrimSpace(verdictColumn(l)) == "member" {
			members++
			if !strings.Contains(l, "20261201-090000-gr03-") {
				t.Errorf("member line without a full ID: %q", l)
			}
		}
	}
	if members != 55 {
		t.Errorf("%d member lines, want 55", members)
	}
	if !strings.Contains(out, "grouped        56 confirmed · 2 distinct by class and route\n") {
		t.Errorf("no summary line:\n%s", out)
	}
}

// TestGroupHostileIsInert: the hostile fixture's lines hold no control
// byte, and nothing but the clean, HTML-hostile class and route groups.
func TestGroupHostileIsInert(t *testing.T) {
	out := replayGroupDir(t, "hostile", false)
	for _, l := range strings.Split(out, "\n") {
		if sanitize.Line(l) != l {
			t.Errorf("line changed by sanitising: %q", l)
		}
	}
	if n := strings.Count(out, "\n                   group "); n != 1 {
		t.Errorf("%d groups, want 1:\n%s", n, out)
	}
}

// TestGroupClassIsTheKeys: a group's line shows the class its key
// normalised, never its first member's recorded class, which may be
// mislabelled (006 records "injection" on the xss /reflect group) or
// capitalised (012 records "Injection"); each member line keeps what that
// member recorded.
func TestGroupClassIsTheKeys(t *testing.T) {
	out := replayGroupDir(t, "mixed", false)
	for _, want := range []string{
		"group          xss  /reflect  3 candidates\n" +
			"                   member         canary   20261201-090000-gr01-006  injection  /reflect?q=%3Csvg%3E\n",
		"group          injection  /a%20b  3 candidates\n" +
			"                   member         canary   20261201-090000-gr01-012  Injection  /a%20b\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q", want)
		}
	}
}

// TestGroupRefusedNote: when a run groups and some confirmed candidates
// are refused grouping because their text cannot be shown as recorded, a
// line under the key note says how many; with none refused, no such line.
func TestGroupRefusedNote(t *testing.T) {
	out := replayGroupDir(t, "hostile", false)
	want := "grouped        18 confirmed candidates are counted on their own because their class, route or title cannot be shown as recorded.\n"
	if !strings.Contains(out, want) {
		t.Errorf("output lacks %q", want)
	}
	if i, j := strings.Index(out, runfs.GroupKeyNote), strings.Index(out, want); i < 0 || j < i {
		t.Error("the refused note is not under the key note")
	}
	for _, name := range []string{"mixed", "many", "noevents", "none"} {
		if strings.Contains(replayGroupDir(t, name, false), "counted on their own") {
			t.Errorf("%s: a refused note with none refused", name)
		}
	}
}

// TestRecordedCourse: with no events.jsonl, a plain replay prints the
// run's duration, each stage's status and duration, and the usage and
// budget as run.json records them; a value run.json lacks is "—" or left
// out, never made up.
func TestRecordedCourse(t *testing.T) {
	out := replayGroupDir(t, "noevents", false)
	for _, want := range []string{
		"                   duration       1m7s\n",
		"   0:02  sandbox   complete       2.0s\n",
		"   0:39  attack    complete       30.0s\n",
		"   1:06  report    complete       2.0s\n",
		"                   budget         final  $0.0123 of $0.5000 (estimated from configured prices)  LLM calls 12  tokens 41210 in, 3120 out\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "started") {
		t.Error("a recorded stage printed a started line, as if replayed")
	}

	// A manifest with gaps: no end for the run or for a stage, a stage
	// that never ran, one with no status, and an end before its start.
	dir := t.TempDir()
	run := `{"run_id":"r","manifest":{"started":"2026-12-01T09:00:00Z","stages":[` +
		`{"stage":"sandbox","status":"complete","started":"2026-12-01T09:00:00Z","ended":"2026-12-01T09:00:02Z"},` +
		`{"stage":"recon","status":"failed","started":"2026-12-01T09:00:03Z","detail":"scanner missing"},` +
		`{"stage":"oracle","status":"pending"},` +
		`{"stage":"attack","started":"2026-12-01T09:00:09Z","ended":"2026-12-01T09:00:05Z"}]},` +
		`"usage":{"usd":0,"llm_calls":0},"confirmed":[]}`
	if err := os.WriteFile(filepath.Join(dir, "run.json"), []byte(run), 0o600); err != nil {
		t.Fatal(err)
	}
	j, err := LoadRunJSON(dir)
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	r := New(&buf, false)
	r.UseRunJSON(j)
	r.Recorded()
	r.Close()
	got := buf.String()
	for _, want := range []string{
		"                   duration       —\n",
		"   0:02  sandbox   complete       2.0s\n",
		"         recon     failed         scanner missing\n",
		"         oracle    pending\n",
		"   0:05  attack    —\n", // its recorded end; no duration, as it ends before it starts
		"                   budget         final  $0 (estimated from configured prices)  LLM calls 0  tokens 0 in, 0 out\n",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("output lacks %q:\n%s", want, got)
		}
	}

	// No start: no duration for the run, and none of its times shown.
	// A year-9999 end saturates its span: unknown, not a duration. A
	// stage listed twice is printed twice, as every view lists it.
	got = recordedOf(t, `{"run_id":"r","manifest":{"ended":"2026-12-01T09:01:07Z","stages":[`+
		`{"stage":"attack","status":"complete","started":"2026-12-01T09:00:09Z","ended":"9999-12-31T23:59:59Z"},`+
		`{"stage":"attack","status":"complete","started":"2026-12-01T09:00:09Z","ended":"2026-12-01T09:00:39Z"}]},"confirmed":[]}`)
	for _, want := range []string{
		"                   duration       —\n",
		"         attack    complete\n",
		"         attack    complete       30.0s\n",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("no start: output lacks %q:\n%s", want, got)
		}
	}
	got = recordedOf(t, `{"run_id":"r","manifest":{"started":"2026-12-01T09:00:00Z","ended":"9999-12-31T23:59:59Z","stages":[`+
		`{"stage":"attack","status":"complete","started":"2026-12-01T09:00:09Z","ended":"9999-12-31T23:59:59Z"}]},"confirmed":[]}`)
	for _, want := range []string{
		"                   duration       —\n",
		"         attack    complete\n",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("year 9999: output lacks %q:\n%s", want, got)
		}
	}
	if strings.Contains(got, "2562047") {
		t.Errorf("a saturated span printed as a duration:\n%s", got)
	}
}

// recordedOf is what Recorded and Close print for a run.json of raw.
func recordedOf(t *testing.T, raw string) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "run.json"), []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	j, err := LoadRunJSON(dir)
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	r := New(&buf, false)
	r.UseRunJSON(j)
	r.Recorded()
	r.Close()
	return buf.String()
}
