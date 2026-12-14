package plain

import (
	"bytes"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/ui/events"
	"github.com/hoangharry-tm/ZeroTrust.sh/internal/ui/runfs"
)

// confirmedWord matches the CONFIRMED verdict word, not UNCONFIRMED.
var confirmedWord = regexp.MustCompile(`\bCONFIRMED\b`)

func writeRunJSON(t *testing.T, v any) string {
	t.Helper()
	dir := t.TempDir()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "run.json"), b, 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

// candidateEvents submits id with title, then, if verdict is set, an
// oracle verdict for it.
func candidateEvents(id, title, verdict string) []events.Event {
	t0 := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	evs := []events.Event{{Kind: events.EventCandidateSubmitted, Time: t0, Stage: "attack", CandidateID: id, Class: "injection", Title: title, Method: "GET", Route: "/" + id}}
	if verdict != "" {
		evs = append(evs, events.Event{Kind: events.EventOracleVerdict, Time: t0.Add(time.Second), Stage: "confirm", CandidateID: id, Class: "injection", Oracle: "canary", Verdict: verdict, Detail: "canary seen"})
	}
	return evs
}

// replayWith renders evs as a replay of the run directory dir.
func replayWith(t *testing.T, dir string, evs []events.Event, color bool) string {
	t.Helper()
	j, err := LoadRunJSON(dir)
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	r := New(&buf, color)
	r.UseRunJSON(j)
	for _, e := range evs {
		r.Handle(e)
	}
	r.Close()
	return buf.String()
}

// TestReplayFollowsRunJSON: the events confirm "o" and "other"; run.json
// confirms only "other" and lists "o" as unconfirmed, or does not list it.
// No line prints CONFIRMED for "o", the CONFIRMED lines and the closing
// count are run.json's, and an unlisted "o" gets no verdict line and the
// shared orphan note.
func TestReplayFollowsRunJSON(t *testing.T) {
	oLine := regexp.MustCompile(`canary +title-o( |\n|$)`)
	for _, listedO := range []bool{true, false} {
		name := "o unconfirmed in run.json"
		if !listedO {
			name = "o not in run.json"
		}
		t.Run(name, func(t *testing.T) {
			run := map[string]any{"run_id": "r1", "confirmed": []map[string]any{{"id": "other"}}}
			total := "1"
			if listedO {
				run["unconfirmed_candidates"] = []map[string]any{{"id": "o", "verdict": "unconfirmed"}}
				total = "2"
			}
			dir := writeRunJSON(t, run)
			evs := append(candidateEvents("o", "title-o", "confirmed"), candidateEvents("other", "title-other", "confirmed")...)
			out := replayWith(t, dir, evs, false)
			confirmedLines := 0
			for _, l := range strings.Split(out, "\n") {
				if confirmedWord.MatchString(l) {
					confirmedLines++
					if oLine.MatchString(l) {
						t.Errorf("o printed as CONFIRMED: %q", l)
					}
				}
			}
			if confirmedLines != 1 {
				t.Errorf("%d CONFIRMED lines, run.json confirms 1:\n%s", confirmedLines, out)
			}
			if !strings.Contains(out, "run.json       1 confirmed of "+total+" candidates") {
				t.Errorf("closing count is not run.json's:\n%s", out)
			}
			// The events' oracle is not kept beside run.json's verdict:
			// the column names a confirming oracle only (runfs.ConfirmingOracle).
			unconfirmedO := regexp.MustCompile(`UNCONFIRMED +injection +- +title-o`)
			if got := unconfirmedO.MatchString(out); got != listedO {
				t.Errorf("o's UNCONFIRMED line present = %v, want %v:\n%s", got, listedO, out)
			}
			if got := strings.Contains(out, "note           "+runfs.OrphanNote([]string{"o"})); got == listedO {
				t.Errorf("orphan note present = %v, want %v:\n%s", got, !listedO, out)
			}
			if !listedO && oLine.MatchString(out) {
				t.Errorf("an unlisted candidate got a verdict line:\n%s", out)
			}
		})
	}
}

// TestReplayRunJSONRules: an unconfirmed entry whose verdict reads
// "confirmed" prints UNKNOWN; an ID in both lists prints its unconfirmed
// entry's verdict; a repeated ID keeps its first entry; the shared notes
// are printed once each, sanitised, one line each, with no colour codes
// when colour is off.
func TestReplayRunJSONRules(t *testing.T) {
	hostile := "o\x1b[2J\n\u202eX"
	dir := writeRunJSON(t, map[string]any{"run_id": "r1",
		"confirmed": []map[string]any{{"id": "d"}, {"id": "c"}, {"id": "c"}},
		"unconfirmed_candidates": []map[string]any{
			{"id": "k", "verdict": "confirmed"}, {"id": "d", "verdict": "error"},
			{"id": "u", "verdict": "not_evaluated"}, {"id": "u", "verdict": "unconfirmed"}}})
	var evs []events.Event
	for _, id := range []string{"k", "d", "c", "u", hostile} {
		evs = append(evs, candidateEvents(id, "title-"+id[:1], "confirmed")...)
	}
	out := replayWith(t, dir, evs, false)
	for _, want := range []*regexp.Regexp{
		regexp.MustCompile(`UNKNOWN +verdict="confirmed" +injection +- +title-k`),
		regexp.MustCompile(`ERROR +injection +- +title-d`),
		regexp.MustCompile(`CONFIRMED +injection +canary +title-c`),
		regexp.MustCompile(`NOT EVALUATED +injection +- +title-u`),
	} {
		if !want.MatchString(out) {
			t.Errorf("missing %s:\n%s", want, out)
		}
	}
	if n := len(confirmedWord.FindAllString(out, -1)); n != 1 {
		t.Errorf("%d CONFIRMED words, run.json confirms 1 (c):\n%s", n, out)
	}
	for _, want := range []string{
		runfs.RepeatNote([]string{"c", "u"}),
		runfs.ContradictionNote([]string{"d"}),
		"1 candidate(s) in events.jsonl are not in run.json and are not listed as findings: ",
		"run.json       1 confirmed of 4 candidates",
	} {
		if strings.Count(out, want) != 1 {
			t.Errorf("want %q once:\n%s", want, out)
		}
	}
	if strings.ContainsAny(out, "\x1b\u202e") {
		t.Errorf("raw escape or bidi control in the output:\n%q", out)
	}
	for _, l := range strings.Split(out, "\n") {
		if strings.HasPrefix(l, "X") {
			t.Errorf("the hostile ID broke a note onto a new line: %q", l)
		}
	}
}

// TestLoadRunJSONErrors: a missing run.json is fs.ErrNotExist and a corrupt
// one an *runfs.InvalidRunJSON, so the replay falls back to the events' verdicts.
func TestLoadRunJSONErrors(t *testing.T) {
	if _, err := LoadRunJSON(t.TempDir()); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("missing run.json: %v", err)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "run.json"), []byte(`{"confirmed":[`), 0o600); err != nil {
		t.Fatal(err)
	}
	var bad *runfs.InvalidRunJSON
	if _, err := LoadRunJSON(dir); !errors.As(err, &bad) || !strings.Contains(err.Error(), "not valid JSON") {
		t.Errorf("corrupt run.json: %v", err)
	}
}

// TestReplayNamesRunJSONOnlyFindings: run.json confirms "x" and lists "y"
// as error, and no event names either. Close prints one line for each,
// with run.json's verdict, so every finding the count includes is named.
func TestReplayNamesRunJSONOnlyFindings(t *testing.T) {
	dir := writeRunJSON(t, map[string]any{"run_id": "r1",
		"confirmed":              []map[string]any{{"id": "a"}, {"id": "x", "class": "ssrf", "title": "title-x"}},
		"unconfirmed_candidates": []map[string]any{{"id": "y", "class": "xss", "title": "title-y", "verdict": "error"}, {"id": "z", "verdict": "confirmed"}}})
	out := replayWith(t, dir, candidateEvents("a", "title-a", "confirmed"), false)
	for _, want := range []*regexp.Regexp{
		regexp.MustCompile(`(?m)^ +CONFIRMED +ssrf +- +title-x$`),
		regexp.MustCompile(`(?m)^ +ERROR +xss +- +title-y$`),
		regexp.MustCompile(`(?m)^ +UNKNOWN +verdict="confirmed" +- +- +z$`),
		regexp.MustCompile(`CONFIRMED +injection +canary +title-a`),
	} {
		if !want.MatchString(out) {
			t.Errorf("missing %s:\n%s", want, out)
		}
	}
	if n := len(confirmedWord.FindAllString(out, -1)); n != 2 {
		t.Errorf("%d CONFIRMED lines, want run.json's 2:\n%s", n, out)
	}
	if strings.Count(out, "title-a") != 2 { // its submitted and verdict lines, no third
		t.Errorf("a, which the events name, was printed again:\n%s", out)
	}
	if !strings.Contains(out, "2 confirmed of 4 candidates") {
		t.Errorf("count:\n%s", out)
	}
}

// TestOrphanNoteKeysOnTheFullID: two orphan IDs that share their first
// runfs.MaxNoteBytes bytes are two candidates, as the TUI and report.html
// count them, not one.
func TestOrphanNoteKeysOnTheFullID(t *testing.T) {
	dir := writeRunJSON(t, map[string]any{"run_id": "r1"})
	long := strings.Repeat("p", runfs.MaxNoteBytes)
	evs := append(candidateEvents(long+"-1", "", "confirmed"), candidateEvents(long+"-2", "", "confirmed")...)
	out := replayWith(t, dir, evs, false)
	if !strings.Contains(out, "note           2 candidate(s) in events.jsonl are not in run.json") {
		t.Errorf("the orphan note does not count 2:\n%.300s", out)
	}
}

// TestReplayNamesFindingsWithoutVerdictEvents: run.json confirms X and Y
// and lists U as error; the events submit X and U and name Y only on a
// tool call, with no verdict event at all. Each still gets a verdict line
// with run.json's verdict, since an event that prints no verdict line
// does not name a finding's verdict.
func TestReplayNamesFindingsWithoutVerdictEvents(t *testing.T) {
	dir := writeRunJSON(t, map[string]any{"run_id": "r1",
		"confirmed":              []map[string]any{{"id": "X", "title": "title-x"}, {"id": "Y", "title": "title-y"}},
		"unconfirmed_candidates": []map[string]any{{"id": "U", "title": "title-u", "verdict": "error"}}})
	evs := append(candidateEvents("X", "title-x", ""), candidateEvents("U", "title-u", "")...)
	evs = append(evs, events.Event{Kind: events.EventToolCalled, Time: evs[0].Time, Stage: "attack", Agent: "a", Tool: "http_request", CandidateID: "Y"})
	out := replayWith(t, dir, evs, false)
	for _, want := range []*regexp.Regexp{
		regexp.MustCompile(`(?m)^ +CONFIRMED +- +- +title-x$`),
		regexp.MustCompile(`(?m)^ +CONFIRMED +- +- +title-y$`),
		regexp.MustCompile(`(?m)^ +ERROR +- +- +title-u$`),
	} {
		if !want.MatchString(out) {
			t.Errorf("missing %s:\n%s", want, out)
		}
	}
	if n := len(confirmedWord.FindAllString(out, -1)); n != 2 || !strings.Contains(out, "2 confirmed of 3 candidates") {
		t.Errorf("%d CONFIRMED lines against run.json's 2 of 3:\n%s", n, out)
	}
}

// TestPlainNoteCap: a note is cut at 2048 bytes, the cap every view uses.
func TestPlainNoteCap(t *testing.T) {
	if runfs.MaxNoteBytes != 2048 {
		t.Fatalf("runfs.MaxNoteBytes = %d, want 2048", runfs.MaxNoteBytes)
	}
	dir := writeRunJSON(t, map[string]any{"run_id": "r1"})
	out := replayWith(t, dir, candidateEvents(strings.Repeat("q", 5000), "", ""), false)
	m := regexp.MustCompile(`(?m)^ +note +(.*)$`).FindStringSubmatch(out)
	if m == nil || len(m[1]) > 2048 || len(m[1]) < 2040 {
		t.Errorf("note of %d bytes, want cut at 2048", len(m[1]))
	}
}
