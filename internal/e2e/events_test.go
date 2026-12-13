//go:build integration

package e2e

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/core"
	"github.com/hoangharry-tm/ZeroTrust.sh/internal/pipeline"
)

// The events seam is one-way: whatever the sink does, the run must reach the
// same outcome. These tests run the full vulnapp pipeline with no sink, a
// recording sink, a panicking sink and a sink that blocks forever, and
// require the same run.json (timings and run identity aside), the same
// confirmed findings, and a well-formed events.jsonl.

// runDeadline bounds one hostile-sink run: a deadlock fails loudly here
// rather than at the suite's -timeout.
const runDeadline = 20 * time.Minute

type recordingSink struct {
	mu  sync.Mutex
	got []core.Event
}

func (s *recordingSink) Emit(ev core.Event) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.got = append(s.got, ev)
}

func (s *recordingSink) all() []core.Event {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]core.Event(nil), s.got...)
}

// panickingSink panics on every event.
type panickingSink struct{}

func (panickingSink) Emit(core.Event) { panic("observer bug") }

// blockingSink never returns from Emit until the test ends.
type blockingSink struct{ release chan struct{} }

func (s blockingSink) Emit(core.Event) { <-s.release }

// runWithDeadline runs the vulnapp fixture with sink, crashing the test
// binary with every goroutine's stack if the run does not return in time.
func runWithDeadline(t *testing.T, sink core.EventSink) pipeline.Result {
	t.Helper()
	watchdog := time.AfterFunc(runDeadline, func() {
		buf := make([]byte, 1<<20)
		n := runtime.Stack(buf, true)
		panic(fmt.Sprintf("pipeline run with a %T sink did not return within %s (deadlock?)\n%s", sink, runDeadline, buf[:n]))
	})
	defer watchdog.Stop()
	res, _ := runFixtureWithEvents(t, "vulnapp", sink)
	return res
}

func TestE2EEventsDoNotChangeTheRun(t *testing.T) {
	base := runWithDeadline(t, nil)
	if base.ExitCode() != 0 {
		dumpManifest(t, base)
		t.Fatalf("baseline (no sink) exit code = %d, want 0", base.ExitCode())
	}
	wantRun := normalizedRunJSON(t, base)
	wantFindings := findingSummary(base.Confirmed)
	if len(wantFindings) != 6 {
		t.Fatalf("baseline confirmed %d findings, want the 6 seeded vulns", len(wantFindings))
	}

	rec := &recordingSink{}
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	cases := []struct {
		name string
		sink core.EventSink
	}{
		{"recording", rec},
		{"panicking", panickingSink{}},
		{"blocking", blockingSink{release: release}},
	}
	for _, c := range cases {
		res := runWithDeadline(t, c.sink)
		if res.ExitCode() != base.ExitCode() || res.Overall != base.Overall {
			dumpManifest(t, res)
			t.Errorf("%s sink: exit %d overall %s, want %d %s", c.name, res.ExitCode(), res.Overall, base.ExitCode(), base.Overall)
		}
		got := normalizedRunJSON(t, res)
		// The fields a benchmark reads, named explicitly so a mismatch says which.
		for _, key := range []string{"usage", "stop_reason", "overall", "candidate_count", "confirmed_count"} {
			if !reflect.DeepEqual(got[key], wantRun[key]) {
				t.Errorf("%s sink: run.json %s = %v, want %v", c.name, key, got[key], wantRun[key])
			}
		}
		if g, w := verdicts(got), verdicts(wantRun); !reflect.DeepEqual(g, w) {
			t.Errorf("%s sink: unconfirmed verdicts = %v, want %v", c.name, g, w)
		}
		if !reflect.DeepEqual(got, wantRun) {
			gb, _ := json.MarshalIndent(got, "", " ")
			wb, _ := json.MarshalIndent(wantRun, "", " ")
			t.Errorf("%s sink changed run.json (normalized):\n got %s\nwant %s", c.name, gb, wb)
		}
		if g := findingSummary(res.Confirmed); !slices.Equal(g, wantFindings) {
			t.Errorf("%s sink: confirmed findings = %v, want %v", c.name, g, wantFindings)
		}

		evs := assertEventsFile(t, res)
		switch c.name {
		case "recording":
			got := rec.all()
			if len(got) != len(evs) {
				t.Errorf("recording sink got %d events, events.jsonl has %d", len(got), len(evs))
			}
			for i := 0; i < len(got) && i < len(evs); i++ {
				if got[i].Seq != evs[i].Seq || got[i].Kind != evs[i].Kind {
					t.Errorf("recording sink event %d = %d/%s, events.jsonl has %d/%s", i, got[i].Seq, got[i].Kind, evs[i].Seq, evs[i].Kind)
					break
				}
			}
		case "panicking":
			if !slices.ContainsFunc(evs, func(ev core.Event) bool {
				return ev.Kind == core.EventWarning && strings.Contains(ev.Detail, "panicked")
			}) {
				t.Error("panicking sink: events.jsonl records no warning about the recovered sink panics")
			}
		}
	}
}

// assertEventsFile parses events.jsonl and checks it is Seq-ordered, has one
// stage_started and stage_ended per stage, and one candidate_submitted and
// one oracle_verdict per candidate, with matching IDs.
func assertEventsFile(t *testing.T, res pipeline.Result) []core.Event {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(res.Dir, "events.jsonl"))
	if err != nil {
		t.Fatalf("read events.jsonl: %v", err)
	}
	var evs []core.Event
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(make([]byte, 0, 64*1024), 1<<20)
	for sc.Scan() {
		var ev core.Event
		if err := json.Unmarshal(sc.Bytes(), &ev); err != nil {
			t.Fatalf("events.jsonl line does not parse: %v: %q", err, sc.Text())
		}
		evs = append(evs, ev)
	}
	if err := sc.Err(); err != nil {
		t.Fatalf("scan events.jsonl: %v", err)
	}
	started, ended := map[string]int{}, map[string]int{}
	submitted, judged := map[string]bool{}, map[string]string{}
	for i, ev := range evs {
		if ev.Seq != uint64(i+1) {
			t.Fatalf("events.jsonl line %d: seq = %d, want %d", i+1, ev.Seq, i+1)
		}
		switch ev.Kind {
		case core.EventStageStarted:
			started[ev.Stage]++
		case core.EventStageEnded:
			ended[ev.Stage]++
		case core.EventCandidateSubmitted:
			submitted[ev.CandidateID] = true
		case core.EventOracleVerdict:
			judged[ev.CandidateID] = ev.Verdict
		}
	}
	for _, st := range res.Manifest.Stages {
		if started[string(st.Stage)] != 1 || ended[string(st.Stage)] != 1 {
			t.Errorf("stage %s: %d stage_started and %d stage_ended events, want 1 each", st.Stage, started[string(st.Stage)], ended[string(st.Stage)])
		}
	}
	if len(judged) != res.CandidateCount || len(submitted) != res.CandidateCount {
		t.Errorf("oracle_verdict for %d and candidate_submitted for %d candidates, want %d each", len(judged), len(submitted), res.CandidateCount)
	}
	confirmed := 0
	for id, v := range judged {
		if !submitted[id] {
			t.Errorf("oracle_verdict for %s has no candidate_submitted with that ID", id)
		}
		if v == string(core.VerdictConfirmed) {
			confirmed++
		}
	}
	if confirmed != len(res.Confirmed) {
		t.Errorf("confirmed oracle_verdict events = %d, want %d", confirmed, len(res.Confirmed))
	}
	return evs
}

// normalizedRunJSON reads run.json and removes what legitimately differs
// between two runs of the same fixture: the run ID, the per-run copy of the
// source tree, wall-clock times, and the candidates' submission order.
func normalizedRunJSON(t *testing.T, res pipeline.Result) map[string]any {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(res.Dir, "run.json"))
	if err != nil {
		t.Fatalf("read run.json: %v", err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatalf("parse run.json: %v", err)
	}
	settings, _ := m["settings"].(map[string]any)
	src, _ := settings["target_dir"].(string)
	var walk func(v any) any
	walk = func(v any) any {
		switch x := v.(type) {
		case map[string]any:
			for _, k := range []string{"started", "ended", "run_id"} {
				delete(x, k)
			}
			for k, e := range x {
				x[k] = walk(e)
			}
			return x
		case []any:
			for i, e := range x {
				x[i] = walk(e)
			}
			return x
		case string:
			if src != "" {
				x = strings.ReplaceAll(x, src, "<SRC>")
			}
			return strings.ReplaceAll(x, res.RunID, "<RUN>")
		default:
			return v
		}
	}
	m = walk(m).(map[string]any)
	// The scripted team submits a class's real finding and its decoy as
	// parallel tool calls in one turn, and ADK runs parallel calls
	// concurrently, so submission order (and with it each candidate's
	// <run-id>-NNN and PoC path) varies from run to run with or without a
	// sink. Compare the candidate lists by title instead.
	for _, key := range []string{"confirmed", "unconfirmed_candidates"} {
		list, _ := m[key].([]any)
		for _, e := range list {
			if rec, ok := e.(map[string]any); ok {
				delete(rec, "id")
				delete(rec, "poc_path")
			}
		}
		slices.SortFunc(list, func(a, b any) int {
			at, _ := a.(map[string]any)["title"].(string)
			bt, _ := b.(map[string]any)["title"].(string)
			return strings.Compare(at, bt)
		})
	}
	return m
}

// verdicts maps each unconfirmed candidate's title to its verdict.
func verdicts(run map[string]any) map[string]string {
	out := map[string]string{}
	list, _ := run["unconfirmed_candidates"].([]any)
	for _, u := range list {
		rec, _ := u.(map[string]any)
		title, _ := rec["title"].(string)
		v, _ := rec["verdict"].(string)
		out[title] = v
	}
	return out
}

// findingSummary renders each confirmed finding's stable identity (not its
// per-run tokens), sorted.
func findingSummary(fs []core.Finding) []string {
	out := make([]string, 0, len(fs))
	for _, f := range fs {
		out = append(out, fmt.Sprintf("%s|%s|%s|%s|%s|%v", f.Class, f.Title, f.Severity, f.CWE, f.Location.Route, evidenceKinds(f)))
	}
	slices.Sort(out)
	return out
}
