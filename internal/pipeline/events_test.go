package pipeline

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/agent"
	"github.com/hoangharry-tm/ZeroTrust.sh/internal/core"
)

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

type panickingSink struct{}

func (panickingSink) Emit(core.Event) { panic("observer bug") }

// blockingSink blocks forever (until the test ends).
type blockingSink struct{ release chan struct{} }

func (s blockingSink) Emit(core.Event) { <-s.release }

// eventsRuntime is a fresh fake runtime with one recon gap, one candidate the
// canary oracle confirms and one it does not.
func eventsRuntime(cfg Config) *fakeRuntime {
	return &fakeRuntime{
		recon: core.ContextPack{Mode: cfg.ContextMode, Gaps: []string{"gitleaks not installed"}},
		oracles: Oracles{Confirmers: map[core.OracleKind]core.Oracle{core.OracleCanary: &fakeOracle{
			kind:  core.OracleCanary,
			steps: []oracleStep{{verdict: core.VerdictConfirmed}, {verdict: core.VerdictUnconfirmed}},
		}}},
		attackRes: agent.Result{
			Findings: []core.Finding{candidate(core.ClassInjection, "sqli"), candidate(core.ClassInjection, "decoy")},
			Usage:    agent.Usage{LLMCalls: 3, PromptTokens: 100, OutputTokens: 20, USD: 0.01},
			Stopped:  "",
		},
		meta: Meta{EntryService: "web", EntryPort: 8000},
	}
}

func readEvents(t *testing.T, dir string) []core.Event {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, "events.jsonl"))
	if err != nil {
		t.Fatalf("read events.jsonl: %v", err)
	}
	var out []core.Event
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(make([]byte, 0, 64*1024), 1<<20)
	for sc.Scan() {
		var ev core.Event
		if err := json.Unmarshal(sc.Bytes(), &ev); err != nil {
			t.Fatalf("parse events.jsonl line %q: %v", sc.Text(), err)
		}
		out = append(out, ev)
	}
	return out
}

func TestRunWritesEventsJSONL(t *testing.T) {
	cfg := baseCfg(t)
	sink := &recordingSink{}
	cfg.Events = sink
	res, err := runWith(context.Background(), cfg, eventsRuntime(cfg))
	if err != nil {
		t.Fatalf("runWith: %v", err)
	}
	evs := readEvents(t, res.Dir)
	started, ended := map[string]int{}, map[string]int{}
	verdicts := map[string]core.Event{}
	gaps := 0
	for i, ev := range evs {
		if ev.Seq != uint64(i+1) {
			t.Fatalf("event %d: seq = %d, want %d", i, ev.Seq, i+1)
		}
		switch ev.Kind {
		case core.EventStageStarted:
			started[ev.Stage]++
		case core.EventStageEnded:
			ended[ev.Stage]++
		case core.EventOracleVerdict:
			verdicts[ev.CandidateID] = ev
		case core.EventGap:
			gaps++
		}
	}
	for _, st := range res.Manifest.Stages {
		if started[string(st.Stage)] != 1 || ended[string(st.Stage)] != 1 {
			t.Errorf("stage %s: started %d, ended %d, want 1/1", st.Stage, started[string(st.Stage)], ended[string(st.Stage)])
		}
	}
	if gaps != 1 {
		t.Errorf("gap events = %d, want 1 (the recon gap)", gaps)
	}
	if v := verdicts["testrun-001-001"]; v.Verdict != "confirmed" || v.Oracle != "canary" {
		t.Errorf("verdict for 001 = %+v, want confirmed by canary", v)
	}
	// The canary oracle ran and refuted the decoy, so it is unconfirmed even
	// though the OOB oracle is not wired; the detail keeps the skip note.
	if v := verdicts["testrun-001-002"]; v.Verdict != "unconfirmed" || !strings.Contains(v.Detail, "oob oracle not wired") {
		t.Errorf("verdict for 002 = %+v, want unconfirmed with the oracle notes", v)
	}
	if len(verdicts) != res.CandidateCount {
		t.Errorf("oracle_verdict events = %d, want one per candidate (%d)", len(verdicts), res.CandidateCount)
	}
	// The sink saw the same stream the record holds.
	got := sink.all()
	if len(got) != len(evs) {
		t.Fatalf("sink got %d events, events.jsonl has %d", len(got), len(evs))
	}
	for i := range got {
		if got[i].Seq != evs[i].Seq || got[i].Kind != evs[i].Kind {
			t.Errorf("sink event %d = %+v, want %+v", i, got[i], evs[i])
		}
	}
}

// TestRunOutcomeIndependentOfSink pins the one-way rule at the pipeline
// level: with no sink, a recording sink, a panicking sink or a sink that
// blocks forever, run.json is byte-identical (the fake clock makes timings
// deterministic) and the run completes.
func TestRunOutcomeIndependentOfSink(t *testing.T) {
	release := make(chan struct{})
	defer close(release)
	sinks := map[string]core.EventSink{
		"recording": &recordingSink{},
		"panicking": panickingSink{},
		"blocking":  blockingSink{release: release},
	}
	run := func(sink core.EventSink) []byte {
		cfg := baseCfg(t)
		cfg.Events = sink
		res, err := runWith(context.Background(), cfg, eventsRuntime(cfg))
		if err != nil {
			t.Fatalf("runWith: %v", err)
		}
		b, err := os.ReadFile(filepath.Join(res.Dir, "run.json"))
		if err != nil {
			t.Fatalf("read run.json: %v", err)
		}
		// The target dir is a fresh temp dir per run; blank it.
		var m map[string]any
		if err := json.Unmarshal(b, &m); err != nil {
			t.Fatalf("parse run.json: %v", err)
		}
		m["settings"].(map[string]any)["target_dir"] = ""
		out, _ := json.Marshal(m)
		return out
	}
	want := run(nil)
	for name, sink := range sinks {
		if got := run(sink); !bytes.Equal(got, want) {
			t.Errorf("%s sink changed run.json:\n got %s\nwant %s", name, got, want)
		}
	}
}

// TestZeroTrafficGapIsAGapEvent: the zero-traffic attack gap is appended to
// run.json's attack_gaps after the engine's own gaps, and each of them is
// published as exactly one gap event, in that order. Emitting is all that
// changes: run.json (its attack_gaps contents and order, the stage statuses
// and detail) is what it was before the gap was published, and is the same
// with or without a sink.
func TestZeroTrafficGapIsAGapEvent(t *testing.T) {
	const engineGap = "oob listener not wired"
	run := func(sink core.EventSink) (Result, []byte) {
		cfg := baseCfg(t)
		cfg.Events = sink
		h := newFakeHarness()
		h.proxyEntries = nil // the attack sent the target nothing
		rt := &fakeRuntime{
			recon:     core.ContextPack{Mode: cfg.ContextMode},
			harness:   h,
			oracles:   Oracles{Confirmers: map[core.OracleKind]core.Oracle{}},
			attackRes: agent.Result{Gaps: []string{engineGap}},
		}
		res, err := runWith(context.Background(), cfg, rt)
		if err != nil {
			t.Fatalf("runWith: %v", err)
		}
		b, err := os.ReadFile(filepath.Join(res.Dir, "run.json"))
		if err != nil {
			t.Fatalf("read run.json: %v", err)
		}
		var m map[string]any
		if err := json.Unmarshal(b, &m); err != nil {
			t.Fatalf("parse run.json: %v", err)
		}
		m["settings"].(map[string]any)["target_dir"] = "" // a fresh temp dir per run
		out, _ := json.Marshal(m)
		return res, out
	}

	res, withSink := run(&recordingSink{})
	_, noSink := run(nil)
	if !bytes.Equal(withSink, noSink) {
		t.Errorf("a sink changed run.json:\n got %s\nwant %s", withSink, noSink)
	}

	// What run.json recorded before the gap was published as an event.
	var rec struct {
		AttackGaps []string `json:"attack_gaps"`
	}
	readRunJSON(t, res, &rec)
	if want := []string{engineGap, gapZeroAttackTraffic}; !slices.Equal(rec.AttackGaps, want) {
		t.Errorf("attack_gaps = %q, want %q", rec.AttackGaps, want)
	}
	if got := stageStatus(t, res, core.StageAttack); got != core.StatusPartial {
		t.Errorf("attack stage = %s, want partial", got)
	}
	if got, want := stageDetail(t, res, core.StageAttack), joinNotes(nonEmpty("", gapZeroAttackTraffic)); got != want {
		t.Errorf("attack detail = %q, want %q", got, want)
	}
	if res.Overall != core.StatusPartial || res.ExitCode() != 2 {
		t.Errorf("overall=%s exit=%d, want partial/2", res.Overall, res.ExitCode())
	}

	var gaps []string
	for _, ev := range readEvents(t, res.Dir) {
		if ev.Kind == core.EventGap && ev.Stage == string(core.StageAttack) {
			gaps = append(gaps, ev.Detail)
		}
	}
	if want := []string{engineGap, gapZeroAttackTraffic}; !slices.Equal(gaps, want) {
		t.Errorf("attack gap events = %q, want exactly %q", gaps, want)
	}
}

// TestRunConfirmPanicStillEmitsVerdicts: a panic inside confirmation leaves
// every candidate in run.json with verdict error; events.jsonl must carry the
// same verdicts, once each.
func TestRunConfirmPanicStillEmitsVerdicts(t *testing.T) {
	cfg := baseCfg(t)
	rt := eventsRuntime(cfg)
	rt.oracles = Oracles{Confirmers: map[core.OracleKind]core.Oracle{core.OracleCanary: panicOracle{kind: core.OracleCanary}}}
	res, err := runWith(context.Background(), cfg, rt)
	if err == nil {
		t.Fatal("runWith err = nil, want the recovered confirm panic")
	}
	b, rerr := os.ReadFile(filepath.Join(res.Dir, "run.json"))
	if rerr != nil {
		t.Fatalf("read run.json: %v", rerr)
	}
	var rj struct {
		Unconfirmed []struct {
			ID      string `json:"id"`
			Verdict string `json:"verdict"`
		} `json:"unconfirmed_candidates"`
	}
	if err := json.Unmarshal(b, &rj); err != nil {
		t.Fatalf("parse run.json: %v", err)
	}
	if len(rj.Unconfirmed) != 2 {
		t.Fatalf("run.json lists %d unconfirmed candidates, want 2", len(rj.Unconfirmed))
	}
	verdicts := map[string][]string{}
	for _, ev := range readEvents(t, res.Dir) {
		if ev.Kind == core.EventOracleVerdict {
			verdicts[ev.CandidateID] = append(verdicts[ev.CandidateID], ev.Verdict)
		}
	}
	for _, u := range rj.Unconfirmed {
		if got := verdicts[u.ID]; len(got) != 1 || got[0] != u.Verdict {
			t.Errorf("%s: oracle_verdict events %v, want exactly one %q as in run.json", u.ID, got, u.Verdict)
		}
	}
	if len(verdicts) != len(rj.Unconfirmed) {
		t.Errorf("oracle_verdict for %d candidates, want %d", len(verdicts), len(rj.Unconfirmed))
	}
}
