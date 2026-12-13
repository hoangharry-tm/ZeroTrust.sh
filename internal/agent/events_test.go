package agent

import (
	"context"
	"errors"
	"reflect"
	"sync"
	"testing"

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

// runSSRF runs the scripted SSRF attack with the given sink.
func runSSRF(t *testing.T, sink core.EventSink) (Result, error) {
	t.Helper()
	src := t.TempDir()
	writeFile(t, src, "app.py", "import requests\ndef fetch(u):\n    return requests.get(u).text\n")
	e, err := NewEngine(EngineConfig{
		Model:   NewFakeModel("scripted-ssrf", ssrfScript()...),
		Sandbox: &fakeSandbox{base: "http://target.internal:8080", resp: core.HTTPResponse{Status: 200, Body: []byte("ok")}},
		OOB:     &fakeOOB{token: fakeOOBToken},
		Target:  core.Target{SourceDir: src},
		Mode:    core.ContextSource,
		Budget:  BudgetConfig{DefaultPrice: ModelPrice{InputPerMTok: 1.0, OutputPerMTok: 2.0}},
		Events:  sink,
		RunID:   "run1",
	})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	return e.Attack(context.Background(), core.ContextPack{Mode: core.ContextSource})
}

func TestEngineEmitsAttackEvents(t *testing.T) {
	sink := &recordingSink{}
	res, err := runSSRF(t, sink)
	if err != nil {
		t.Fatalf("Attack: %v", err)
	}
	evs := sink.all()
	count := map[core.EventKind]int{}
	agents := map[string]bool{}
	var lastTick *core.Usage
	var sawHTTP bool
	for _, ev := range evs {
		count[ev.Kind]++
		if ev.Stage != "attack" {
			t.Errorf("%s event stage = %q, want attack", ev.Kind, ev.Stage)
		}
		switch ev.Kind {
		case core.EventAgentInvoked:
			agents[ev.Agent] = true
		case core.EventBudgetTick:
			lastTick = ev.Usage
		case core.EventToolReturned:
			if ev.Tool == toolHTTPRequest {
				sawHTTP = ev.Method == "GET" && ev.HTTPStatus == 200 && ev.Route != ""
			}
		case core.EventCandidateSubmitted:
			if ev.CandidateID != "run1-001" || ev.Class != "ssrf" || ev.Agent != "exploit-ssrf-0" {
				t.Errorf("candidate_submitted = %+v, want run1-001/ssrf from exploit-ssrf-0", ev)
			}
		}
	}
	if !agents["planner"] || !agents["exploit-ssrf-0"] {
		t.Errorf("invoke_agent agents = %v, want planner and exploit-ssrf-0", agents)
	}
	if count[core.EventBudgetTick] != res.Usage.LLMCalls {
		t.Errorf("budget_tick events = %d, want one per model call (%d)", count[core.EventBudgetTick], res.Usage.LLMCalls)
	}
	if lastTick == nil || lastTick.USD != res.Usage.USD || lastTick.LLMCalls != int64(res.Usage.LLMCalls) ||
		lastTick.PromptTokens != res.Usage.PromptTokens || lastTick.OutputTokens != res.Usage.OutputTokens {
		t.Errorf("last budget_tick = %+v, want the final usage %+v", lastTick, res.Usage)
	}
	if count[core.EventToolCalled] == 0 || count[core.EventToolCalled] != count[core.EventToolReturned] {
		t.Errorf("execute_tool = %d, tool_returned = %d, want equal and > 0", count[core.EventToolCalled], count[core.EventToolReturned])
	}
	if !sawHTTP {
		t.Error("no tool_returned for http_request carrying method, route and status")
	}
	if count[core.EventCandidateSubmitted] != len(res.Findings) {
		t.Errorf("candidate_submitted = %d, want %d", count[core.EventCandidateSubmitted], len(res.Findings))
	}
}

// TestEngineEventsDoNotChangeTheOutcome runs the same attack with no sink, a
// recording sink and a panicking sink: the result must be identical.
func TestEngineEventsDoNotChangeTheOutcome(t *testing.T) {
	base, err := runSSRF(t, nil)
	if err != nil {
		t.Fatalf("Attack (no sink): %v", err)
	}
	for name, sink := range map[string]core.EventSink{"recording": &recordingSink{}, "panicking": panickingSink{}} {
		got, err := runSSRF(t, sink)
		if err != nil {
			t.Fatalf("Attack (%s sink): %v", name, err)
		}
		if !reflect.DeepEqual(got, base) {
			t.Errorf("%s sink changed the result:\n got %+v\nwant %+v", name, got, base)
		}
	}
}

// TestEngineBudgetCapUnchangedWithEvents pins that the events plugin leaves
// the budget's stop semantics alone: the cap still refuses the second call.
func TestEngineBudgetCapUnchangedWithEvents(t *testing.T) {
	loop := NewFakeModel("looping",
		FakeStep{Calls: []FakeCall{{Name: toolSubmitPlan, Args: map[string]any{
			"items": []any{map[string]any{"class": "ssrf", "path": "/x"}},
		}}}, PromptTokens: 100, OutputTokens: 100},
	).RepeatLast(true)
	sink := &recordingSink{}
	e, err := NewEngine(EngineConfig{
		Model:   loop,
		Sandbox: &fakeSandbox{base: "http://t"},
		Mode:    core.ContextBlackbox,
		Budget:  BudgetConfig{MaxUSD: 0.1, DefaultPrice: ModelPrice{InputPerMTok: 1000, OutputPerMTok: 1000}},
		Events:  sink,
	})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	res, err := e.Attack(context.Background(), core.ContextPack{Mode: core.ContextBlackbox})
	if !errors.Is(err, ErrBudgetExceeded) || res.Stopped != "budget" {
		t.Fatalf("Attack = (%q, %v), want a budget stop", res.Stopped, err)
	}
	if loop.Calls() != 1 {
		t.Errorf("model calls = %d, want 1", loop.Calls())
	}
	ticks := 0
	for _, ev := range sink.all() {
		if ev.Kind == core.EventBudgetTick {
			ticks++
			if ev.Usage.BudgetUSD != 0.1 {
				t.Errorf("budget_tick budget_usd = %v, want 0.1", ev.Usage.BudgetUSD)
			}
		}
	}
	if ticks != 1 {
		t.Errorf("budget_tick events = %d, want 1", ticks)
	}
}
