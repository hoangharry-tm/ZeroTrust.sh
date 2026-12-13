package agent

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"testing"

	adkagent "google.golang.org/adk/v2/agent"
	"google.golang.org/adk/v2/model"
	"google.golang.org/genai"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/core"
)

// TestHTTPRequestEncodesAndLogsAttempt drives a specialist that emits a
// human-style SQLi URL with raw spaces and quotes through the real engine and
// tool path. It proves (b) end to end — the sandbox receives a valid, encoded
// request-target rather than the malformed one — and (a) — the probe attempt is
// recorded in the run telemetry.
func TestHTTPRequestEncodesAndLogsAttempt(t *testing.T) {
	const messy = "/items?id=1' UNION SELECT secret FROM secrets--"
	next := func(req *adkLLMRequest) FakeStep {
		text := RequestText(req)
		switch {
		case strings.Contains(text, "You are the planner"):
			return FakeStep{Calls: []FakeCall{{Name: toolSubmitPlan, Args: map[string]any{
				"items": []any{map[string]any{"class": "ssrf", "method": "GET", "path": "/items"}},
			}}}, PromptTokens: 1}
		case !HasToolResult(req, toolHTTPRequest):
			return FakeStep{Calls: []FakeCall{{Name: toolHTTPRequest, Args: map[string]any{"method": "GET", "url": messy}}}, PromptTokens: 1}
		default:
			return FakeStep{Text: "done", PromptTokens: 1}
		}
	}

	var buf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelInfo}))
	mdl := NewScriptedModel("scripted", next)
	sb := &fakeSandbox{base: "http://zt-target:8080", resp: core.HTTPResponse{Status: 200, Body: []byte("ok")}}
	e, err := NewEngine(EngineConfig{Model: mdl, Sandbox: sb, Mode: core.ContextBlackbox, Logger: logger})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	if _, err := e.Attack(context.Background(), core.ContextPack{Mode: core.ContextBlackbox}); err != nil {
		t.Fatalf("Attack: %v", err)
	}

	// (b): the sandbox saw exactly one probe, and it is a valid request-target
	// with the spaces encoded — not the raw, parser-rejectable line.
	if len(sb.sent) != 1 {
		t.Fatalf("sandbox sends = %d, want 1", len(sb.sent))
	}
	got := sb.sent[0].URL
	if strings.ContainsRune(got, ' ') {
		t.Errorf("a raw space reached the sandbox (would be rejected at the proxy parser): %q", got)
	}
	if got != encodeRequestTarget(messy) {
		t.Errorf("sandbox URL = %q, want the encoded target %q", got, encodeRequestTarget(messy))
	}

	// (a): the probe attempt is observable in the run telemetry, carrying the
	// outbound URL, regardless of whether it reached the target.
	logs := buf.String()
	if !strings.Contains(logs, "http_request attempt") {
		t.Errorf("telemetry has no http_request attempt line:\n%s", logs)
	}
	if !strings.Contains(logs, got) {
		t.Errorf("telemetry attempt line does not carry the outbound URL %q:\n%s", got, logs)
	}
}

// newScriptedEngine builds an engine driven by a reactive ScriptedModel against
// the agent-package fakes, with no caps, for the attack-loop hardening tests.
func newScriptedEngine(t *testing.T, next func(*adkLLMRequest) FakeStep) (*Engine, *ScriptedModel, *fakeSandbox) {
	t.Helper()
	mdl := NewScriptedModel("scripted", next)
	sb := &fakeSandbox{base: "http://target.internal:8080", resp: core.HTTPResponse{Status: 200, Body: []byte("ok")}}
	oob := &fakeOOB{token: fakeOOBToken}
	e, err := NewEngine(EngineConfig{Model: mdl, Sandbox: sb, OOB: oob, Mode: core.ContextBlackbox})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	return e, mdl, sb
}

// adkLLMRequest is a thin alias so the helper signatures read clearly; the
// scripted next function is handed the real *model.LLMRequest.
type adkLLMRequest = model.LLMRequest

// ssrfProbeThenSubmit drives the ssrf specialist straight to action: send a
// probe, submit a finding, then stop. It never no-ops, so it does not trigger
// the re-nudge; the planner always submits a valid plan (ended by escalation).
func ssrfProbeThenSubmit(req *adkLLMRequest) FakeStep {
	text := RequestText(req)
	switch {
	case strings.Contains(text, "You are the planner"):
		return FakeStep{Calls: []FakeCall{{Name: toolSubmitPlan, Args: map[string]any{
			"items": []any{map[string]any{"class": "ssrf", "method": "GET", "path": "/fetch"}},
		}}}, PromptTokens: 1}
	case !HasToolResult(req, toolHTTPRequest):
		return FakeStep{Calls: []FakeCall{{Name: toolHTTPRequest, Args: map[string]any{"method": "GET", "url": "/fetch"}}}, PromptTokens: 1}
	case !HasToolResult(req, toolSubmitFinding):
		return FakeStep{Calls: []FakeCall{{Name: toolSubmitFinding, Args: map[string]any{
			"title": "ssrf", "poc": map[string]any{"requests": []any{map[string]any{"method": "GET", "url": "/fetch"}}},
		}}}, PromptTokens: 1}
	default:
		return FakeStep{Text: "done", PromptTokens: 1}
	}
}

// TestSpecialistNoOpIsRenudgedIntoProbing: a specialist that opens with
// narration (no tool call) must be re-prompted to act, and then actually probe.
// The no-op turn is converted into a real probe plus a submitted finding.
func TestSpecialistNoOpIsRenudgedIntoProbing(t *testing.T) {
	next := func(req *adkLLMRequest) FakeStep {
		text := RequestText(req)
		switch {
		case strings.Contains(text, "You are the planner"):
			return FakeStep{Calls: []FakeCall{{Name: toolSubmitPlan, Args: map[string]any{
				"items": []any{map[string]any{"class": "ssrf", "method": "GET", "path": "/fetch"}},
			}}}, PromptTokens: 1}
		case strings.Contains(text, "for ssrf vulnerabilities"):
			// Detect the re-nudge by a phrase unique to renudgePrompt (not the
			// exploit contract, which also mentions narration).
			nudged := strings.Contains(text, "You have not sent a probe or submitted a finding yet")
			switch {
			case !nudged:
				// Opening turn: narrate, take no action.
				return FakeStep{Text: "I will study the target before acting.", PromptTokens: 1}
			case !HasToolResult(req, toolHTTPRequest):
				return FakeStep{Calls: []FakeCall{{Name: toolHTTPRequest, Args: map[string]any{"method": "GET", "url": "/fetch"}}}, PromptTokens: 1}
			case !HasToolResult(req, toolSubmitFinding):
				return FakeStep{Calls: []FakeCall{{Name: toolSubmitFinding, Args: map[string]any{
					"title": "ssrf via /fetch", "poc": map[string]any{"requests": []any{map[string]any{"method": "GET", "url": "/fetch"}}},
				}}}, PromptTokens: 1}
			default:
				return FakeStep{Text: "done", PromptTokens: 1}
			}
		default:
			return FakeStep{Text: "stop", PromptTokens: 1}
		}
	}

	e, mdl, sb := newScriptedEngine(t, next)
	res, err := e.Attack(context.Background(), core.ContextPack{Mode: core.ContextBlackbox})
	if err != nil {
		t.Fatalf("Attack: %v", err)
	}
	if len(res.Findings) != 1 {
		t.Fatalf("findings = %d, want 1 (the no-op was nudged into submitting)", len(res.Findings))
	}
	if len(sb.sent) == 0 {
		t.Error("the specialist never sent a probe; the re-nudge did not convert the no-op into an action")
	}
	if !requestsContainScripted(mdl, renudgePrompt) {
		t.Error("no re-nudge was delivered to the specialist")
	}
	// The re-nudge is a real model call: the budget's call count includes it.
	if res.Usage.LLMCalls != mdl.Calls() {
		t.Errorf("usage LLM calls = %d, want every model call counted (%d)", res.Usage.LLMCalls, mdl.Calls())
	}
}

// TestSpecialistAllNarrationStopsAfterMaxRenudges: a specialist that narrates
// every turn is re-nudged a bounded number of times and then stopped, having
// sent no probe. The call count is the opening turn plus exactly maxRenudges.
func TestSpecialistAllNarrationStopsAfterMaxRenudges(t *testing.T) {
	specialistCalls := 0
	next := func(req *adkLLMRequest) FakeStep {
		text := RequestText(req)
		switch {
		case strings.Contains(text, "You are the planner"):
			return FakeStep{Calls: []FakeCall{{Name: toolSubmitPlan, Args: map[string]any{
				"items": []any{map[string]any{"class": "ssrf", "method": "GET", "path": "/fetch"}},
			}}}, PromptTokens: 1}
		case strings.Contains(text, "for ssrf vulnerabilities"):
			specialistCalls++
			return FakeStep{Text: "I cannot find anything to attack.", PromptTokens: 1}
		default:
			return FakeStep{Text: "stop", PromptTokens: 1}
		}
	}

	e, mdl, sb := newScriptedEngine(t, next)
	res, err := e.Attack(context.Background(), core.ContextPack{Mode: core.ContextBlackbox})
	if err != nil {
		t.Fatalf("Attack: %v", err)
	}
	if len(res.Findings) != 0 {
		t.Errorf("findings = %d, want 0", len(res.Findings))
	}
	if len(sb.sent) != 0 {
		t.Errorf("sandbox sends = %d, want 0 (the specialist never probed)", len(sb.sent))
	}
	// Opening turn + maxRenudges re-prompts, and no more.
	if want := 1 + maxRenudges; specialistCalls != want {
		t.Errorf("specialist calls = %d, want %d (opening turn + %d re-nudges)", specialistCalls, want, maxRenudges)
	}
	nudges := requestCountScripted(mdl, renudgePrompt)
	if nudges != maxRenudges {
		t.Errorf("re-nudges delivered = %d, want %d", nudges, maxRenudges)
	}
	if res.Usage.LLMCalls != mdl.Calls() {
		t.Errorf("usage LLM calls = %d, want every call (including re-nudges) counted (%d)", res.Usage.LLMCalls, mdl.Calls())
	}
}

// TestPlannerEscalatesAfterFirstAcceptedPlan: a planner that would submit a
// plan on every turn is ended after the first accepted plan, so it is invoked
// exactly once.
func TestPlannerEscalatesAfterFirstAcceptedPlan(t *testing.T) {
	e, mdl, _ := newScriptedEngine(t, ssrfProbeThenSubmit)
	res, err := e.Attack(context.Background(), core.ContextPack{Mode: core.ContextBlackbox})
	if err != nil {
		t.Fatalf("Attack: %v", err)
	}
	if len(res.Plan) != 1 || res.Plan[0].Class != core.ClassSSRF {
		t.Fatalf("plan = %+v, want one ssrf item", res.Plan)
	}
	planners := 0
	for _, r := range mdl.Requests() {
		if strings.Contains(RequestText(r), "You are the planner") {
			planners++
		}
	}
	if planners != 1 {
		t.Errorf("planner invoked %d times, want exactly 1 (ended on the first accepted plan)", planners)
	}
}

// TestPlannerMaxLLMCallsFallbackStopsRejectedLoop: when every plan is rejected
// (so escalation never fires), the planner's own call-cap fallback stops the
// loop at plannerMaxLLMCalls, independent of the run-wide cap (here the default).
func TestPlannerMaxLLMCallsFallbackStopsRejectedLoop(t *testing.T) {
	loop := NewFakeModel("looping",
		FakeStep{Calls: []FakeCall{{Name: toolSubmitPlan, Args: map[string]any{
			"items": []any{map[string]any{"class": "none", "path": "/x"}}, // unregistered: always rejected
		}}}, PromptTokens: 1, OutputTokens: 1},
	).RepeatLast(true)
	sb := &fakeSandbox{base: "http://target.internal:8080"}
	e, err := NewEngine(EngineConfig{Model: loop, Sandbox: sb, Mode: core.ContextBlackbox}) // no caps set
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	res, err := e.Attack(context.Background(), core.ContextPack{Mode: core.ContextBlackbox})
	if !errors.Is(err, adkagent.ErrLLMCallsLimitExceeded) {
		t.Fatalf("Attack err = %v, want ErrLLMCallsLimitExceeded from the planner fallback", err)
	}
	if res.Stopped != "max_llm_calls" {
		t.Errorf("Stopped = %q, want max_llm_calls", res.Stopped)
	}
	if got := loop.Calls(); got != plannerMaxLLMCalls {
		t.Errorf("model calls = %d, want the planner fallback cap %d", got, plannerMaxLLMCalls)
	}
	if len(res.Plan) != 0 {
		t.Errorf("plan = %+v, want empty (every item rejected)", res.Plan)
	}
}

// TestForceFirstToolCallScopesToOpeningTurn checks the tool_choice directive:
// it forces a tool call on the specialist's opening turn (no model turn yet)
// and is dropped once the specialist has been asked at least once.
func TestForceFirstToolCallScopesToOpeningTurn(t *testing.T) {
	// Opening turn: only the user's task, no model turn yet.
	first := reqWith("exploit specialist", userText("Attack the target for ssrf vulnerabilities."))
	if _, err := forceFirstToolCall(nil, first); err != nil {
		t.Fatalf("forceFirstToolCall: %v", err)
	}
	if first.Config == nil || first.Config.ToolConfig == nil || first.Config.ToolConfig.FunctionCallingConfig == nil {
		t.Fatal("opening turn: tool config was not set")
	}
	if got := first.Config.ToolConfig.FunctionCallingConfig.Mode; got != genai.FunctionCallingConfigModeAny {
		t.Errorf("opening turn: FunctionCallingConfig mode = %q, want %q (tool_choice required)", got, genai.FunctionCallingConfigModeAny)
	}

	// A later turn carries a model-authored turn: the directive is dropped.
	later := reqWith("exploit specialist",
		userText("Attack the target for ssrf vulnerabilities."),
		&genai.Content{Role: genai.RoleModel, Parts: []*genai.Part{{Text: "thinking"}}},
	)
	if _, err := forceFirstToolCall(nil, later); err != nil {
		t.Fatalf("forceFirstToolCall: %v", err)
	}
	if later.Config != nil && later.Config.ToolConfig != nil {
		t.Error("later turn: tool config must not be forced once the specialist has acted")
	}
}

// TestAgentsPinDeterministicDecoding is the regression for the zero-probe bug:
// without a pinned temperature, agents inherit a backend's default sampling and
// a weaker model narrates tool calls as prose instead of emitting them, so the
// attack phase can send no probes. Every request the planner and the exploit
// specialists issue must carry temperature 0.
func TestAgentsPinDeterministicDecoding(t *testing.T) {
	model := NewFakeModel("scripted-ssrf", ssrfScript()...)
	oob := &fakeOOB{token: fakeOOBToken}
	src := t.TempDir()
	writeFile(t, src, "app.py", "import requests\ndef fetch(u):\n    return requests.get(u).text\n")
	e, _ := newTestEngine(t, model, BudgetConfig{}, oob, core.ContextSource, src)

	if _, err := e.Attack(context.Background(), core.ContextPack{Mode: core.ContextSource}); err != nil {
		t.Fatalf("Attack: %v", err)
	}

	reqs := model.Requests()
	if len(reqs) == 0 {
		t.Fatal("no model requests captured")
	}
	for i, r := range reqs {
		if r.Config == nil || r.Config.Temperature == nil {
			t.Fatalf("request %d: generation config has no temperature; deterministic decoding is not pinned", i)
		}
		if got := *r.Config.Temperature; got != 0 {
			t.Errorf("request %d: temperature = %v, want 0 (greedy)", i, got)
		}
	}
}

// requestsContainScripted reports whether any text part of any request the
// scripted model answered contains sub.
func requestsContainScripted(m *ScriptedModel, sub string) bool {
	return requestCountScripted(m, sub) > 0
}

// requestCountScripted counts how many of the scripted model's requests contain
// sub in their text (system instruction or any content part).
func requestCountScripted(m *ScriptedModel, sub string) int {
	n := 0
	for _, req := range m.Requests() {
		if strings.Contains(RequestText(req), sub) {
			n++
		}
	}
	return n
}
