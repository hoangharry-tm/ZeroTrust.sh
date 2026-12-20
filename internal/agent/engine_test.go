package agent

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	adkagent "google.golang.org/adk/v2/agent"
	"google.golang.org/adk/v2/model"
	"google.golang.org/adk/v2/model/openaimodel"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/core"
)

// writeFile writes name under dir with the given content, failing the test on
// error.
func writeFile(t *testing.T, dir, name, content string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
		t.Fatalf("write %s: %v", name, err)
	}
}

// The whole agent loop is driven with no network: a scripted FakeModel plays the
// planner's submit_plan turn and each exploit agent's tool calls, while fakes of
// the sandbox/oracle/OOB/browser slices stand in for the neighbouring packages.

const fakeOOBToken = "zt-oob-token-abc123"

// --- fakes built from the core interfaces (no neighbouring slice imported) ---

type fakeSandbox struct {
	base string
	sent []core.HTTPRequest
	resp core.HTTPResponse
}

func (s *fakeSandbox) Boot(context.Context) error { return nil }
func (s *fakeSandbox) BaseURL() string            { return s.base }
func (s *fakeSandbox) Send(_ context.Context, req core.HTTPRequest) (core.HTTPResponse, error) {
	s.sent = append(s.sent, req)
	return s.resp, nil
}
func (s *fakeSandbox) Exec(context.Context, core.ExecRequest) (core.ExecResult, error) {
	return core.ExecResult{ExitCode: 0, Stdout: []byte("fake tool output")}, nil
}
func (s *fakeSandbox) Reset(context.Context) error    { return nil }
func (s *fakeSandbox) Teardown(context.Context) error { return nil }
func (s *fakeSandbox) ProxyLog(context.Context) ([]core.ProxyLogEntry, error) {
	return nil, nil
}

// ExecService makes the fake usable as a core.Harness, so the oracle fake can be
// handed one the way the real pipeline would.
func (s *fakeSandbox) ExecService(context.Context, string, core.ExecRequest) (core.ExecResult, error) {
	return core.ExecResult{ExitCode: 0}, nil
}

var (
	_ core.Sandbox = (*fakeSandbox)(nil)
	_ core.Harness = (*fakeSandbox)(nil)
)

type fakeOOB struct {
	token  string
	minted bool
}

func (o *fakeOOB) NewToken(context.Context) (core.Canary, error) {
	o.minted = true
	return core.Canary{Kind: core.OracleOOB, Token: o.token, Where: "listener"}, nil
}

func (o *fakeOOB) Hits(_ context.Context, token string) ([]core.OOBHit, error) {
	if token != o.token {
		return nil, nil
	}
	return []core.OOBHit{{Token: token, Time: time.Unix(0, 0).UTC(), Protocol: "http", Detail: "GET / from target"}}, nil
}

var _ core.OOBListener = (*fakeOOB)(nil)

type fakeBrowser struct{ executed bool }

func (b *fakeBrowser) Visit(context.Context, core.HTTPRequest) (core.BrowserResult, error) {
	return core.BrowserResult{ScriptExecuted: b.executed, CanaryObserved: b.executed, Detail: "alert() fired"}, nil
}

var _ core.VictimBrowser = (*fakeBrowser)(nil)

// fakeOracle stands in for the pipeline's deterministic confirmer. The agent
// slice never calls it (submit_finding records only a candidate); the test
// invokes it the way the pipeline would, to show the trust boundary end to end.
type fakeOracle struct{ token string }

func (fakeOracle) Kind() core.OracleKind { return core.OracleOOB }
func (fakeOracle) Seed(context.Context, core.Harness) ([]core.Canary, error) {
	return nil, nil
}
func (o fakeOracle) Confirm(_ context.Context, _ core.Harness, poc core.PoC) (core.Confirmation, error) {
	for _, e := range poc.Expect {
		if e == o.token {
			return core.Confirmation{
				Verdict:  core.VerdictConfirmed,
				Evidence: []core.Evidence{{Kind: core.OracleOOB, Description: "out-of-band callback observed"}},
			}, nil
		}
	}
	return core.Confirmation{Verdict: core.VerdictUnconfirmed}, nil
}

var _ core.Oracle = fakeOracle{}

// --- scripts ---

// ssrfScript plays the planner (one SSRF item) and the SSRF exploit agent: read
// the source to locate the sink, mint an OOB token, fire the request, poll the
// callback, submit the finding, then done. Every turn reports token usage so the
// budget accrues. The planner is a single turn: submit_plan ends the planner's
// invocation on the first accepted plan, so there is no trailing planner turn.
func ssrfScript() []FakeStep {
	payloadURL := "/fetch?url=http://" + fakeOOBToken + ".oob.test/"
	return []FakeStep{
		// planner (ends on the accepted plan — no follow-up turn)
		{Calls: []FakeCall{{Name: toolSubmitPlan, Args: map[string]any{
			"items": []any{map[string]any{
				"class": "ssrf", "method": "GET", "path": "/fetch",
				"rationale": "url parameter reaches a server-side fetch",
			}},
		}}}, PromptTokens: 200, OutputTokens: 40},
		// exploit: investigate source first (source tools are wired in source mode)
		{Calls: []FakeCall{{Name: toolSearchCode, Args: map[string]any{"query": "requests.get", "glob": ".py"}}}, PromptTokens: 260, OutputTokens: 10},
		{Calls: []FakeCall{{Name: toolReadCode, Args: map[string]any{"path": "app.py"}}}, PromptTokens: 280, OutputTokens: 10},
		{Calls: []FakeCall{{Name: toolOOBToken, Args: map[string]any{}}}, PromptTokens: 300, OutputTokens: 10},
		{Calls: []FakeCall{{Name: toolHTTPRequest, Args: map[string]any{
			"method": "GET", "url": payloadURL,
		}}}, PromptTokens: 320, OutputTokens: 15},
		{Calls: []FakeCall{{Name: toolOOBPoll, Args: map[string]any{"token": fakeOOBToken}}}, PromptTokens: 340, OutputTokens: 10},
		{Calls: []FakeCall{{Name: toolSubmitFinding, Args: map[string]any{
			"class":    "ssrf",
			"title":    "SSRF via url parameter on /fetch",
			"severity": "high",
			"cwe":      "CWE-918",
			"route":    "GET /fetch",
			"poc": map[string]any{
				"requests": []any{map[string]any{"method": "GET", "url": payloadURL}},
				"expect":   []any{fakeOOBToken},
				"notes":    "server fetched attacker-controlled URL; OOB callback observed",
			},
		}}}, PromptTokens: 360, OutputTokens: 60},
		{Text: "done", PromptTokens: 360, OutputTokens: 5},
	}
}

func newTestEngine(t *testing.T, model *FakeModel, budget BudgetConfig, oob core.OOBListener, mode core.ContextMode, sourceDir string) (*Engine, *fakeSandbox) {
	t.Helper()
	sb := &fakeSandbox{base: "http://target.internal:8080", resp: core.HTTPResponse{Status: 200, Body: []byte("ok")}}
	e, err := NewEngine(EngineConfig{
		Model:   model,
		Sandbox: sb,
		OOB:     oob,
		Target:  core.Target{SourceDir: sourceDir},
		Mode:    mode,
		Budget:  budget,
	})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	return e, sb
}

func TestEngineEndToEndProducesAConfirmableFinding(t *testing.T) {
	ctx := context.Background()
	model := NewFakeModel("scripted-ssrf", ssrfScript()...)
	oob := &fakeOOB{token: fakeOOBToken}
	// Price every token so the budget accrues a measurable, non-zero cost.
	budget := BudgetConfig{DefaultPrice: ModelPrice{InputPerMTok: 1.0, OutputPerMTok: 2.0}}
	src := t.TempDir()
	writeFile(t, src, "app.py", "import requests\ndef fetch(u):\n    return requests.get(u).text\n")
	e, sb := newTestEngine(t, model, budget, oob, core.ContextSource, src)

	res, err := e.Attack(ctx, core.ContextPack{Mode: core.ContextSource})
	if err != nil {
		t.Fatalf("Attack: %v", err)
	}
	if res.Stopped != "" {
		t.Errorf("Stopped = %q, want clean finish", res.Stopped)
	}

	// Planner produced the queue.
	if len(res.Plan) != 1 || res.Plan[0].Class != core.ClassSSRF {
		t.Fatalf("plan = %+v, want one ssrf item", res.Plan)
	}

	// Exploit agent submitted exactly one finding, attributed to the specialist.
	if len(res.Findings) != 1 {
		t.Fatalf("findings = %d, want 1", len(res.Findings))
	}
	f := res.Findings[0]
	if f.Class != core.ClassSSRF {
		t.Errorf("finding class = %q, want ssrf", f.Class)
	}
	if f.Specialist != "ssrf" {
		t.Errorf("finding specialist = %q, want ssrf", f.Specialist)
	}
	if f.Severity != core.SeverityHigh {
		t.Errorf("finding severity = %q, want high", f.Severity)
	}
	if len(f.PoC.Requests) != 1 {
		t.Fatalf("poc requests = %d, want 1", len(f.PoC.Requests))
	}
	if f.Confirmed() {
		t.Error("agent-submitted finding must not already be confirmed; the oracle confirms it")
	}

	// The exploit tools actually acted on the sandbox and the OOB listener.
	if len(sb.sent) == 0 {
		t.Error("http_request tool never reached the sandbox")
	}
	if !oob.minted {
		t.Error("oob_token tool never reached the listener")
	}

	// The whole loop was one FakeModel: planner (1, ended on the accepted plan)
	// + exploit (7) calls.
	if got := model.Calls(); got != 8 {
		t.Errorf("model calls = %d, want 8", got)
	}
	if res.Usage.LLMCalls != 8 {
		t.Errorf("usage llm calls = %d, want 8", res.Usage.LLMCalls)
	}
	if res.Usage.USD <= 0 || res.Usage.PromptTokens == 0 {
		t.Errorf("usage not accounted: %+v", res.Usage)
	}

	// Untrusted context reached the model fenced, never as raw instructions.
	if !requestsContain(model, fenceMarker) {
		t.Error("no fenced untrusted content found in any model request")
	}

	// Standing in for the pipeline, the oracle deterministically confirms the
	// agent's PoC against the unforgeable per-run signal.
	conf, cerr := fakeOracle{token: fakeOOBToken}.Confirm(ctx, sb, f.PoC)
	if cerr != nil {
		t.Fatalf("oracle confirm: %v", cerr)
	}
	if conf.Verdict != core.VerdictConfirmed {
		t.Errorf("oracle verdict = %q, want confirmed", conf.Verdict)
	}
}

// TestEngineRecordsNonCanonicalDeclaredClass: a declared class that is not one
// of the five canonical classes must not be dropped silently. The candidate
// keeps the submitting specialist's class (so nothing about oracle selection
// changes) and the mislabel is recorded as an attack gap.
func TestEngineRecordsNonCanonicalDeclaredClass(t *testing.T) {
	ctx := context.Background()
	script := ssrfScript()
	for _, st := range script {
		for _, c := range st.Calls {
			if c.Name == toolSubmitFinding {
				c.Args["class"] = "Path Traversal"
			}
		}
	}
	model := NewFakeModel("scripted-ssrf-mislabel", script...)
	src := t.TempDir()
	writeFile(t, src, "app.py", "import requests\n")
	e, _ := newTestEngine(t, model, BudgetConfig{}, &fakeOOB{token: fakeOOBToken}, core.ContextSource, src)

	res, err := e.Attack(ctx, core.ContextPack{Mode: core.ContextSource})
	if err != nil {
		t.Fatalf("Attack: %v", err)
	}
	if len(res.Findings) != 1 || res.Findings[0].Class != core.ClassSSRF {
		t.Fatalf("findings = %+v, want one candidate that kept the specialist's ssrf class", res.Findings)
	}
	var found bool
	for _, g := range res.Gaps {
		if strings.Contains(g, "non-canonical class") && strings.Contains(g, `"Path Traversal"`) {
			found = true
		}
	}
	if !found {
		t.Errorf("gaps = %q, want one recording the non-canonical declared class", res.Gaps)
	}
}

// TestEngineCanonicalDeclaredClassRecordsNoGap: a recognised declared class
// records nothing.
func TestEngineCanonicalDeclaredClassRecordsNoGap(t *testing.T) {
	ctx := context.Background()
	model := NewFakeModel("scripted-ssrf-canonical", ssrfScript()...)
	src := t.TempDir()
	writeFile(t, src, "app.py", "import requests\n")
	e, _ := newTestEngine(t, model, BudgetConfig{}, &fakeOOB{token: fakeOOBToken}, core.ContextSource, src)

	res, err := e.Attack(ctx, core.ContextPack{Mode: core.ContextSource})
	if err != nil {
		t.Fatalf("Attack: %v", err)
	}
	for _, g := range res.Gaps {
		if strings.Contains(g, "non-canonical class") {
			t.Errorf("unexpected class gap %q for a canonical declared class", g)
		}
	}
}

func TestEngineBudgetCapStopsRun(t *testing.T) {
	ctx := context.Background()
	// A model that never finishes: it submits a plan forever. Each call costs
	// 0.2 USD, so after the first call the 0.1 USD cap is exceeded and the next
	// call is refused.
	loop := NewFakeModel("looping",
		FakeStep{Calls: []FakeCall{{Name: toolSubmitPlan, Args: map[string]any{
			"items": []any{map[string]any{"class": "ssrf", "path": "/x"}},
		}}}, PromptTokens: 100, OutputTokens: 100},
	).RepeatLast(true)

	budget := BudgetConfig{MaxUSD: 0.1, DefaultPrice: ModelPrice{InputPerMTok: 1000, OutputPerMTok: 1000}}
	e, _ := newTestEngine(t, loop, budget, &fakeOOB{token: fakeOOBToken}, core.ContextBlackbox, "")

	res, err := e.Attack(ctx, core.ContextPack{Mode: core.ContextBlackbox})
	if !errors.Is(err, ErrBudgetExceeded) {
		t.Fatalf("Attack err = %v, want ErrBudgetExceeded", err)
	}
	if res.Stopped != "budget" {
		t.Errorf("Stopped = %q, want budget", res.Stopped)
	}
	if res.Usage.USD < budget.MaxUSD {
		t.Errorf("usage USD = %v, want >= cap %v", res.Usage.USD, budget.MaxUSD)
	}
	if model := loop.Calls(); model != 1 {
		t.Errorf("model calls = %d, want exactly 1 before the cap refused the next", model)
	}
}

func TestEngineMaxLLMCallsStopsRun(t *testing.T) {
	ctx := context.Background()
	// An unregistered class keeps every plan rejected, so submit_plan never
	// ends the invocation and the planner loops until the call cap stops it.
	loop := NewFakeModel("looping",
		FakeStep{Calls: []FakeCall{{Name: toolSubmitPlan, Args: map[string]any{
			"items": []any{map[string]any{"class": "none", "path": "/x"}},
		}}}, PromptTokens: 10, OutputTokens: 10},
	).RepeatLast(true)

	// USD cap disabled; only the per-invocation MaxLLMCalls bounds the loop.
	budget := BudgetConfig{MaxLLMCalls: 3}
	e, _ := newTestEngine(t, loop, budget, &fakeOOB{token: fakeOOBToken}, core.ContextBlackbox, "")

	res, err := e.Attack(ctx, core.ContextPack{Mode: core.ContextBlackbox})
	if !errors.Is(err, adkagent.ErrLLMCallsLimitExceeded) {
		t.Fatalf("Attack err = %v, want ErrLLMCallsLimitExceeded", err)
	}
	if res.Stopped != "max_llm_calls" {
		t.Errorf("Stopped = %q, want max_llm_calls", res.Stopped)
	}
	if got := loop.Calls(); got != 3 {
		t.Errorf("model calls = %d, want 3 (the budget is spent, then the next call is refused)", got)
	}
}

// TestEngineRunCallBudgetStopsRun proves the run-global LLM-call cap
// (BudgetConfig.MaxRunCalls, the --max-run-calls flag) stops a run at exactly
// the configured number of completed model calls, with a distinct stop reason
// the pipeline classifies as partial, and that it fires on a model reporting no
// token usage (so, unlike the USD cap, it bounds an unpriced/local model). A
// zero cap leaves the run unbounded — no behavior change when unset.
func TestEngineRunCallBudgetStopsRun(t *testing.T) {
	ctx := context.Background()
	// An unregistered class keeps every plan rejected, so submit_plan never ends
	// the invocation and the model keeps being called. No token usage is
	// reported, so only the call cap can stop the loop.
	newLoop := func() *FakeModel {
		return NewFakeModel("looping",
			FakeStep{Calls: []FakeCall{{Name: toolSubmitPlan, Args: map[string]any{
				"items": []any{map[string]any{"class": "none", "path": "/x"}},
			}}}},
		).RepeatLast(true)
	}

	t.Run("stops at exactly the run-call cap", func(t *testing.T) {
		loop := newLoop()
		// USD and per-invocation caps disabled; only MaxRunCalls bounds the loop.
		e, _ := newTestEngine(t, loop, BudgetConfig{MaxRunCalls: 3}, &fakeOOB{token: fakeOOBToken}, core.ContextBlackbox, "")

		res, err := e.Attack(ctx, core.ContextPack{Mode: core.ContextBlackbox})
		if !errors.Is(err, ErrRunCallBudgetExceeded) {
			t.Fatalf("Attack err = %v, want ErrRunCallBudgetExceeded", err)
		}
		// The two call caps must never collide: a run-call stop is not the ADK
		// per-invocation limit.
		if errors.Is(err, adkagent.ErrLLMCallsLimitExceeded) {
			t.Error("run-call budget error must not also be the per-invocation ErrLLMCallsLimitExceeded")
		}
		if res.Stopped != "run_call_budget" {
			t.Errorf("Stopped = %q, want run_call_budget", res.Stopped)
		}
		if got := loop.Calls(); got != 3 {
			t.Errorf("model calls = %d, want exactly 3 (the budget is spent, then the next call is refused)", got)
		}
		if res.Usage.LLMCalls != 3 {
			t.Errorf("usage llm calls = %d, want 3", res.Usage.LLMCalls)
		}
	})

	t.Run("zero cap is unlimited (no behavior change)", func(t *testing.T) {
		loop := newLoop()
		// The run-call cap is disabled (0); the per-invocation cap is what ends
		// the loop, exactly as before this feature existed.
		e, _ := newTestEngine(t, loop, BudgetConfig{MaxRunCalls: 0, MaxLLMCalls: 3}, &fakeOOB{token: fakeOOBToken}, core.ContextBlackbox, "")

		res, err := e.Attack(ctx, core.ContextPack{Mode: core.ContextBlackbox})
		if !errors.Is(err, adkagent.ErrLLMCallsLimitExceeded) {
			t.Fatalf("Attack err = %v, want ErrLLMCallsLimitExceeded (the run-call cap is disabled)", err)
		}
		if res.Stopped != "max_llm_calls" {
			t.Errorf("Stopped = %q, want max_llm_calls (not run_call_budget)", res.Stopped)
		}
		if got := loop.Calls(); got != 3 {
			t.Errorf("model calls = %d, want 3 (bounded only by the per-invocation cap)", got)
		}
	})
}

// TestEngineContentlessResponseSoftFails drives a specialist whose model
// returns a contentless response (no text, no tool call) on a turn that follows
// an already-submitted candidate — the shape of the real context-window
// exhaustion bug. The engine must stop only that specialist, keep its candidate,
// let the next queued specialist run to completion, record a gap, and finish
// partial (ErrContentlessResponse) rather than failing the whole attack.
func TestEngineContentlessResponseSoftFails(t *testing.T) {
	ctx := context.Background()

	// A reactive scripted model drives two independent specialists. The ssrf
	// specialist probes, submits a candidate, and then — on the follow-up call —
	// the backend answers with neither text nor a tool call (as it does when the
	// accumulated context overflows the served window). The authz specialist,
	// queued after it, runs normally and submits its own candidate; it must be
	// untouched by the ssrf specialist's failure.
	m := NewScriptedModel("contentless", func(req *model.LLMRequest) FakeStep {
		txt := RequestText(req)
		probe := func(url string) FakeStep {
			return FakeStep{Calls: []FakeCall{{Name: toolHTTPRequest, Args: map[string]any{"method": "GET", "url": url}}}, PromptTokens: 2600, OutputTokens: 10}
		}
		submit := func(title, url string) FakeStep {
			return FakeStep{Calls: []FakeCall{{Name: toolSubmitFinding, Args: map[string]any{
				"title": title,
				"poc":   map[string]any{"requests": []any{map[string]any{"method": "GET", "url": url}}},
			}}}, PromptTokens: 2800, OutputTokens: 40}
		}
		switch {
		case strings.Contains(txt, "Attack the target for ssrf"):
			switch {
			case !HasToolResult(req, toolHTTPRequest):
				return probe("/fetch?url=http://x/")
			case !HasToolResult(req, toolSubmitFinding):
				return submit("SSRF via url parameter on /fetch", "/fetch?url=http://x/")
			default:
				// Context window exhausted: no text, no tool call.
				return FakeStep{Err: openaimodel.ErrNoTextOrToolContent}
			}
		case strings.Contains(txt, "Attack the target for authz"):
			switch {
			case !HasToolResult(req, toolHTTPRequest):
				return probe("/admin")
			case !HasToolResult(req, toolSubmitFinding):
				return submit("IDOR on /admin", "/admin")
			default:
				return FakeStep{Text: "done", PromptTokens: 330, OutputTokens: 5}
			}
		default:
			t.Errorf("unexpected agent request: %q", txt)
			return FakeStep{Text: "stop"}
		}
	})

	sb := &fakeSandbox{base: "http://target.internal:8080", resp: core.HTTPResponse{Status: 200, Body: []byte("ok")}}
	e, err := NewEngine(EngineConfig{
		Model:   m,
		Sandbox: sb,
		Target:  core.Target{},
		Mode:    core.ContextSourceStaticPlan,
	})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}

	// A pre-computed two-item queue, so no planner call is needed: ssrf (index 0,
	// goes contentless) then authz (index 1, submits normally).
	pack := core.ContextPack{
		Mode: core.ContextSourceStaticPlan,
		Plan: []core.AttackPlanItem{
			{Class: core.ClassSSRF, Target: core.Route{Method: "GET", Path: "/fetch"}},
			{Class: core.ClassAuthz, Target: core.Route{Method: "GET", Path: "/admin"}},
		},
	}

	res, err := e.Attack(ctx, pack)
	if !errors.Is(err, ErrContentlessResponse) {
		t.Fatalf("Attack err = %v, want ErrContentlessResponse (a contentless response must soft-fail, not hard-fail)", err)
	}
	if res.Stopped != stopContentless {
		t.Errorf("Stopped = %q, want %q", res.Stopped, stopContentless)
	}

	// Both candidates survive: the ssrf one submitted before the contentless
	// turn, and the authz one from the specialist that still ran afterwards.
	if len(res.Findings) != 2 {
		t.Fatalf("findings = %d, want 2 (ssrf candidate kept + authz specialist still ran)", len(res.Findings))
	}
	gotClasses := map[core.VulnClass]bool{}
	for _, f := range res.Findings {
		gotClasses[f.Class] = true
	}
	if !gotClasses[core.ClassSSRF] || !gotClasses[core.ClassAuthz] {
		t.Errorf("finding classes = %v, want both ssrf and authz", gotClasses)
	}

	// A gap records the contentless condition and names the stopped specialist.
	if !gapsContain(res.Gaps, "contentless") || !gapsContain(res.Gaps, "exploit-ssrf-0") {
		t.Errorf("gaps = %v, want a contentless gap naming exploit-ssrf-0", res.Gaps)
	}
}

// gapsContain reports whether any gap string contains sub.
func gapsContain(gaps []string, sub string) bool {
	for _, g := range gaps {
		if strings.Contains(g, sub) {
			return true
		}
	}
	return false
}

// requestsContain reports whether any text part of any request the model
// answered contains sub.
func requestsContain(m *FakeModel, sub string) bool {
	for _, req := range m.Requests() {
		for _, c := range req.Contents {
			for _, p := range c.Parts {
				if strings.Contains(p.Text, sub) {
					return true
				}
			}
		}
	}
	return false
}
