package agent

import (
	"context"
	"errors"
	"strings"
	"testing"

	"google.golang.org/adk/v2/model"
	"google.golang.org/genai"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/core"
)

// reqWith builds an LLMRequest with a system instruction and conversation
// parts, the way ADK hands one to a model.
func reqWith(system string, contents ...*genai.Content) *model.LLMRequest {
	req := &model.LLMRequest{Contents: contents}
	if system != "" {
		req.Config = &genai.GenerateContentConfig{
			SystemInstruction: &genai.Content{Parts: []*genai.Part{{Text: system}}},
		}
	}
	return req
}

func userText(s string) *genai.Content {
	return &genai.Content{Role: genai.RoleUser, Parts: []*genai.Part{{Text: s}}}
}

func funcResp(name string, resp map[string]any) *genai.Content {
	return &genai.Content{Role: genai.RoleUser, Parts: []*genai.Part{
		{FunctionResponse: &genai.FunctionResponse{Name: name, Response: resp}},
	}}
}

func TestRequestText(t *testing.T) {
	req := reqWith("You are the planner", userText("Available vulnerability classes: ssrf"))
	got := RequestText(req)
	if !strings.Contains(got, "You are the planner") || !strings.Contains(got, "Available vulnerability classes") {
		t.Fatalf("RequestText = %q, want both the instruction and the user text", got)
	}
	if RequestText(nil) != "" {
		t.Error("RequestText(nil) should be empty")
	}
}

func TestToolResultAndHasToolResult(t *testing.T) {
	req := reqWith("",
		userText("attack"),
		funcResp("oob_token", map[string]any{"token": "tok-123", "where": "http://zt-oob:8081/tok-123"}),
	)
	if !HasToolResult(req, "oob_token") {
		t.Error("HasToolResult(oob_token) = false, want true")
	}
	if HasToolResult(req, "xss_check") {
		t.Error("HasToolResult(xss_check) = true, want false")
	}
	res, ok := ToolResult(req, "oob_token")
	if !ok || res["where"] != "http://zt-oob:8081/tok-123" || res["token"] != "tok-123" {
		t.Fatalf("ToolResult(oob_token) = %v, %v", res, ok)
	}
	if _, ok := ToolResult(req, "missing"); ok {
		t.Error("ToolResult(missing) should report not found")
	}
}

func TestToolResultUnwrapsResultKey(t *testing.T) {
	// ADK nests a result it cannot convert directly under "result".
	req := reqWith("", funcResp("f", map[string]any{"result": map[string]any{"where": "x"}}))
	res, ok := ToolResult(req, "f")
	if !ok || res["where"] != "x" {
		t.Fatalf("ToolResult should unwrap result key, got %v, %v", res, ok)
	}
}

func TestToolResultLastWins(t *testing.T) {
	req := reqWith("",
		funcResp("oob_token", map[string]any{"token": "first"}),
		funcResp("oob_token", map[string]any{"token": "second"}),
	)
	res, _ := ToolResult(req, "oob_token")
	if res["token"] != "second" {
		t.Errorf("ToolResult should return the most recent result, got %v", res)
	}
}

// TestScriptedModelReactsToRequest drives the whole planner -> exploit loop with
// a single reactive model that branches on the request: it plans one SSRF item,
// then runs the SSRF exploit agent, minting an OOB token and reading the
// callback URL back out of its own earlier tool result to build the PoC.
func TestScriptedModelReactsToRequest(t *testing.T) {
	const payloadMarker = "oob-reached"
	next := func(req *model.LLMRequest) FakeStep {
		text := RequestText(req)
		switch {
		case strings.Contains(text, "You are the planner"):
			if HasToolResult(req, toolSubmitPlan) {
				return FakeStep{Text: "planned", PromptTokens: 1}
			}
			return FakeStep{Calls: []FakeCall{{Name: toolSubmitPlan, Args: map[string]any{
				"items": []any{map[string]any{"class": "ssrf", "method": "GET", "path": "/fetch"}},
			}}}, PromptTokens: 1}
		case strings.Contains(text, "for ssrf vulnerabilities"):
			switch {
			case !HasToolResult(req, toolOOBToken):
				return FakeStep{Calls: []FakeCall{{Name: toolOOBToken, Args: map[string]any{}}}, PromptTokens: 1}
			case !HasToolResult(req, toolSubmitFinding):
				res, ok := ToolResult(req, toolOOBToken)
				if !ok {
					t.Error("ssrf agent: oob_token result not visible on the submit turn")
				}
				token, _ := res["token"].(string)
				return FakeStep{Calls: []FakeCall{{Name: toolSubmitFinding, Args: map[string]any{
					"title": "SSRF " + payloadMarker,
					"poc": map[string]any{
						"requests": []any{map[string]any{"method": "GET", "url": "/fetch?url=http://oob/" + token}},
						"expect":   []any{token},
					},
				}}}, PromptTokens: 1}
			default:
				return FakeStep{Text: "done", PromptTokens: 1}
			}
		default:
			return FakeStep{Text: "stop", PromptTokens: 1}
		}
	}

	mdl := NewScriptedModel("scripted", next)
	oob := &fakeOOB{token: fakeOOBToken}
	sb := &fakeSandbox{base: "http://target.internal:8080", resp: core.HTTPResponse{Status: 200, Body: []byte("ok")}}
	e, err := NewEngine(EngineConfig{Model: mdl, Sandbox: sb, OOB: oob, Mode: core.ContextBlackbox})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}

	res, err := e.Attack(context.Background(), core.ContextPack{Mode: core.ContextBlackbox})
	if err != nil {
		t.Fatalf("Attack: %v", err)
	}
	if len(res.Plan) != 1 || res.Plan[0].Class != core.ClassSSRF {
		t.Fatalf("plan = %+v, want one ssrf item", res.Plan)
	}
	if len(res.Findings) != 1 {
		t.Fatalf("findings = %d, want 1", len(res.Findings))
	}
	f := res.Findings[0]
	if !strings.Contains(f.Title, payloadMarker) {
		t.Errorf("finding title = %q, want it to contain %q", f.Title, payloadMarker)
	}
	// The PoC URL embeds the token the oob_token tool returned, read back from
	// the earlier tool result — proof the model reacted to its own history.
	if len(f.PoC.Requests) != 1 || !strings.Contains(f.PoC.Requests[0].URL, fakeOOBToken) {
		t.Errorf("poc request = %+v, want the oob token %q in the URL", f.PoC.Requests, fakeOOBToken)
	}
	if !oob.minted {
		t.Error("oob_token tool never reached the listener")
	}
	if mdl.Calls() == 0 {
		t.Error("scripted model was never called")
	}
}

// TestScriptedModelYieldsError surfaces a scripted backend error.
func TestScriptedModelYieldsError(t *testing.T) {
	boom := context.DeadlineExceeded
	mdl := NewScriptedModel("err", func(*model.LLMRequest) FakeStep { return FakeStep{Err: boom} })
	var gotErr error
	for _, err := range mdl.GenerateContent(context.Background(), &model.LLMRequest{}, false) {
		gotErr = err
	}
	if gotErr != boom {
		t.Errorf("GenerateContent err = %v, want %v", gotErr, boom)
	}
	if mdl.Calls() != 1 {
		t.Errorf("Calls = %d, want 1", mdl.Calls())
	}
}

// stepOf drains GenerateContent's single-element sequence into a response/error.
func stepOf(t *testing.T, mdl *ScriptedModel) (*model.LLMResponse, error) {
	t.Helper()
	var (
		gotResp *model.LLMResponse
		gotErr  error
	)
	for resp, err := range mdl.GenerateContent(context.Background(), &model.LLMRequest{}, false) {
		gotResp, gotErr = resp, err
	}
	return gotResp, gotErr
}

// TestScriptedModelNilNext checks a model built with a nil next function errors
// instead of panicking when asked for a turn.
func TestScriptedModelNilNext(t *testing.T) {
	mdl := NewScriptedModel("nil", nil)
	resp, err := stepOf(t, mdl)
	if !errors.Is(err, errNilNext) {
		t.Fatalf("GenerateContent err = %v, want errNilNext", err)
	}
	if resp != nil {
		t.Errorf("response = %+v, want nil on error", resp)
	}
}

// TestScriptedModelEmptyStep checks an empty step (no text, no calls, no error)
// becomes an error rather than a silent empty response that stalls the runtime.
func TestScriptedModelEmptyStep(t *testing.T) {
	mdl := NewScriptedModel("empty", func(*model.LLMRequest) FakeStep { return FakeStep{} })
	resp, err := stepOf(t, mdl)
	if err == nil {
		t.Fatalf("GenerateContent err = nil, want an empty-step error; resp = %+v", resp)
	}
	if !strings.Contains(err.Error(), "empty step") {
		t.Errorf("err = %v, want it to mention an empty step", err)
	}
	if resp != nil {
		t.Errorf("response = %+v, want nil on error", resp)
	}
}
