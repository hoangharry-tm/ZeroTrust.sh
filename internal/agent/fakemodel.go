package agent

import (
	"context"
	"errors"
	"fmt"
	"iter"
	"strings"
	"sync"

	"google.golang.org/adk/v2/model"
	"google.golang.org/genai"
)

// FakeModel is a scripted model.LLM that replays a fixed sequence of assistant
// turns. It makes the whole planner -> exploit -> submit_finding loop drivable
// with no network and no API key, so CI can exercise the agent runtime (tool
// dispatch, fencing, budget accounting, the cap paths) deterministically.
//
// It is in a normal (non-test) file on purpose: the sandbox, oracle and recon
// slices can reuse it to drive the agent side of their own integration tests.
//
// Each call to GenerateContent consumes the next FakeStep. A step is either a
// set of tool calls (which ADK dispatches, feeding the results back and calling
// the model again) or a final text turn (no calls), which ends the agent's run.
// When the script is exhausted the model errors, unless RepeatLast is set, in
// which case it replays the final step forever — the way to script a model that
// never terminates, for exercising the call/cost caps.
type FakeModel struct {
	mu         sync.Mutex
	name       string
	steps      []FakeStep
	repeatLast bool
	calls      int
	requests   []*model.LLMRequest
}

// FakeStep is one scripted assistant turn.
type FakeStep struct {
	// Text is a final assistant message. A step whose Calls is empty and whose
	// Text is non-empty ends the agent's run.
	Text string
	// Calls are the function (tool) calls this turn emits. A step with any
	// Calls drives a tool round-trip rather than ending the run.
	Calls []FakeCall
	// PromptTokens and OutputTokens are reported as this turn's usage, so the
	// budget plugin can accrue cost deterministically. Zero means no usage.
	PromptTokens int32
	OutputTokens int32
	// Err, when set, is yielded instead of a response, simulating a backend
	// failure on this turn.
	Err error
}

// FakeCall is one scripted tool call: the tool name and its JSON arguments.
type FakeCall struct {
	Name string
	Args map[string]any
}

// NewFakeModel builds a scripted model named name that replays steps in order.
func NewFakeModel(name string, steps ...FakeStep) *FakeModel {
	return &FakeModel{name: name, steps: steps}
}

// RepeatLast makes the model replay its final step forever once the script is
// exhausted, instead of erroring. Use it to script a non-terminating model for
// the MaxLLMCalls / budget cap tests. It returns the receiver for chaining.
func (m *FakeModel) RepeatLast(v bool) *FakeModel {
	m.repeatLast = v
	return m
}

// Name reports the scripted model's name.
func (m *FakeModel) Name() string { return m.name }

// Capabilities reports no optional capabilities: findings flow through a
// function tool, never a native output schema, so the runtime never asks this
// model to combine an output schema with tools.
func (m *FakeModel) Capabilities() model.Capabilities { return model.Capabilities{} }

// Calls reports how many times GenerateContent has been invoked.
func (m *FakeModel) Calls() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.calls
}

// Requests returns the requests the model has been asked to answer, in order.
// Tests use it to assert that untrusted context reached the model fenced.
func (m *FakeModel) Requests() []*model.LLMRequest {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]*model.LLMRequest, len(m.requests))
	copy(out, m.requests)
	return out
}

// errScriptExhausted is yielded when a non-repeating script runs out of steps.
var errScriptExhausted = errors.New("fakemodel: script exhausted")

// GenerateContent returns the next scripted turn as a single-element sequence.
func (m *FakeModel) GenerateContent(_ context.Context, req *model.LLMRequest, _ bool) iter.Seq2[*model.LLMResponse, error] {
	return func(yield func(*model.LLMResponse, error) bool) {
		m.mu.Lock()
		m.requests = append(m.requests, req)
		i := m.calls
		m.calls++
		var step FakeStep
		switch {
		case i < len(m.steps):
			step = m.steps[i]
		case m.repeatLast && len(m.steps) > 0:
			step = m.steps[len(m.steps)-1]
		default:
			m.mu.Unlock()
			yield(nil, errScriptExhausted)
			return
		}
		m.mu.Unlock()

		if step.Err != nil {
			yield(nil, step.Err)
			return
		}
		yield(stepResponse(step, i), nil)
	}
}

// stepResponse renders a FakeStep as an LLMResponse. callIdx scopes the function
// call IDs so every call across the whole script is unique and non-empty, which
// ADK's call/response matching relies on.
func stepResponse(step FakeStep, callIdx int) *model.LLMResponse {
	var parts []*genai.Part
	if step.Text != "" {
		parts = append(parts, &genai.Part{Text: step.Text})
	}
	for j, c := range step.Calls {
		parts = append(parts, &genai.Part{FunctionCall: &genai.FunctionCall{
			ID:   fmt.Sprintf("fc-%d-%d", callIdx, j),
			Name: c.Name,
			Args: c.Args,
		}})
	}
	return &model.LLMResponse{
		Content: &genai.Content{Role: "model", Parts: parts},
		UsageMetadata: &genai.GenerateContentResponseUsageMetadata{
			PromptTokenCount:     step.PromptTokens,
			CandidatesTokenCount: step.OutputTokens,
			TotalTokenCount:      step.PromptTokens + step.OutputTokens,
		},
	}
}

// compile-time check that FakeModel is a model.LLM.
var _ model.LLM = (*FakeModel)(nil)

// ScriptedModel is a reactive scripted model.LLM: instead of replaying a fixed
// sequence like [FakeModel], it computes each turn from the request it is given.
// That lets one model drive the whole team — the planner and every per-class
// exploit agent — where each agent's conversation is independent, and lets a
// turn depend on earlier tool results (for example the callback URL an
// oob_token call returned). It never touches the network.
//
// The next function is called once per model turn with the full request. It
// decides what the model says by inspecting:
//
//   - which agent is asking — the system instruction and the first user message
//     name the vulnerability class (see [RequestText]); and
//   - the tool results so far — the function responses already in the
//     conversation (see [HasToolResult] and [ToolResult]).
//
// Return a step with Calls to drive a tool round-trip, or a step with only Text
// to end that agent's run. next must be safe for concurrent use if the engine
// ever runs agents in parallel; the helpers in this file only read the request.
type ScriptedModel struct {
	mu       sync.Mutex
	name     string
	next     func(req *model.LLMRequest) FakeStep
	calls    int
	requests []*model.LLMRequest
}

// NewScriptedModel builds a reactive scripted model named name. next computes
// each turn from the request; see [ScriptedModel].
func NewScriptedModel(name string, next func(req *model.LLMRequest) FakeStep) *ScriptedModel {
	return &ScriptedModel{name: name, next: next}
}

// Name reports the scripted model's name.
func (m *ScriptedModel) Name() string { return m.name }

// Capabilities reports no optional capabilities, like [FakeModel].
func (m *ScriptedModel) Capabilities() model.Capabilities { return model.Capabilities{} }

// Calls reports how many times GenerateContent has been invoked.
func (m *ScriptedModel) Calls() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.calls
}

// Requests returns the requests the model has answered, in order.
func (m *ScriptedModel) Requests() []*model.LLMRequest {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]*model.LLMRequest, len(m.requests))
	copy(out, m.requests)
	return out
}

// errNilNext is yielded when a ScriptedModel built with a nil next function is
// asked for a turn, instead of panicking on the nil call.
var errNilNext = errors.New("fakemodel: ScriptedModel has a nil next function")

// isEmpty reports whether a step carries nothing to say: no final text, no tool
// calls, and no error. stepResponse would render it as a response with no
// parts, which stalls the agent runtime (no tool call to dispatch, no text to
// end the run), so GenerateContent rejects it as a scripting bug.
func (s FakeStep) isEmpty() bool {
	return s.Text == "" && len(s.Calls) == 0 && s.Err == nil
}

// GenerateContent computes the next turn from the request via next.
func (m *ScriptedModel) GenerateContent(_ context.Context, req *model.LLMRequest, _ bool) iter.Seq2[*model.LLMResponse, error] {
	return func(yield func(*model.LLMResponse, error) bool) {
		m.mu.Lock()
		m.requests = append(m.requests, req)
		i := m.calls
		m.calls++
		next := m.next
		m.mu.Unlock()

		if next == nil {
			yield(nil, errNilNext)
			return
		}
		step := next(req)
		if step.Err != nil {
			yield(nil, step.Err)
			return
		}
		if step.isEmpty() {
			yield(nil, fmt.Errorf("fakemodel: scripted model %q returned an empty step for request %d (no text, no tool calls, no error)", m.name, i))
			return
		}
		yield(stepResponse(step, i), nil)
	}
}

// compile-time check that ScriptedModel is a model.LLM.
var _ model.LLM = (*ScriptedModel)(nil)

// --- request inspection helpers (for a ScriptedModel's next function) ---

// RequestText returns the system instruction and every text part of the
// request's conversation, joined by newlines. A ScriptedModel's next function
// uses it to tell which agent is asking: the planner's instruction and first
// message name the available classes, and an exploit agent's name the single
// class it attacks ("Attack the target for ssrf vulnerabilities.").
func RequestText(req *model.LLMRequest) string {
	if req == nil {
		return ""
	}
	var b strings.Builder
	if req.Config != nil && req.Config.SystemInstruction != nil {
		for _, p := range req.Config.SystemInstruction.Parts {
			if p != nil && p.Text != "" {
				b.WriteString(p.Text)
				b.WriteByte('\n')
			}
		}
	}
	for _, c := range req.Contents {
		if c == nil {
			continue
		}
		for _, p := range c.Parts {
			if p != nil && p.Text != "" {
				b.WriteString(p.Text)
				b.WriteByte('\n')
			}
		}
	}
	return b.String()
}

// functionResponses returns every function response in the request's
// conversation, in order. The runner appends one per dispatched tool call, so
// their presence and count track how far an agent's tool loop has progressed.
func functionResponses(req *model.LLMRequest) []*genai.FunctionResponse {
	if req == nil {
		return nil
	}
	var out []*genai.FunctionResponse
	for _, c := range req.Contents {
		if c == nil {
			continue
		}
		for _, p := range c.Parts {
			if p != nil && p.FunctionResponse != nil {
				out = append(out, p.FunctionResponse)
			}
		}
	}
	return out
}

// HasToolResult reports whether a tool named name has already returned a result
// in this conversation. A next function uses it to decide the next step without
// counting turns (robust to a step that emits several tool calls at once).
func HasToolResult(req *model.LLMRequest, name string) bool {
	for _, fr := range functionResponses(req) {
		if fr.Name == name {
			return true
		}
	}
	return false
}

// ToolResult returns the result map of the most recent call to the tool named
// name, and whether one was found. ADK encodes a function tool's return value
// as the function response's Response map (keyed by the result struct's JSON
// field names); a result ADK could not convert directly is nested under
// "result", which this unwraps. A next function reads, for example,
// ToolResult(req, "oob_token")["where"] to get the callback URL to attack.
func ToolResult(req *model.LLMRequest, name string) (map[string]any, bool) {
	var found map[string]any
	for _, fr := range functionResponses(req) {
		if fr.Name == name {
			found = fr.Response
		}
	}
	if found == nil {
		return nil, false
	}
	if inner, ok := found["result"].(map[string]any); ok {
		return inner, true
	}
	return found, true
}
