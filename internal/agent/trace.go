package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"iter"
	"os"
	"path/filepath"
	"sync"
	"time"

	"google.golang.org/adk/v2/model"
	"google.golang.org/genai"
)

// TraceFileName is the JSONL transcript the tracer appends to under the engine's
// trace directory. One record per model call. It is exported so the pipeline can
// record the same relative path in run.json without the two drifting apart.
const TraceFileName = "llm.jsonl"

// Trace record roles.
const (
	traceRolePlanner    = "planner"
	traceRoleSpecialist = "specialist"
)

// gapTraceWriteFailed is the attack gap recorded when a trace line could not be
// written: a trace that is silently incomplete must not look complete.
const gapTraceWriteFailed = "llm trace could not be fully written"

// llmTracer appends one JSONL record per model call to the run's trace file:
// the full request the model received and the full response it emitted, never
// truncated. It is opt-in (the engine builds one only when --trace is set) and
// shared across the planner and every specialist so call indices are monotonic
// across the whole run.
//
// Sensitivity: the transcript carries fenced untrusted target content verbatim,
// and a request echoes earlier tool results that may include the victim's
// per-run credentials and session. Nothing is scrubbed here by design — the
// point is a faithful record. Capture it locally and scrub before publishing.
type llmTracer struct {
	mu       sync.Mutex
	f        *os.File
	nextIdx  int
	writeErr error // first marshal/write error, surfaced as an attack gap
	now      func() time.Time
}

// newLLMTracer creates the trace directory and opens its JSONL file for append.
// It fails loudly: a run asked to trace that cannot write the trace is an error,
// not a silent skip.
func newLLMTracer(dir string) (*llmTracer, error) {
	// 0o700: the trace tree carries the victim's per-run credentials (echoed in
	// tool results) and fenced untrusted content, so keep it owner-only like the
	// rest of runs/<id>/.
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("agent: create trace dir: %w", err)
	}
	path := filepath.Join(dir, TraceFileName)
	//nolint:gosec // G304: dir is the run's own trace directory (runs/<id>/trace), pipeline-controlled, not attacker input; TraceFileName is a fixed constant.
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return nil, fmt.Errorf("agent: open trace file: %w", err)
	}
	return &llmTracer{f: f, now: time.Now}, nil
}

// close flushes and closes the trace file. Safe on a nil tracer.
func (t *llmTracer) close() error {
	if t == nil || t.f == nil {
		return nil
	}
	return t.f.Close()
}

// firstErr returns the first marshal/write error the tracer hit, or nil.
func (t *llmTracer) firstErr() error {
	if t == nil {
		return nil
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.writeErr
}

// record appends one record for a single model call. req is the request as the
// model received it (after every before-model callback) and resp/callErr are
// what it returned. Everything is marshalled whole — no field is truncated.
func (t *llmTracer) record(agentName, role, class string, req *model.LLMRequest, resp *model.LLMResponse, callErr error) {
	t.mu.Lock()
	defer t.mu.Unlock()

	rec := traceRecord{
		Timestamp: t.now().UTC().Format(time.RFC3339Nano),
		CallIndex: t.nextIdx,
		Agent:     agentName,
		Role:      role,
		Class:     class,
		Request:   buildTraceRequest(req),
	}
	t.nextIdx++
	if req != nil {
		rec.Model = req.Model
	}
	if callErr != nil {
		rec.Error = callErr.Error()
	}
	if resp != nil {
		rec.Response = buildTraceResponse(resp)
	}

	b, err := json.Marshal(rec)
	if err != nil {
		t.noteErr(fmt.Errorf("marshal trace record %d: %w", rec.CallIndex, err))
		return
	}
	b = append(b, '\n')
	if _, err := t.f.Write(b); err != nil {
		t.noteErr(fmt.Errorf("write trace record %d: %w", rec.CallIndex, err))
	}
}

// noteErr records the first error only; the caller already holds t.mu.
func (t *llmTracer) noteErr(err error) {
	if t.writeErr == nil {
		t.writeErr = err
	}
}

// traceRecord is one line of the JSONL transcript.
type traceRecord struct {
	Timestamp string         `json:"ts"`
	CallIndex int            `json:"call_index"`
	Agent     string         `json:"agent"`           // the ADK agent name (e.g. "exploit-ssrf-0")
	Role      string         `json:"role"`            // "planner" | "specialist"
	Class     string         `json:"class,omitempty"` // vuln class for a specialist; empty for the planner
	Model     string         `json:"model"`           // the model id the request named
	Request   traceRequest   `json:"request"`
	Response  *traceResponse `json:"response,omitempty"`
	Error     string         `json:"error,omitempty"` // set when the call failed instead of returning a response
}

// traceRequest is the full request, split so the system instruction and tool
// declarations read on their own rather than buried inside the generation
// config (where genai keeps them). GenerationConfig holds everything else —
// temperature, tool config, response settings — unchanged.
type traceRequest struct {
	Model             string                       `json:"model,omitempty"`
	SystemInstruction *genai.Content               `json:"system_instruction,omitempty"`
	Contents          []*genai.Content             `json:"contents,omitempty"`
	Tools             []*genai.Tool                `json:"tools,omitempty"`
	GenerationConfig  *genai.GenerateContentConfig `json:"generation_config,omitempty"`
}

// traceResponse is the full response: content (with any text and tool-call
// parts), the tool calls surfaced explicitly with their arguments, the finish
// reason, and the token usage the model reported.
type traceResponse struct {
	Content      *genai.Content                              `json:"content,omitempty"`
	ToolCalls    []traceToolCall                             `json:"tool_calls,omitempty"`
	FinishReason string                                      `json:"finish_reason,omitempty"`
	Usage        *genai.GenerateContentResponseUsageMetadata `json:"usage,omitempty"`
	ModelVersion string                                      `json:"model_version,omitempty"`
}

// traceToolCall is one function call the model emitted, with its arguments.
type traceToolCall struct {
	ID   string         `json:"id,omitempty"`
	Name string         `json:"name"`
	Args map[string]any `json:"args,omitempty"`
}

// buildTraceRequest snapshots a request. It copies Config by value and nils the
// system instruction and tools on the copy so GenerationConfig does not repeat
// what is surfaced on its own; the original request is left untouched.
func buildTraceRequest(req *model.LLMRequest) traceRequest {
	if req == nil {
		return traceRequest{}
	}
	tr := traceRequest{Model: req.Model, Contents: req.Contents}
	if req.Config != nil {
		cfg := *req.Config
		tr.SystemInstruction = cfg.SystemInstruction
		tr.Tools = cfg.Tools
		cfg.SystemInstruction = nil
		cfg.Tools = nil
		tr.GenerationConfig = &cfg
	}
	return tr
}

// buildTraceResponse snapshots a response, surfacing its tool calls explicitly.
func buildTraceResponse(resp *model.LLMResponse) *traceResponse {
	out := &traceResponse{
		Content:      resp.Content,
		FinishReason: string(resp.FinishReason),
		Usage:        resp.UsageMetadata,
		ModelVersion: resp.ModelVersion,
	}
	for fc := range resp.FunctionCalls() {
		out.ToolCalls = append(out.ToolCalls, traceToolCall{ID: fc.ID, Name: fc.Name, Args: fc.Args})
	}
	return out
}

// tracingModel wraps a model.LLM so that every call appends a transcript record
// to the shared tracer. It is installed per agent, so each record carries that
// agent's identity (planner vs specialist, and the specialist's class) with no
// need to recover it from the callback context. The wrap is transparent: Name
// and Capabilities forward to the inner model, and the request/responses pass
// through unchanged.
//
// It sees the request at the point the model is actually called — after every
// before-model callback (fencing, the force-first-tool-call nudge) has run — so
// the record is exactly what the model received. The engine runs non-streaming,
// so one response is yielded per call and each call produces one record; a
// streaming inner model would produce one record per chunk.
type tracingModel struct {
	inner  model.LLM
	tracer *llmTracer
	agent  string
	role   string
	class  string
}

// newTracingModel wraps inner so its calls are traced. When tr is nil (tracing
// off) it returns inner unchanged, so a non-traced run carries no wrapper and no
// overhead beyond this nil check.
func newTracingModel(inner model.LLM, tr *llmTracer, agentName, role, class string) model.LLM {
	if tr == nil {
		return inner
	}
	return &tracingModel{inner: inner, tracer: tr, agent: agentName, role: role, class: class}
}

func (m *tracingModel) Name() string                     { return m.inner.Name() }
func (m *tracingModel) Capabilities() model.Capabilities { return m.inner.Capabilities() }

func (m *tracingModel) GenerateContent(ctx context.Context, req *model.LLMRequest, stream bool) iter.Seq2[*model.LLMResponse, error] {
	seq := m.inner.GenerateContent(ctx, req, stream)
	return func(yield func(*model.LLMResponse, error) bool) {
		for resp, err := range seq {
			m.tracer.record(m.agent, m.role, m.class, req, resp, err)
			if !yield(resp, err) {
				return
			}
		}
	}
}

// compile-time check that the wrapper is a model.LLM.
var _ model.LLM = (*tracingModel)(nil)
