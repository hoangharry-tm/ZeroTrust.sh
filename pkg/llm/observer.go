// Copyright 2026 Minh Hoang Ton
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package llm

import (
	"context"
	"time"
)

// Observability hooks — a small, optional callback mechanism so request/
// response logging and metrics can be centralised instead of scattered as
// ad-hoc slog calls across every call site. It composes exactly like WithRetry:
// a Provider wrapping another Provider, transparent to callers. This is the
// narrow, honest analog of LangChain's callback system — it observes only what
// the Provider interface actually sees (Generate/Chat request + response,
// including any tool_calls the model returned). It does NOT observe tool
// EXECUTION: that happens in the caller's loop (e.g. analysis.runToolLoop
// dispatching CPG queries), outside any Provider, so a Provider-level decorator
// genuinely cannot see it — that stays the caller's concern.

// CallKind identifies which Provider method produced an event.
type CallKind string

const (
	CallGenerate CallKind = "generate"
	CallChat     CallKind = "chat"
)

// RequestEvent is passed to Observer.OnRequest before a call is sent.
// Exactly one of Prompt (CallGenerate) or Messages (CallChat) is populated.
type RequestEvent struct {
	Kind     CallKind
	Model    string
	Prompt   string    // set for CallGenerate
	Messages []Message // set for CallChat
	Options  *Options
}

// ResponseEvent is passed to Observer.OnResponse after a call returns, whether
// it succeeded or failed. On error, Content/ToolCalls are zero and Err is set.
type ResponseEvent struct {
	Kind      CallKind
	Model     string
	Content   string
	ToolCalls []ToolCall
	Err       error
	Elapsed   time.Duration
}

// Observer receives notifications about Provider request/response activity.
// Implementations must be safe for concurrent use if the wrapped Provider is
// called concurrently, and must not block for long — they run inline on the
// call path. A nil Observer is never invoked (WithObserver returns the
// provider unwrapped).
type Observer interface {
	OnRequest(ctx context.Context, ev RequestEvent)
	OnResponse(ctx context.Context, ev ResponseEvent)
}

// WithObserver wraps p so every Generate/Chat call notifies obs before the
// request and after the response. Ping and ModelName pass through unwrapped —
// same rationale as WithRetry: neither carries request/response semantics worth
// observing. If obs is nil, p is returned unchanged (zero overhead).
//
// Composes with WithRetry in either order. Wrapping retry(observer(p)) reports
// each underlying attempt; wrapping observer(retry(p)) reports one event per
// logical call after retries settle — pick the order matching what you want to
// measure.
func WithObserver(p Provider, obs Observer) Provider {
	if obs == nil {
		return p
	}
	return &observerProvider{next: p, obs: obs}
}

type observerProvider struct {
	next Provider
	obs  Observer
}

func (o *observerProvider) ModelName() string              { return o.next.ModelName() }
func (o *observerProvider) Ping(ctx context.Context) error { return o.next.Ping(ctx) }

func (o *observerProvider) Generate(ctx context.Context, prompt string, opts *Options) (string, error) {
	o.obs.OnRequest(ctx, RequestEvent{
		Kind: CallGenerate, Model: o.next.ModelName(), Prompt: prompt, Options: opts,
	})
	start := time.Now()
	resp, err := o.next.Generate(ctx, prompt, opts)
	o.obs.OnResponse(ctx, ResponseEvent{
		Kind: CallGenerate, Model: o.next.ModelName(), Content: resp, Err: err, Elapsed: time.Since(start),
	})
	return resp, err
}

func (o *observerProvider) Chat(ctx context.Context, messages []Message, opts *Options) (Message, error) {
	o.obs.OnRequest(ctx, RequestEvent{
		Kind: CallChat, Model: o.next.ModelName(), Messages: messages, Options: opts,
	})
	start := time.Now()
	msg, err := o.next.Chat(ctx, messages, opts)
	o.obs.OnResponse(ctx, ResponseEvent{
		Kind: CallChat, Model: o.next.ModelName(), Content: msg.Content, ToolCalls: msg.ToolCalls, Err: err, Elapsed: time.Since(start),
	})
	return msg, err
}
