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
	"errors"
	"testing"
)

type recordingObserver struct {
	requests  []RequestEvent
	responses []ResponseEvent
}

func (r *recordingObserver) OnRequest(_ context.Context, ev RequestEvent) {
	r.requests = append(r.requests, ev)
}
func (r *recordingObserver) OnResponse(_ context.Context, ev ResponseEvent) {
	r.responses = append(r.responses, ev)
}

func TestWithObserver_NilReturnsUnwrapped(t *testing.T) {
	fp := &fakeProvider{}
	if got := WithObserver(fp, nil); got != Provider(fp) {
		t.Fatal("WithObserver(p, nil) must return p unchanged")
	}
}

func TestWithObserver_Generate(t *testing.T) {
	fp := &fakeProvider{genResp: "hello"}
	obs := &recordingObserver{}
	p := WithObserver(fp, obs)

	got, err := p.Generate(context.Background(), "the-prompt", &Options{Temperature: 0.2})
	if err != nil || got != "hello" {
		t.Fatalf("unexpected generate result: %q, %v", got, err)
	}
	if len(obs.requests) != 1 || obs.requests[0].Kind != CallGenerate || obs.requests[0].Prompt != "the-prompt" {
		t.Fatalf("unexpected request events: %+v", obs.requests)
	}
	if len(obs.responses) != 1 || obs.responses[0].Content != "hello" || obs.responses[0].Err != nil {
		t.Fatalf("unexpected response events: %+v", obs.responses)
	}
	if obs.requests[0].Model != "fake" {
		t.Errorf("expected model name propagated, got %q", obs.requests[0].Model)
	}
}

func TestWithObserver_ChatSurfacesToolCallsAndErrors(t *testing.T) {
	sentinel := errors.New("boom")
	fp := &fakeProvider{
		chatResp: Message{Role: RoleAssistant, ToolCalls: []ToolCall{{Name: "get_callers"}}},
		chatErr:  sentinel,
	}
	obs := &recordingObserver{}
	p := WithObserver(fp, obs)

	_, err := p.Chat(context.Background(), []Message{{Role: RoleUser, Content: "q"}}, nil)
	if !errors.Is(err, sentinel) {
		t.Fatalf("expected sentinel error, got %v", err)
	}
	if len(obs.responses) != 1 {
		t.Fatalf("expected 1 response event, got %d", len(obs.responses))
	}
	resp := obs.responses[0]
	if resp.Kind != CallChat || !errors.Is(resp.Err, sentinel) {
		t.Errorf("expected chat error event, got %+v", resp)
	}
	if len(resp.ToolCalls) != 1 || resp.ToolCalls[0].Name != "get_callers" {
		t.Errorf("expected tool calls surfaced to observer, got %+v", resp.ToolCalls)
	}
}

// TestWithObserver_ComposesWithRetry proves the two decorators stack cleanly
// (same Provider-wrapping-Provider shape) and that observing the inner side of
// retry reports each underlying attempt.
func TestWithObserver_ComposesWithRetry(t *testing.T) {
	sp := &scriptedProvider{failures: 1, failErr: errTransient}
	obs := &recordingObserver{}
	p := WithRetry(WithObserver(sp, obs), fastRetryConfig())

	got, err := p.Generate(context.Background(), "p", nil)
	if err != nil || got != "ok" {
		t.Fatalf("unexpected result: %q, %v", got, err)
	}
	// One failed attempt + one success = two observed responses.
	if len(obs.responses) != 2 {
		t.Fatalf("expected 2 observed attempts, got %d", len(obs.responses))
	}
	if obs.responses[0].Err == nil || obs.responses[1].Err != nil {
		t.Errorf("expected first attempt error then success, got %+v", obs.responses)
	}
}
