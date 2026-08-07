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

// fakeProvider is a fully controllable Provider for the structured/observer
// tests: it records the last request and returns a scripted response/error.
type fakeProvider struct {
	genResp   string
	genErr    error
	chatResp  Message
	chatErr   error
	lastOpts  *Options
	lastPromp string
	lastMsgs  []Message
	genCalls  int
	chatCalls int
}

func (f *fakeProvider) ModelName() string          { return "fake" }
func (f *fakeProvider) Ping(context.Context) error { return nil }
func (f *fakeProvider) Generate(_ context.Context, prompt string, opts *Options) (string, error) {
	f.genCalls++
	f.lastPromp = prompt
	f.lastOpts = opts
	return f.genResp, f.genErr
}
func (f *fakeProvider) Chat(_ context.Context, msgs []Message, opts *Options) (Message, error) {
	f.chatCalls++
	f.lastMsgs = msgs
	f.lastOpts = opts
	return f.chatResp, f.chatErr
}

type sampleOut struct {
	Exploitable bool   `json:"exploitable"`
	CWE         string `json:"cwe"`
}

func TestExtractJSONObject(t *testing.T) {
	tests := []struct {
		name   string
		in     string
		want   string
		wantOK bool
	}{
		{"clean", `{"a":1}`, `{"a":1}`, true},
		{"prose_wrapped", "Sure, here it is:\n{\"a\":1}\nHope that helps", `{"a":1}`, true},
		{"markdown_fence", "```json\n{\"a\":1}\n```", `{"a":1}`, true},
		{"no_object", "there is nothing here", "", false},
		{"reversed_braces", "} then {", "", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, ok := ExtractJSONObject(tt.in)
			if ok != tt.wantOK || got != tt.want {
				t.Fatalf("ExtractJSONObject(%q) = (%q,%v), want (%q,%v)", tt.in, got, ok, tt.want, tt.wantOK)
			}
		})
	}
}

func TestDecodeStructured(t *testing.T) {
	got, err := DecodeStructured[sampleOut]("blah blah {\"exploitable\":true,\"cwe\":\"CWE-89\"} trailing")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !got.Exploitable || got.CWE != "CWE-89" {
		t.Fatalf("unexpected decode: %+v", got)
	}

	if _, err := DecodeStructured[sampleOut]("no json here"); err == nil {
		t.Fatal("expected error for missing object")
	}
	if _, err := DecodeStructured[sampleOut](`{"exploitable": not-valid}`); err == nil {
		t.Fatal("expected error for malformed json")
	}
}

func TestGenerateStructured_ForcesJSONAndDecodes(t *testing.T) {
	fp := &fakeProvider{genResp: `{"exploitable":true,"cwe":"CWE-22"}`}
	// Pass opts with JSON deliberately off to prove the helper turns it on
	// without mutating the caller's struct.
	callerOpts := &Options{Temperature: 0.1, JSON: false}
	got, err := GenerateStructured[sampleOut](context.Background(), fp, "prompt", callerOpts)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !got.Exploitable || got.CWE != "CWE-22" {
		t.Fatalf("unexpected result: %+v", got)
	}
	if !fp.lastOpts.JSON {
		t.Error("expected GenerateStructured to force Options.JSON=true")
	}
	if callerOpts.JSON {
		t.Error("caller's Options must not be mutated")
	}
	if fp.lastOpts.Temperature != 0.1 {
		t.Error("expected other options to be preserved")
	}
}

func TestGenerateStructured_PropagatesProviderError(t *testing.T) {
	sentinel := errors.New("backend down")
	fp := &fakeProvider{genErr: sentinel}
	_, err := GenerateStructured[sampleOut](context.Background(), fp, "p", nil)
	if !errors.Is(err, sentinel) {
		t.Fatalf("expected provider error, got %v", err)
	}
}
