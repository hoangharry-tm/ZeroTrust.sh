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
	"strings"
	"testing"
)

func TestMessageWindow_AppendAndSnapshot(t *testing.T) {
	w := NewMessageWindow(Message{Role: RoleSystem, Content: "sys"})
	w.Append(Message{Role: RoleUser, Content: "hi"})
	if w.Len() != 2 {
		t.Fatalf("expected 2 messages, got %d", w.Len())
	}
	snap := w.Messages()
	snap[0].Content = "mutated"
	if w.Messages()[0].Content != "sys" {
		t.Error("Messages() must return a copy — window mutated through snapshot")
	}
}

func TestMessageWindow_CollapseSupersededToolResults(t *testing.T) {
	w := NewMessageWindow(
		Message{Role: RoleUser, Content: "prompt"},
		Message{Role: RoleAssistant, ToolCalls: []ToolCall{{Name: "get_callers"}}},
		Message{Role: RoleTool, Content: "big result one\nline two\nline three"},
		Message{Role: RoleAssistant, ToolCalls: []ToolCall{{Name: "get_callees"}}},
		Message{Role: RoleTool, Content: "big result two"},
		Message{Role: RoleAssistant, ToolCalls: []ToolCall{{Name: "get_callers"}}},
		Message{Role: RoleTool, Content: "big result three"},
	)

	// Keep only the most recent tool result full; collapse the other two.
	n := w.CollapseSupersededToolResults(1)
	if n != 2 {
		t.Fatalf("expected 2 collapsed, got %d", n)
	}

	msgs := w.Messages()
	if !strings.HasPrefix(msgs[2].Content, collapsedToolResultMarker) {
		t.Errorf("oldest tool result should be collapsed, got %q", msgs[2].Content)
	}
	if !strings.Contains(msgs[2].Content, "began: big result one") {
		t.Errorf("summary should reference first line, got %q", msgs[2].Content)
	}
	if msgs[6].Content != "big result three" {
		t.Errorf("most recent tool result must stay verbatim, got %q", msgs[6].Content)
	}
	// Non-tool messages untouched.
	if msgs[0].Content != "prompt" {
		t.Errorf("user message must not be collapsed, got %q", msgs[0].Content)
	}

	// Idempotent: re-collapsing collapses nothing new.
	if again := w.CollapseSupersededToolResults(1); again != 0 {
		t.Errorf("expected idempotent re-collapse (0), got %d", again)
	}
}

func TestMessageWindow_CollapseNoopWhenUnderKeep(t *testing.T) {
	w := NewMessageWindow(
		Message{Role: RoleTool, Content: "only one"},
	)
	if n := w.CollapseSupersededToolResults(2); n != 0 {
		t.Fatalf("expected 0 collapsed when fewer results than keep, got %d", n)
	}
}
