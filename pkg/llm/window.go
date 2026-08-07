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
	"fmt"
	"strings"
)

// MessageWindow is a small, bounded conversation buffer for a single
// tool-calling loop. It exists to bound context growth in a loop that appends
// raw tool-result messages every round: a large tool result from round 1 is
// still sitting in full in the context at round 8, even after the model has
// moved on, inside a token budget that is already the pipeline's largest.
//
// It is DELIBERATELY narrow — matched to this codebase's actual loop shape (a
// bounded, single-surface, in-process tool loop, see
// internal/semantic/analysis.runToolLoop) and nothing more. It is NOT a
// multi-session memory store, does no embedding-based salience ranking, and
// does no LLM-summarisation round-trip (the "summary" here is a cheap
// deterministic one-liner, not a model call). If you find yourself wanting any
// of those, this is the wrong type.
//
// MessageWindow is not safe for concurrent use; a tool loop drives one
// sequentially.
type MessageWindow struct {
	messages []Message
}

// NewMessageWindow returns a window seeded with the given messages (typically
// the initial system/user prompt).
func NewMessageWindow(seed ...Message) *MessageWindow {
	w := &MessageWindow{}
	w.Append(seed...)
	return w
}

// Append adds one or more messages to the end of the window.
func (w *MessageWindow) Append(m ...Message) {
	w.messages = append(w.messages, m...)
}

// Messages returns the current window contents. The returned slice is a copy;
// mutating it does not affect the window (callers pass it straight to
// Provider.Chat, which must see a stable snapshot).
func (w *MessageWindow) Messages() []Message {
	out := make([]Message, len(w.messages))
	copy(out, w.messages)
	return out
}

// Len reports the number of messages currently in the window.
func (w *MessageWindow) Len() int { return len(w.messages) }

// collapsedToolResultMarker prefixes a tool-result message whose full content
// has been replaced by a one-line summary, so it is idempotent to re-collapse
// (an already-collapsed message is left untouched) and visible in logs.
const collapsedToolResultMarker = "[collapsed tool result] "

// CollapseSupersededToolResults replaces the content of older RoleTool
// messages with a compact one-line summary, keeping only the `keep` most
// recent tool-result messages at full fidelity. It returns the number of
// messages it collapsed this call.
//
// Rationale: once the model has read a tool result and moved on (issued
// further calls or narrowed its reasoning), the full result body no longer
// needs to occupy the context budget — a one-line "what this was" pointer is
// enough for the transcript to stay coherent while freeing tokens for the
// rounds that matter. Only RoleTool messages are ever touched; user/assistant/
// system turns and the most recent `keep` tool results are left verbatim.
// Already-collapsed messages are skipped, so repeated calls are idempotent.
func (w *MessageWindow) CollapseSupersededToolResults(keep int) int {
	if keep < 0 {
		keep = 0
	}
	// Indices of tool-result messages, oldest first.
	var toolIdx []int
	for i, m := range w.messages {
		if m.Role == RoleTool {
			toolIdx = append(toolIdx, i)
		}
	}
	if len(toolIdx) <= keep {
		return 0
	}
	collapsed := 0
	// Collapse everything except the last `keep` tool results.
	for _, i := range toolIdx[:len(toolIdx)-keep] {
		if strings.HasPrefix(w.messages[i].Content, collapsedToolResultMarker) {
			continue
		}
		w.messages[i].Content = summarizeToolResult(w.messages[i].Content)
		collapsed++
	}
	return collapsed
}

// summarizeToolResult produces a one-line deterministic summary of a
// tool-result body: its size plus a truncated first non-empty line, enough for
// the model to recall "there was a result here and roughly what it was"
// without carrying the whole payload.
func summarizeToolResult(content string) string {
	firstLine := ""
	for _, ln := range strings.Split(content, "\n") {
		if s := strings.TrimSpace(ln); s != "" {
			firstLine = s
			break
		}
	}
	const max = 120
	if len(firstLine) > max {
		firstLine = firstLine[:max] + "…"
	}
	return fmt.Sprintf("%s%d chars, superseded; began: %s", collapsedToolResultMarker, len(content), firstLine)
}
