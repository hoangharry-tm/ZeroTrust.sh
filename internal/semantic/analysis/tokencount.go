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

package analysis

import (
	"log/slog"
	"sync"

	"github.com/pkoukk/tiktoken-go"
)

// estimateTokens returns a rough token count for s, for debug-log cost
// estimation only — never used to gate prompt construction or truncation
// (those already use byte/line budgets tuned to real incidents; token
// counting here is purely observational). Uses a single fixed OpenAI
// encoding (cl100k_base) regardless of which provider actually served the
// request: accurate for the OpenAI provider, an approximation for Ollama
// models (qwen3.5/qwen2.5-coder use their own tokenizers, not tiktoken's),
// which is acceptable since the intended use is ballpark cost planning
// before running against paid frontier models, not billing precision for
// local runs.
//
// tiktoken-go's encoding init can fetch/cache BPE vocab data on first use;
// if that fails (e.g. no network and no local cache on a fresh machine),
// estimation degrades to returning 0 rather than erroring the scan — this
// is a debug-log nicety, not a correctness dependency.
var (
	tokenEncOnce sync.Once
	tokenEnc     *tiktoken.Tiktoken
)

func tokenEncoding() *tiktoken.Tiktoken {
	tokenEncOnce.Do(func() {
		enc, err := tiktoken.GetEncoding("cl100k_base")
		if err != nil {
			slog.Debug("analysis: tiktoken encoding unavailable, token estimates disabled", "err", err)
			return
		}
		tokenEnc = enc
	})
	return tokenEnc
}

func estimateTokens(s string) int {
	enc := tokenEncoding()
	if enc == nil || s == "" {
		return 0
	}
	return len(enc.Encode(s, nil, nil))
}
