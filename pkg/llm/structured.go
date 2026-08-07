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
	"encoding/json"
	"fmt"
	"strings"
)

// Structured-output binding — a first-class primitive for "ask the model a
// question, get a validated Go struct back", so every caller doesn't have to
// hand-roll JSON extraction. This is the reusable, general-purpose half of
// what internal/semantic/analysis/verdict.go does today.
//
// SCOPE NOTE — deliberately NOT a generic version of verdict.go's field
// salvage. verdict.go's parseVerdict has a second recovery stage
// (salvageVerdict) that regex-extracts individual fields from JSON that failed
// to parse strictly — a battle-tested, incident-driven path (a model glitched
// mid-string and corrupted an otherwise-correct verdict). That salvage is
// inherently field-shape-specific (it knows "exploitable" is the one
// load-bearing field and the rest degrade to zero values); a reflection-based
// generic version could not make the same "which field is decision-critical"
// judgement and would be strictly less robust while looking equally
// authoritative. So GenerateStructured provides ONLY the general, provably
// robust layer — JSON-constrained decoding (Options.JSON) plus first-brace /
// last-brace extraction to survive prose or markdown fences around the object.
// A caller that needs malformed-JSON salvage keeps owning that specialised
// logic (verdict.go is intentionally left unchanged). Do not migrate
// verdict.go onto this without first proving equivalent salvage robustness.

// ExtractJSONObject returns the substring of raw spanning the first '{' to the
// last '}' (inclusive), discarding any leading/trailing prose or markdown
// fences the model wrapped the object in. Reports ok=false when no plausible
// object span is present. This is the same tolerant extraction strategy
// parseVerdict uses; it is exported so structured-output callers share one
// implementation instead of re-deriving it.
func ExtractJSONObject(raw string) (candidate string, ok bool) {
	start := strings.IndexByte(raw, '{')
	end := strings.LastIndexByte(raw, '}')
	if start == -1 || end == -1 || start >= end {
		return "", false
	}
	return raw[start : end+1], true
}

// DecodeStructured extracts a JSON object from raw (tolerating surrounding
// prose) and strictly unmarshals it into T. It performs no field salvage — a
// strict unmarshal failure is returned as an error (see the scope note above).
func DecodeStructured[T any](raw string) (T, error) {
	var out T
	candidate, ok := ExtractJSONObject(raw)
	if !ok {
		return out, fmt.Errorf("llm: no JSON object found in response")
	}
	if err := json.Unmarshal([]byte(candidate), &out); err != nil {
		return out, fmt.Errorf("llm: decode structured output: %w", err)
	}
	return out, nil
}

// GenerateStructured binds a Go struct to a single-shot Generate call: it
// forces JSON-constrained decoding on (a copy of) opts, sends prompt, and
// returns the response decoded into T. The caller's opts is never mutated.
//
// Example:
//
//	type verdict struct{ Exploitable bool `json:"exploitable"` }
//	v, err := llm.GenerateStructured[verdict](ctx, provider, prompt, opts)
func GenerateStructured[T any](ctx context.Context, p Provider, prompt string, opts *Options) (T, error) {
	var zero T
	var o Options
	if opts != nil {
		o = *opts
	}
	o.JSON = true
	raw, err := p.Generate(ctx, prompt, &o)
	if err != nil {
		return zero, err
	}
	return DecodeStructured[T](raw)
}
