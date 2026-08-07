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

import "testing"

func TestEstimateTokens_Empty(t *testing.T) {
	if got := estimateTokens(""); got != 0 {
		t.Errorf("estimateTokens(\"\") = %d, want 0", got)
	}
}

func TestEstimateTokens_NonEmptyIsPositiveAndMonotonic(t *testing.T) {
	short := estimateTokens("hello world")
	long := estimateTokens("hello world, this is a considerably longer sentence with many more tokens in it")
	if short == 0 {
		// Encoding data unavailable (e.g. no network/cache on this machine) —
		// estimateTokens degrades to 0 by design; nothing more to assert.
		t.Skip("tiktoken encoding unavailable in this environment")
	}
	if long <= short {
		t.Errorf("expected longer text to produce a higher token estimate: short=%d long=%d", short, long)
	}
}
