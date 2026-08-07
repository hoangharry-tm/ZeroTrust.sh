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

package enrichment

import (
	"context"
	"fmt"
	"testing"

	"github.com/hoangharry-tm/zerotrust/internal/semantic/targeting"
	cpg "github.com/hoangharry-tm/zerotrust/internal/shared/cpg_engine"
)

// TestEnrich_ConcurrentSurfaces_NoDropsOrDuplicates exercises Enrich with
// enough surfaces (30) to actually run concurrently at the default
// GOMAXPROCS*2 goroutine limit, and asserts every input surface produced
// exactly one corresponding output at the correct index — a regression test
// for the indexed-slice-write refactor (each goroutine writes enriched[i]
// directly instead of appending under a shared mutex). An off-by-one in
// index capture, or a race between two goroutines both landing on the same
// index, would cause a surface to be dropped or duplicated.
func TestEnrich_ConcurrentSurfaces_NoDropsOrDuplicates(t *testing.T) {
	const n = 30
	surfaces := make([]targeting.Surface, n)
	for i := 0; i < n; i++ {
		surfaces[i] = targeting.Surface{
			ID:           fmt.Sprintf("surf%d", i),
			FunctionName: fmt.Sprintf("fn%d", i),
			File:         fmt.Sprintf("File%d.java", i),
		}
	}

	mock := &bfsMockGraph{
		getCallersFunc: func(id string) ([]cpg.Node, error) { return nil, nil },
		projectWideFunc: func(ids []string, lang string) ([]cpg.TaintPath, error) {
			return nil, nil
		},
	}

	e := New(mock, "nonexistent", true)
	got, err := e.Enrich(context.Background(), surfaces, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}

	if len(got) != n {
		t.Fatalf("expected %d enriched surfaces, got %d", n, len(got))
	}

	seen := make(map[string]int, n)
	for i, es := range got {
		seen[es.ID]++
		// Index-addressed writes should also preserve input order.
		if es.ID != surfaces[i].ID {
			t.Errorf("index %d: expected surface ID %q at this position, got %q (order/index bug)",
				i, surfaces[i].ID, es.ID)
		}
	}
	for i := 0; i < n; i++ {
		id := fmt.Sprintf("surf%d", i)
		if seen[id] != 1 {
			t.Errorf("surface %q appeared %d times, want exactly 1 (dropped or duplicated)", id, seen[id])
		}
	}
}
