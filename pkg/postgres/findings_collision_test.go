//go:build integration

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

package postgres

import (
	"bytes"
	"context"
	"log/slog"
	"os"
	"strings"
	"testing"

	"github.com/hoangharry-tm/zerotrust/internal/shared/finding"
)

func tempDB(t *testing.T) *DB {
	t.Helper()
	dsn := os.Getenv("DATABASE_URL")
	if dsn == "" {
		t.Skip("DATABASE_URL not set — skipping Postgres-backed integration test")
	}
	db, err := Open(context.Background(), dsn)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

// withCapturedSlog redirects the default slog output to a buffer for the
// duration of fn, restoring the previous logger afterward.
func withCapturedSlog(t *testing.T, fn func()) string {
	t.Helper()
	var buf bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug})))
	defer slog.SetDefault(prev)
	fn()
	return buf.String()
}

// TestUpsertFinding_SameRunCollision_Warns is a regression test for a real
// gap found live on a full pkg/api benchmark scan: the dedup package's own
// pass reported 79 distinct findings, but only 19 rows survived in the
// table — every ComputeID(cwe, path, line) collision within the SAME run
// silently overwrote its predecessor via ON CONFLICT, with zero log trace.
// This proves the new pre-upsert collision check logs a WARN (not silence)
// when two writes in the same run_id hit the same finding_id.
func TestUpsertFinding_SameRunCollision_Warns(t *testing.T) {
	db := tempDB(t)
	ctx := context.Background()
	findingID := "collision-test-same-run"
	runID := "run-A"

	if err := db.UpsertFinding(ctx, FindingRow{
		FindingID: findingID, ProjectID: "proj-collision-test", RunID: runID,
		FilePath: "pkg/foo.go", LineStart: 10, LineEnd: 10, CWE: "CWE-22",
		Severity: "MEDIUM", Confidence: 0.75, SourcePath: "semantic",
		Justification: "first surface's reasoning",
	}); err != nil {
		t.Fatalf("first UpsertFinding: %v", err)
	}

	logOutput := withCapturedSlog(t, func() {
		if err := db.UpsertFinding(ctx, FindingRow{
			FindingID: findingID, ProjectID: "proj-collision-test", RunID: runID,
			FilePath: "pkg/foo.go", LineStart: 10, LineEnd: 10, CWE: "CWE-22",
			Severity: "HIGH", Confidence: 0.9, SourcePath: "semantic",
			Justification: "second, different surface's reasoning",
		}); err != nil {
			t.Fatalf("second UpsertFinding: %v", err)
		}
	})

	if !strings.Contains(logOutput, "UpsertFinding collision within the same run") {
		t.Errorf("expected a same-run collision WARN, got log output:\n%s", logOutput)
	}
	if !strings.Contains(logOutput, "first surface's reasoning") {
		t.Errorf("expected the OLD justification in the collision log, got:\n%s", logOutput)
	}
}

// TestUpsertFinding_CrossRunUpdate_NoWarn is the negative case: updating the
// same finding_id from a DIFFERENT run_id (the exact re-scan scenario
// ComputeID's own doc comment says this key is FOR) must not log a
// collision warning — that's the intended, expected update path.
func TestUpsertFinding_CrossRunUpdate_NoWarn(t *testing.T) {
	db := tempDB(t)
	ctx := context.Background()
	findingID := "collision-test-cross-run"

	if err := db.UpsertFinding(ctx, FindingRow{
		FindingID: findingID, ProjectID: "proj-collision-test", RunID: "run-A",
		FilePath: "pkg/bar.go", LineStart: 20, LineEnd: 20, CWE: "CWE-89",
		Severity: "LOW", Confidence: 0.5, SourcePath: "semantic",
	}); err != nil {
		t.Fatalf("first UpsertFinding: %v", err)
	}

	logOutput := withCapturedSlog(t, func() {
		if err := db.UpsertFinding(ctx, FindingRow{
			FindingID: findingID, ProjectID: "proj-collision-test", RunID: "run-B",
			FilePath: "pkg/bar.go", LineStart: 20, LineEnd: 20, CWE: "CWE-89",
			Severity: "LOW", Confidence: 0.6, SourcePath: "semantic",
		}); err != nil {
			t.Fatalf("second UpsertFinding (different run): %v", err)
		}
	})

	if strings.Contains(logOutput, "UpsertFinding collision within the same run") {
		t.Errorf("a cross-run re-scan update must not be logged as a collision, got:\n%s", logOutput)
	}
}

// TestUpsertFinding_DistinctSurfacesSameSink_TwoRows is the end-to-end proof of
// the Task-1 root-cause fix. Two genuinely-different Analysis surfaces
// (different entry-point functions) whose taint paths converge on the SAME
// (cwe, file, sinkLine) used to compute the SAME finding_id under the bare
// ComputeID(cwe, path, line) key, so one silently overwrote the other within a
// run (dedup counted 79, only 19 rows survived). With ComputeSurfaceID mixing
// in each surface's stable declaration identity, they now get DISTINCT
// finding_ids and both persist as separate rows.
func TestUpsertFinding_DistinctSurfacesSameSink_TwoRows(t *testing.T) {
	db := tempDB(t)
	ctx := context.Background()
	const projectID = "proj-distinct-surface-test"
	runID := "run-distinct"

	// Same converged sink for both surfaces.
	cwe, sinkFile, sinkLine := "CWE-89", "internal/db/store.go", 88

	// Two different entry surfaces reaching that sink.
	idA := finding.ComputeSurfaceID(cwe, sinkFile, sinkLine,
		finding.SurfaceDiscriminator("handleLogin", "internal/api/auth.go", 20))
	idB := finding.ComputeSurfaceID(cwe, sinkFile, sinkLine,
		finding.SurfaceDiscriminator("handleSearch", "internal/api/search.go", 55))

	if idA == idB {
		t.Fatalf("precondition failed: distinct surfaces must have distinct IDs (idA=%s idB=%s)", idA, idB)
	}

	// Clean any residue from a prior run of this test.
	t.Cleanup(func() {
		db.gorm.WithContext(ctx).Where("project_id = ?", projectID).Delete(&findingModel{})
	})
	db.gorm.WithContext(ctx).Where("project_id = ?", projectID).Delete(&findingModel{})

	for _, id := range []string{idA, idB} {
		if err := db.UpsertFinding(ctx, FindingRow{
			FindingID: id, ProjectID: projectID, RunID: runID,
			FilePath: sinkFile, LineStart: sinkLine, LineEnd: sinkLine, CWE: cwe,
			Severity: "HIGH", Confidence: 0.8, SourcePath: "semantic",
			Justification: "surface " + id,
		}); err != nil {
			t.Fatalf("UpsertFinding %s: %v", id, err)
		}
	}

	rows, err := db.ListFindings(ctx, projectID)
	if err != nil {
		t.Fatalf("ListFindings: %v", err)
	}
	if len(rows) != 2 {
		t.Fatalf("expected 2 distinct rows for two different surfaces sharing a sink, got %d", len(rows))
	}
}

// TestUpsertFinding_SameSurfaceReScan_OneRowUpdate proves the complementary
// property: the SAME real surface re-processed (same declaration identity,
// same sink) resolves to ONE finding_id and updates a single row in place —
// the re-scan / cross-run property ComputeID was originally designed for is
// preserved end-to-end under the new key.
func TestUpsertFinding_SameSurfaceReScan_OneRowUpdate(t *testing.T) {
	db := tempDB(t)
	ctx := context.Background()
	const projectID = "proj-same-surface-rescan-test"

	cwe, sinkFile, sinkLine := "CWE-22", "pkg/api/plugins.go", 137
	disc := finding.SurfaceDiscriminator("getPluginAssets", "pkg/api/plugins.go", 100)
	id := finding.ComputeSurfaceID(cwe, sinkFile, sinkLine, disc)

	t.Cleanup(func() {
		db.gorm.WithContext(ctx).Where("project_id = ?", projectID).Delete(&findingModel{})
	})
	db.gorm.WithContext(ctx).Where("project_id = ?", projectID).Delete(&findingModel{})

	// First scan (run-1) then a re-scan of unchanged code (run-2).
	for i, runID := range []string{"rescan-run-1", "rescan-run-2"} {
		sev := "MEDIUM"
		conf := 0.7
		if i == 1 {
			sev, conf = "HIGH", 0.9
		}
		if err := db.UpsertFinding(ctx, FindingRow{
			FindingID: id, ProjectID: projectID, RunID: runID,
			FilePath: sinkFile, LineStart: sinkLine, LineEnd: sinkLine, CWE: cwe,
			Severity: sev, Confidence: conf, SourcePath: "semantic",
		}); err != nil {
			t.Fatalf("UpsertFinding %s: %v", runID, err)
		}
	}

	rows, err := db.ListFindings(ctx, projectID)
	if err != nil {
		t.Fatalf("ListFindings: %v", err)
	}
	if len(rows) != 1 {
		t.Fatalf("expected 1 row after re-scan of unchanged surface, got %d", len(rows))
	}
	if rows[0].Severity != "HIGH" {
		t.Errorf("expected re-scan to UPDATE the row to HIGH, got %s", rows[0].Severity)
	}
}
