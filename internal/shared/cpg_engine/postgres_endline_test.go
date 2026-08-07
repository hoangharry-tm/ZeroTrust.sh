//go:build integration

package cpg_engine

import (
	"context"
	"testing"

	"github.com/hoangharry-tm/zerotrust/pkg/postgres"
)

// TestEndLineRoundTripProof guards the DB-backed CPG cache path specifically
// for EndLine: the write side (IngestNodeBatch's COPY + temp-table merge)
// and read side (QueryNodesByFile's SELECT + NodeCursor.Scan) both list
// columns positionally, so a column-order slip compiles fine and every
// pre-existing test still passes (none of them asserted on EndLine before
// this field existed) while silently corrupting or dropping the value. This
// writes a distinctive EndLine, reads it back through the real code path
// against a live Postgres instance, and checks neighboring fields (Line,
// Name) aren't misaligned by the new column's insertion point.
func TestEndLineRoundTripProof(t *testing.T) {
	db := tempPostgresDB(t)
	ctx := context.Background()
	err := db.IngestNodeBatch(ctx, "proj-endline-proof", "v1", "METHOD", []postgres.CPGNode{
		{ID: "m1", Name: "DoThing", File: "pkg/foo.go", Line: 10, Code: "func DoThing() {}", EndLine: 42},
	})
	if err != nil {
		t.Fatalf("IngestNodeBatch: %v", err)
	}
	cur, err := db.QueryNodesByFile(ctx, "proj-endline-proof", "v1", "pkg/foo.go", "METHOD")
	if err != nil {
		t.Fatalf("QueryNodesByFile: %v", err)
	}
	defer cur.Close()
	if !cur.Next() {
		t.Fatal("expected one row")
	}
	row, err := cur.Scan()
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	if row.EndLine != 42 {
		t.Fatalf("EndLine round-trip broken: wrote 42, read back %d", row.EndLine)
	}
	if row.Line != 10 || row.Name != "DoThing" {
		t.Fatalf("other fields misaligned: got Line=%d Name=%q", row.Line, row.Name)
	}
}
