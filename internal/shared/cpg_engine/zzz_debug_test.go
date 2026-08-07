package cpg_engine

import "testing"

func TestZZZDebugPrintQuery(t *testing.T) {
	t.Log(queryMethodsByFile("src/Sample.go"))
}
