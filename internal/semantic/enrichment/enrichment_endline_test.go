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
	"os"
	"path/filepath"
	"strings"
	"testing"

	cpg "github.com/hoangharry-tm/zerotrust/internal/shared/cpg_engine"
)

// writeTestFile writes src to a fresh temp file and returns its path.
func writeTestFile(t *testing.T, name, src string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, []byte(src), 0644); err != nil {
		t.Fatal(err)
	}
	return path
}

// (a) normal single-line-signature method extracts correctly using
// StartLine/EndLine straight from a CPG Node, with no brace counting at all.
func TestExtractFunctionBody_UsesEndLineWhenAvailable(t *testing.T) {
	src := `public class Foo {
  public void bar() {
    doWork();
    return;
  }

  public void baz() {
    doOther();
  }
}
`
	path := writeTestFile(t, "T.java", src)

	// bar() spans lines 2-5 (1-indexed). A real Joern METHOD node would
	// report lineNumber=2, lineNumberEnd=5.
	n := cpg.Node{Line: 2, EndLine: 5, Name: "bar"}
	body := extractFunctionBody(path, n)
	if !strings.Contains(body, "doWork") {
		t.Errorf("body missing doWork():\n%s", body)
	}
	if strings.Contains(body, "doOther") {
		t.Errorf("body bled into baz():\n%s", body)
	}
	if !strings.Contains(body, "public void bar") {
		t.Errorf("body missing signature line:\n%s", body)
	}
}

// (b) a method containing a block comment with unbalanced-looking `{`/`}`
// inside it extracts correctly. The OLD stripStringsAndComments-based brace
// counter only strips `//` line comments and double-quoted strings — it does
// NOT understand `/* ... */` block comments, so an unbalanced brace inside
// one would desynchronize its depth counter. The EndLine-based path reads a
// fixed line range straight from Joern's AST and is immune to this.
func TestExtractFunctionBody_BlockCommentWithUnbalancedBrace(t *testing.T) {
	src := `public class Foo {
  public void withComment() {
    /* note: an extra opening brace { here that isn't really code */
    doWork();
  }

  public void next() {
    doOther();
  }
}
`
	path := writeTestFile(t, "T.java", src)

	// withComment() spans lines 2-5.
	n := cpg.Node{Line: 2, EndLine: 5, Name: "withComment"}
	body := extractFunctionBody(path, n)
	if !strings.Contains(body, "doWork") {
		t.Errorf("body missing doWork():\n%s", body)
	}
	if strings.Contains(body, "doOther") {
		t.Errorf("body bled into next() — block-comment brace desynchronized extraction:\n%s", body)
	}
}

// (c) a method containing a raw string literal / triple-quoted-style string
// with braces inside extracts correctly for the same reason: the old
// stripStringsAndComments only understands double-quoted strings, so a Go
// raw string literal (backtick-delimited) or Python triple-quoted string
// containing `{`/`}` could desynchronize brace-depth counting. The
// EndLine-based path never counts braces at all.
func TestExtractFunctionBody_RawStringLiteralWithBraces(t *testing.T) {
	src := "package main\n\n" +
		"func foo() int {\n" +
		"\ts := `raw { string } literal with { unbalanced brace`\n" +
		"\t_ = s\n" +
		"\treturn 1\n" +
		"}\n\n" +
		"func bar() int {\n" +
		"\treturn 2\n" +
		"}\n"
	path := writeTestFile(t, "sample.go", src)

	// foo() spans lines 3-7.
	n := cpg.Node{Line: 3, EndLine: 7, Name: "foo"}
	body := extractFunctionBody(path, n)
	if !strings.Contains(body, "return 1") {
		t.Errorf("body missing 'return 1':\n%s", body)
	}
	if strings.Contains(body, "return 2") {
		t.Errorf("body bled into bar() — raw-string brace desynchronized extraction:\n%s", body)
	}
}

// When EndLine is unavailable (<=0), extractFunctionBody falls back to the
// legacy heuristic readFunctionBody rather than failing outright.
func TestExtractFunctionBody_FallsBackWhenNoEndLine(t *testing.T) {
	src := "public void foo() {\n  bar();\n}\n"
	path := writeTestFile(t, "T.java", src)

	n := cpg.Node{Line: 1, EndLine: 0, Name: "foo"}
	body := extractFunctionBody(path, n)
	if !strings.Contains(body, "bar()") {
		t.Errorf("expected fallback heuristic to still find bar(), got:\n%s", body)
	}
}

func TestReadLinesRange_Basic(t *testing.T) {
	src := "line1\nline2\nline3\nline4\n"
	path := writeTestFile(t, "f.txt", src)

	got := readLinesRange(path, 2, 3)
	if got != "line2\nline3" {
		t.Errorf("got %q, want %q", got, "line2\nline3")
	}
}

func TestReadLinesRange_OutOfBounds(t *testing.T) {
	src := "line1\nline2\n"
	path := writeTestFile(t, "f.txt", src)

	if got := readLinesRange(path, 0, 1); got != "" {
		t.Errorf("startLine=0 should return empty, got %q", got)
	}
	if got := readLinesRange(path, 5, 10); got != "" {
		t.Errorf("startLine beyond EOF should return empty, got %q", got)
	}
	// endLine beyond EOF should clamp, not error.
	if got := readLinesRange(path, 1, 100); got != "line1\nline2" {
		t.Errorf("endLine beyond EOF should clamp: got %q", got)
	}
}

func TestReadLinesRange_MissingFile(t *testing.T) {
	if got := readLinesRange("/nonexistent/file.go", 1, 5); got != "" {
		t.Errorf("expected empty for missing file, got %q", got)
	}
}
