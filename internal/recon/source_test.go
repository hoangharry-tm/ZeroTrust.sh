package recon

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

const secretMarker = "TOP-SECRET-OUTSIDE-THE-TREE"

// sourceFixture builds:
//
//	base/outside/secret.txt         (must never be reachable)
//	base/src/app.js                 (5 lines)
//	base/src/lib/util.js
//	base/src/node_modules/dep.js    (skipped by search)
//	base/src/.git/config            (skipped by search)
//	base/src/blob.bin               (binary)
//	base/src/link-out.txt  -> ../outside/secret.txt   (escaping file link)
//	base/src/linkdir-out   -> ../outside              (escaping dir link)
//	base/src/alias.js      -> app.js                  (in-tree link)
//
// and returns the src dir and the absolute path of the secret.
func sourceFixture(t *testing.T) (src, secret string) {
	t.Helper()
	base := t.TempDir()
	src = filepath.Join(base, "src")
	outside := filepath.Join(base, "outside")
	secret = filepath.Join(outside, "secret.txt")
	files := map[string]string{
		secret:                                         secretMarker + "\n",
		filepath.Join(src, "app.js"):                   "line1\nline2 findme\nline3\nline4 findme\nline5\n",
		filepath.Join(src, "lib", "util.js"):           "export const findme = 1;\r\n",
		filepath.Join(src, "node_modules", "dep.js"):   "findme in dependency\n",
		filepath.Join(src, ".git", "config"):           "findme in git\n",
		filepath.Join(src, "blob.bin"):                 "findme\x00binary\n",
		filepath.Join(src, "empty.txt"):                "",
		filepath.Join(outside, "other-secret.txt"):     secretMarker + "\n",
		filepath.Join(src, "lib", "nested", "deep.go"): "package nested // findme\n",
	}
	for p, content := range files {
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if runtime.GOOS != "windows" {
		links := map[string]string{
			filepath.Join(src, "link-out.txt"): filepath.Join("..", "outside", "secret.txt"),
			filepath.Join(src, "linkdir-out"):  filepath.Join("..", "outside"),
			filepath.Join(src, "alias.js"):     "app.js",
			filepath.Join(src, "abs-out.txt"):  secret,
		}
		for link, target := range links {
			if err := os.Symlink(target, link); err != nil {
				t.Fatal(err)
			}
		}
	}
	return src, secret
}

func openTree(t *testing.T, dir string) *SourceTree {
	t.Helper()
	tree, err := OpenSourceTree(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tree.Close() })
	return tree
}

func TestLocalPath(t *testing.T) {
	ok := map[string]string{
		"app.js":         "app.js",
		"./app.js":       "app.js",
		"lib/util.js":    "lib/util.js",
		"lib/../app.js":  "app.js",
		"lib//util.js":   "lib/util.js",
		".":              ".",
		"lib/nested/../": "lib",
	}
	for in, want := range ok {
		got, err := localPath(in)
		if err != nil || got != want {
			t.Errorf("localPath(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, in := range []string{"", "..", "../x", "a/../../x", "/etc/passwd", `\windows`, "a\x00b", "lib/../../outside"} {
		if got, err := localPath(in); err == nil {
			t.Errorf("localPath(%q) = %q, want error", in, got)
		}
	}
}

func TestReadCode(t *testing.T) {
	src, _ := sourceFixture(t)
	tree := openTree(t, src)

	snip, err := tree.ReadCode("app.js", 2, 4)
	if err != nil {
		t.Fatal(err)
	}
	if snip.Text != "line2 findme\nline3\nline4 findme" || snip.StartLine != 2 || snip.EndLine != 4 || snip.TotalLines != 5 {
		t.Errorf("ReadCode(app.js, 2, 4) = %+v", snip)
	}

	all, err := tree.ReadCode("./app.js", 0, 0)
	if err != nil || all.StartLine != 1 || all.EndLine != 5 || all.Path != "app.js" {
		t.Errorf("ReadCode whole file = %+v, %v", all, err)
	}

	clamped, err := tree.ReadCode("app.js", 4, 99)
	if err != nil || clamped.EndLine != 5 {
		t.Errorf("ReadCode end clamp = %+v, %v", clamped, err)
	}

	crlf, err := tree.ReadCode("lib/util.js", 1, 1)
	if err != nil || crlf.Text != "export const findme = 1;" {
		t.Errorf("ReadCode CRLF = %q, %v", crlf.Text, err)
	}

	empty, err := tree.ReadCode("empty.txt", 0, 0)
	if err != nil || empty.Text != "" || empty.TotalLines != 0 {
		t.Errorf("ReadCode empty = %+v, %v", empty, err)
	}

	for _, c := range []struct {
		path       string
		start, end int
	}{
		{"app.js", 6, 0},     // past the end
		{"app.js", 4, 2},     // end before start
		{"lib", 0, 0},        // directory
		{"blob.bin", 0, 0},   // binary
		{"missing.js", 0, 0}, // does not exist
	} {
		if _, err := tree.ReadCode(c.path, c.start, c.end); err == nil {
			t.Errorf("ReadCode(%q, %d, %d) succeeded, want error", c.path, c.start, c.end)
		}
	}
}

func TestReadCodeLimits(t *testing.T) {
	src := t.TempDir()
	write := func(name, content string) {
		if err := os.WriteFile(filepath.Join(src, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("big.txt", strings.Repeat("x", maxReadBytes+1))
	write("long.txt", strings.Repeat("l\n", maxReadLines+50))
	// Lines just under the per-line cut, so only the byte cap can bind.
	write("wide.txt", strings.Repeat(strings.Repeat("w", maxReadLineBytes-1)+"\n", 200))
	write("minified.js", strings.Repeat("m", 5*maxReadLineBytes)+"\nnext\n")
	write("short.txt", "a\nb\n")
	tree := openTree(t, src)

	if _, err := tree.ReadCode("big.txt", 0, 0); err == nil {
		t.Error("ReadCode of an oversized file succeeded")
	}

	snip, err := tree.ReadCode("long.txt", 0, 0)
	if err != nil || snip.EndLine != maxReadLines || snip.TotalLines != maxReadLines+50 || !snip.Truncated {
		t.Errorf("line cap: end %d total %d truncated %v, %v", snip.EndLine, snip.TotalLines, snip.Truncated, err)
	}

	snip, err = tree.ReadCode("wide.txt", 0, 0)
	if err != nil || len(snip.Text) > maxReadTextBytes || !snip.Truncated || snip.EndLine >= 200 || snip.EndLine == 0 {
		t.Errorf("byte cap: %d bytes, end %d, truncated %v, %v", len(snip.Text), snip.EndLine, snip.Truncated, err)
	}
	if got := strings.Count(snip.Text, "\n") + 1; got != snip.EndLine {
		t.Errorf("byte cap: text holds %d lines but EndLine is %d", got, snip.EndLine)
	}

	snip, err = tree.ReadCode("minified.js", 0, 0)
	first, _, _ := strings.Cut(snip.Text, "\n")
	if err != nil || len(first) > maxReadLineBytes+len("...") || !strings.HasSuffix(first, "...") || !snip.Truncated || snip.EndLine != 2 {
		t.Errorf("long line: first line %d bytes, end %d, truncated %v, %v", len(first), snip.EndLine, snip.Truncated, err)
	}

	snip, err = tree.ReadCode("short.txt", 0, 0)
	if err != nil || snip.Truncated || snip.Text != "a\nb" {
		t.Errorf("unbounded read marked truncated: %+v, %v", snip, err)
	}
}

// TestReadCodeConfinement is the security-critical check: nothing outside the
// source root is readable, whether by "..", an absolute path, or a symlink.
func TestReadCodeConfinement(t *testing.T) {
	src, secret := sourceFixture(t)
	tree := openTree(t, src)

	escapes := []string{
		"../outside/secret.txt",
		"lib/../../outside/secret.txt",
		secret,                            // absolute, outside
		filepath.Join(src, "app.js"),      // absolute, even inside the tree
		"..",                              // the parent directory itself
		"lib/../../outside/../src/app.js", // leaves the tree lexically
	}
	if runtime.GOOS != "windows" {
		escapes = append(escapes,
			"link-out.txt",           // symlink to a file outside
			"linkdir-out/secret.txt", // through a symlinked dir outside
			"abs-out.txt",            // absolute symlink outside
		)
	}
	for _, p := range escapes {
		snip, err := tree.ReadCode(p, 0, 0)
		if err == nil {
			t.Errorf("ReadCode(%q) escaped the source root: %q", p, snip.Text)
			continue
		}
		if strings.Contains(err.Error(), secretMarker) {
			t.Errorf("ReadCode(%q) error leaks file content: %v", p, err)
		}
	}

	if runtime.GOOS != "windows" {
		snip, err := tree.ReadCode("alias.js", 1, 1)
		if err != nil || snip.Text != "line1" {
			t.Errorf("in-tree symlink: ReadCode(alias.js) = %q, %v; want line1", snip.Text, err)
		}
	}
}

func TestSearchCode(t *testing.T) {
	src, _ := sourceFixture(t)
	tree := openTree(t, src)
	ctx := context.Background()

	matches, truncated, err := tree.SearchCode(ctx, "findme", SearchOptions{})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]int{}
	for _, m := range matches {
		got[m.Path]++
	}
	want := map[string]int{"app.js": 2, "lib/util.js": 1, "lib/nested/deep.go": 1}
	if truncated || len(got) != len(want) {
		t.Fatalf("SearchCode matches by file = %v (truncated=%v), want %v", got, truncated, want)
	}
	for p, n := range want {
		if got[p] != n {
			t.Errorf("SearchCode %s: %d matches, want %d", p, got[p], n)
		}
	}
	if matches[0].Path != "app.js" || matches[0].Line != 2 || matches[0].Text != "line2 findme" {
		t.Errorf("first match = %+v", matches[0])
	}

	sub, _, err := tree.SearchCode(ctx, `findme`, SearchOptions{Dir: "lib/nested"})
	if err != nil || len(sub) != 1 || sub[0].Path != "lib/nested/deep.go" {
		t.Errorf("SearchCode in subtree = %+v, %v", sub, err)
	}

	capped, truncated, err := tree.SearchCode(ctx, "line", SearchOptions{MaxResults: 2})
	if err != nil || len(capped) != 2 || !truncated {
		t.Errorf("SearchCode cap: %d matches, truncated=%v, %v", len(capped), truncated, err)
	}

	for _, bad := range []string{"", "(unclosed", strings.Repeat("a", maxSearchPattern+1)} {
		if _, _, err := tree.SearchCode(ctx, bad, SearchOptions{}); err == nil {
			t.Errorf("SearchCode(%.20q) succeeded, want error", bad)
		}
	}

	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if _, _, err := tree.SearchCode(cancelled, "findme", SearchOptions{}); err == nil {
		t.Error("SearchCode with a cancelled context succeeded")
	}
}

// TestSearchCodeConfinement checks search never reads outside the root,
// whether via the Dir option or by following a symlink during the walk.
func TestSearchCodeConfinement(t *testing.T) {
	src, secret := sourceFixture(t)
	tree := openTree(t, src)
	ctx := context.Background()

	matches, _, err := tree.SearchCode(ctx, secretMarker, SearchOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(matches) != 0 {
		t.Errorf("SearchCode followed a link out of the tree: %+v", matches)
	}

	dirs := []string{"..", "../outside", secret, filepath.Dir(secret)}
	if runtime.GOOS != "windows" {
		dirs = append(dirs, "linkdir-out")
	}
	for _, dir := range dirs {
		m, _, err := tree.SearchCode(ctx, secretMarker, SearchOptions{Dir: dir})
		if err == nil && len(m) > 0 {
			t.Errorf("SearchCode(Dir=%q) reached outside the tree: %+v", dir, m)
		}
	}
}
