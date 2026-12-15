package htmlreport

import (
	"bytes"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
)

// demoRun is the committed demo run directory the README's GIF replays.
const demoRun = "20261214-063740-2560"

// TestDemoReportIsCurrent fails when the committed demo report.html is not
// what this package writes from the committed, scrubbed run files beside
// it, so the page published with the demo never drifts from the code. The
// run directory is copied without its report.html, under its own name
// (the page shows the directory's name), and the page written there is
// compared byte for byte. To refresh it, run `zerotrust view --html` on a
// copy of the directory and copy its report.html back.
func TestDemoReportIsCurrent(t *testing.T) {
	src := filepath.Join("..", "..", "..", "docs", "demo", "runs", demoRun)
	committed, err := os.ReadFile(filepath.Join(src, "report.html"))
	if err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(t.TempDir(), demoRun)
	err = filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(src, p)
		if d.IsDir() {
			return os.MkdirAll(filepath.Join(dst, rel), 0o755)
		}
		if rel == "report.html" {
			return nil
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		return os.WriteFile(filepath.Join(dst, rel), b, 0o644)
	})
	if err != nil {
		t.Fatal(err)
	}
	got := writeReport(t, dst)
	if !bytes.Equal([]byte(got), committed) {
		t.Errorf("docs/demo/runs/%s/report.html is not what this package writes from the files beside it; regenerate it with `zerotrust view --html` on a copy of the directory", demoRun)
	}
}
