package scrub

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// fakeRun builds a realistic engine run directory with both safe and sensitive
// artifacts. reportBody lets a test plant a secret in report.md.
func fakeRun(t *testing.T, reportBody string) string {
	t.Helper()
	dir := t.TempDir()
	write := func(rel, body string) {
		p := filepath.Join(dir, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("run.json", `{"run_id":"20261214-030844-9938","overall":"complete"}`)
	write("findings.sarif", `{"version":"2.1.0","runs":[]}`)
	write("report.md", reportBody)
	// Sensitive artifacts that must never be copied.
	write("proxy.jsonl", `{"victim":"admin","password":"hunter2","session":"abc"}`)
	write("trace/transcript.jsonl", `{"role":"system","content":"key sk-or-v1-deadbeefcafebabe0123"}`)
	write("pocs/poc-1.json", `{"cookie":"zt_canary=xyz"}`)
	write(".env", "OPENROUTER_API_KEY=sk-or-v1-abcdef0123456789abcdef")
	return dir
}

func TestScrubExcludesSensitiveFiles(t *testing.T) {
	src := fakeRun(t, "# Report\n\nNo secrets here.\n")
	destRoot := t.TempDir()

	res, err := Scrub(Options{SrcDir: src, DestRoot: destRoot})
	if err != nil {
		t.Fatalf("Scrub: %v", err)
	}

	// Dest id should come from run.json run_id.
	wantDest := filepath.Join(destRoot, "20261214-030844-9938")
	if res.DestDir != wantDest {
		t.Errorf("DestDir = %q, want %q", res.DestDir, wantDest)
	}

	mustExist := []string{"run.json", "findings.sarif", "report.md"}
	for _, n := range mustExist {
		if _, err := os.Stat(filepath.Join(res.DestDir, n)); err != nil {
			t.Errorf("expected %s copied: %v", n, err)
		}
	}
	mustNotExist := []string{"proxy.jsonl", "trace", filepath.Join("trace", "transcript.jsonl"), "pocs", filepath.Join("pocs", "poc-1.json"), ".env"}
	for _, n := range mustNotExist {
		if _, err := os.Stat(filepath.Join(res.DestDir, n)); !os.IsNotExist(err) {
			t.Errorf("%s must NOT be copied (err=%v)", n, err)
		}
	}

	// The sensitive names present in src should be reported as skipped.
	wantSkipped := map[string]bool{"proxy.jsonl": true, "trace": true, ".env": true, "pocs": true}
	for _, s := range res.Skipped {
		delete(wantSkipped, s)
	}
	if len(wantSkipped) != 0 {
		t.Errorf("these sensitive files were not reported as skipped: %v", wantSkipped)
	}
}

func TestScrubFailsLoudOnOpenRouterKey(t *testing.T) {
	// Plant an sk-or- key in an allowlisted (copied) file.
	src := fakeRun(t, "# Report\n\nleaked: sk-or-v1-0123456789abcdefABCDEF\n")
	destRoot := t.TempDir()

	res, err := Scrub(Options{SrcDir: src, DestRoot: destRoot})
	if err == nil {
		t.Fatalf("expected a loud failure on a planted sk-or- key, got nil (res=%+v)", res)
	}
	if !errors.Is(err, ErrSecretFound) {
		t.Fatalf("error = %v, want wrapping ErrSecretFound", err)
	}
	// The copied artifacts must have been removed so nothing leaked is committed.
	dest := filepath.Join(destRoot, "20261214-030844-9938")
	if _, statErr := os.Stat(dest); !os.IsNotExist(statErr) {
		t.Errorf("dest dir should have been cleaned up after a secret hit (err=%v)", statErr)
	}
}

func TestScrubIncludePOCsStillScanned(t *testing.T) {
	// With -include-pocs, the poc carrying a session cookie is copied but the
	// scan (clean here) passes; prove the poc is actually copied.
	src := fakeRun(t, "# Report\n\nclean\n")
	destRoot := t.TempDir()
	res, err := Scrub(Options{SrcDir: src, DestRoot: destRoot, IncludePOCs: true})
	if err != nil {
		t.Fatalf("Scrub: %v", err)
	}
	if _, err := os.Stat(filepath.Join(res.DestDir, "pocs", "poc-1.json")); err != nil {
		t.Errorf("expected pocs/poc-1.json copied with -include-pocs: %v", err)
	}
}

func TestScrubFailsLoudOnPOCSecret(t *testing.T) {
	src := t.TempDir()
	mk := func(rel, body string) {
		p := filepath.Join(src, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	mk("run.json", `{"run_id":"rid"}`)
	mk("report.md", "clean")
	mk("pocs/poc-1.json", `{"authorization":"Bearer sk-or-v1-abcdef0123456789abcd"}`)

	destRoot := t.TempDir()
	_, err := Scrub(Options{SrcDir: src, DestRoot: destRoot, IncludePOCs: true})
	if !errors.Is(err, ErrSecretFound) {
		t.Fatalf("expected ErrSecretFound for a poc carrying a key, got %v", err)
	}
}

func TestScrubExplicitID(t *testing.T) {
	src := fakeRun(t, "clean")
	destRoot := t.TempDir()
	res, err := Scrub(Options{SrcDir: src, DestRoot: destRoot, ID: "glm-cve-patched-r2"})
	if err != nil {
		t.Fatalf("Scrub: %v", err)
	}
	if filepath.Base(res.DestDir) != "glm-cve-patched-r2" {
		t.Errorf("DestDir base = %q, want glm-cve-patched-r2", filepath.Base(res.DestDir))
	}
}
