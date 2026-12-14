package htmlreport

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// withSettings rewrites the fixture run's settings paths.
func withSettings(t *testing.T, dir, target, compose, spec string) {
	t.Helper()
	p := filepath.Join(dir, "run.json")
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	var r map[string]any
	if err := json.Unmarshal(b, &r); err != nil {
		t.Fatal(err)
	}
	s := r["settings"].(map[string]any)
	s["target_dir"], s["compose_file"], s["harness_spec"] = target, compose, spec
	writeJSON(t, p, r)
}

var summaryRe = regexp.MustCompile(`<dt class="lab">([^<]*)</dt><dd[^>]*>([^<]*)</dd>`)

// summaryRow is the value of the run summary row labelled label.
func summaryRow(page, label string) string {
	for _, m := range summaryRe.FindAllStringSubmatch(page, -1) {
		if m[1] == label {
			return m[2]
		}
	}
	return "(no row)"
}

// TestSettingsPathsShown: report.html's title, heading and Target,
// Compose file and Harness spec rows show run.json's paths by the shared
// rule (runfs.SettingsPath): an absolute path, or one climbing out with
// "..", by its own final element; a relative one below its base as it is.
// The file is the same byte for byte from any working directory (the
// root, an ancestor of the run, the run directory itself).
func TestSettingsPathsShown(t *testing.T) {
	for _, tc := range []struct {
		name                  string
		target, compose, spec string
		want                  [3]string // target, compose, spec
	}{
		{"absolute", "/home/someone/private-folder/vulnapp", "/home/someone/private-folder/svc/docker-compose.yml",
			"/home/someone/private-folder/specs/zt-spec.yaml", [3]string{"vulnapp", "docker-compose.yml", "zt-spec.yaml"}},
		{"climbing", "../private-folder/vulnapp", "../private-folder/svc/docker-compose.yml",
			"../private-folder/specs/zt-spec.yaml", [3]string{"vulnapp", "docker-compose.yml", "zt-spec.yaml"}},
		{"relative", "apps/vulnapp", "apps/svc/docker-compose.yml", "apps/specs/zt-spec.yaml",
			[3]string{"apps/vulnapp", "apps/svc/docker-compose.yml", "apps/specs/zt-spec.yaml"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := copyDir(t, fixtureDir)
			withSettings(t, dir, tc.target, tc.compose, tc.spec)
			var first string
			for _, wd := range []string{"/", filepath.Dir(dir), dir} {
				t.Chdir(wd)
				page := writeReport(t, dir)
				if first == "" {
					first = page
				} else if page != first {
					t.Errorf("the report generated from %s differs", wd)
				}
			}
			if strings.Contains(first, "private-folder") || strings.Contains(first, "/home/") || strings.Contains(first, filepath.Dir(dir)) {
				t.Error("report.html names a folder of the run's machine")
			}
			if !strings.Contains(first, "<h1>"+tc.want[0]+"</h1>") || !strings.Contains(first, "<title>ZeroTrust.sh report · "+tc.want[0]+"</title>") {
				t.Errorf("heading or title is not %q", tc.want[0])
			}
			for i, label := range []string{"Target", "Compose file", "Harness spec"} {
				if got := summaryRow(first, label); got != tc.want[i] {
					t.Errorf("%s row %q, want %q", label, got, tc.want[i])
				}
			}
		})
	}
}
