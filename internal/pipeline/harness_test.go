package pipeline

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/core"
)

func writeSpec(t *testing.T, body string) string {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "zerotrust.yaml")
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	return dir
}

const fullSpec = `
entry:
  service: web
  port: 5000
canaries:
  - service: web
    file: /srv/flag.txt
  - service: web
    command: [python, /app/zt_seed.py, secret]
    where: "row in table secrets"
victim:
  username: victim
  seed:
    service: web
    command: [python, /app/zt_seed.py, victim]
  login:
    method: POST
    path: /login
    headers: {Content-Type: application/x-www-form-urlencoded}
    body: "username={{username}}&password={{password}}"
`

func TestLoadHarnessSpecFull(t *testing.T) {
	dir := writeSpec(t, fullSpec)
	ph, err := loadHarnessSpec(Config{Target: core.Target{SourceDir: dir}})
	if err != nil {
		t.Fatalf("loadHarnessSpec: %v", err)
	}
	if ph.entryService != "web" || ph.entryPort != 5000 {
		t.Errorf("entry = %s:%d", ph.entryService, ph.entryPort)
	}
	if len(ph.canaries) != 2 {
		t.Errorf("canaries = %d, want 2", len(ph.canaries))
	}
	if ph.victim == nil {
		t.Error("victim not built")
	} else if ph.victim.Username() != "victim" {
		t.Errorf("victim username = %q", ph.victim.Username())
	}
}

func TestLoadHarnessSpecFlagOverridesEntry(t *testing.T) {
	dir := writeSpec(t, fullSpec)
	ph, err := loadHarnessSpec(Config{
		Target:       core.Target{SourceDir: dir},
		EntryService: "api",
		EntryPort:    9000,
	})
	if err != nil {
		t.Fatalf("loadHarnessSpec: %v", err)
	}
	if ph.entryService != "api" || ph.entryPort != 9000 {
		t.Errorf("flag overrides not applied: %s:%d", ph.entryService, ph.entryPort)
	}
}

func TestLoadHarnessSpecStrictUnknownKey(t *testing.T) {
	dir := writeSpec(t, "entry:\n  service: web\n  port: 5000\nbogus: true\n")
	_, err := loadHarnessSpec(Config{Target: core.Target{SourceDir: dir}})
	if err == nil {
		t.Fatal("unknown top-level key must be an error")
	}
	if !strings.Contains(err.Error(), "bogus") {
		t.Errorf("error should name the unknown key: %v", err)
	}
}

func TestLoadHarnessSpecStrictUnknownNestedKey(t *testing.T) {
	dir := writeSpec(t, "entry:\n  service: web\n  portz: 5000\n")
	if _, err := loadHarnessSpec(Config{Target: core.Target{SourceDir: dir}}); err == nil {
		t.Fatal("unknown nested key must be an error")
	}
}

func TestLoadHarnessSpecCanaryValidation(t *testing.T) {
	cases := map[string]string{
		"both file and command": "canaries:\n  - service: web\n    file: /f\n    command: [a]\n",
		"neither":               "canaries:\n  - service: web\n",
		"no service":            "canaries:\n  - file: /f\n",
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			dir := writeSpec(t, body)
			if _, err := loadHarnessSpec(Config{Target: core.Target{SourceDir: dir}}); err == nil {
				t.Error("want validation error")
			}
		})
	}
}

func TestLoadHarnessSpecVictimCheckNoteUnwired(t *testing.T) {
	// victim.check is accepted by the parser (so the YAML is valid) but cannot be
	// wired against this base's NewVictim; the parser surfaces a note.
	body := `
victim:
  username: victim
  login:
    method: POST
    path: /login
    headers: {Content-Type: application/x-www-form-urlencoded}
    body: "username={{username}}&password={{password}}"
  check:
    method: GET
    path: /me
`
	dir := writeSpec(t, body)
	ph, err := loadHarnessSpec(Config{Target: core.Target{SourceDir: dir}})
	if err != nil {
		t.Fatalf("loadHarnessSpec: %v", err)
	}
	if len(ph.notes) == 0 || !strings.Contains(strings.Join(ph.notes, " "), "victim.check") {
		t.Errorf("expected a victim.check not-wired note, got %v", ph.notes)
	}
}

func TestLoadHarnessSpecNoFileIsFine(t *testing.T) {
	// No zerotrust.yaml at the default path: anonymous victim, no canaries.
	dir := t.TempDir()
	ph, err := loadHarnessSpec(Config{Target: core.Target{SourceDir: dir}})
	if err != nil {
		t.Fatalf("loadHarnessSpec with no spec file: %v", err)
	}
	if len(ph.canaries) != 0 || ph.victim != nil {
		t.Errorf("expected an empty harness, got %+v", ph)
	}
}

func TestLoadHarnessSpecExplicitMissingIsError(t *testing.T) {
	if _, err := loadHarnessSpec(Config{
		Target:          core.Target{SourceDir: t.TempDir()},
		HarnessSpecPath: filepath.Join(t.TempDir(), "nope.yaml"),
	}); err == nil {
		t.Error("an explicitly named missing spec must be an error")
	}
}
