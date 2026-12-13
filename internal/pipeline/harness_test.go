package pipeline

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/core"
	"github.com/hoangharry-tm/ZeroTrust.sh/internal/oracle"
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

func TestLoadHarnessSpecServiceCapOptIn(t *testing.T) {
	dir := writeSpec(t, "entry:\n  service: web\n  port: 80\n"+
		"services:\n  - name: db\n    add_capabilities: [CAP_SETGID, CAP_SETUID, CAP_CHOWN]\n")
	ph, err := loadHarnessSpec(Config{Target: core.Target{SourceDir: dir}})
	if err != nil {
		t.Fatalf("loadHarnessSpec: %v", err)
	}
	got := ph.capGrants["db"]
	if want := []string{"CAP_SETGID", "CAP_SETUID", "CAP_CHOWN"}; !slices.Equal(got, want) {
		t.Errorf("capGrants[db] = %v, want %v (passed through verbatim; the sandbox normalises and allowlists)", got, want)
	}
	if len(ph.capGrants) != 1 {
		t.Errorf("capGrants has %d entries, want 1: %v", len(ph.capGrants), ph.capGrants)
	}
}

func TestLoadHarnessSpecServiceValidation(t *testing.T) {
	cases := map[string]string{
		"no name":           "services:\n  - add_capabilities: [CAP_CHOWN]\n",
		"no capabilities":   "services:\n  - name: db\n",
		"empty cap entry":   "services:\n  - name: db\n    add_capabilities: [\"\"]\n",
		"duplicate service": "services:\n  - name: db\n    add_capabilities: [CAP_CHOWN]\n  - name: db\n    add_capabilities: [CAP_SETUID]\n",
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

func TestLoadHarnessSpecStrictUnknownServiceKey(t *testing.T) {
	dir := writeSpec(t, "services:\n  - name: db\n    add_capabilities: [CAP_CHOWN]\n    privileged: true\n")
	if _, err := loadHarnessSpec(Config{Target: core.Target{SourceDir: dir}}); err == nil {
		t.Fatal("unknown per-service key must be an error (strict parsing)")
	}
}

const victimWithCheck = `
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

// loginHarness answers the victim login with a session cookie and every
// other request (the check) with a redirect back to the login page, the way a
// target answers a session it does not recognise. It records what it was
// sent.
type loginHarness struct {
	*fakeHarness
	mu   sync.Mutex
	sent []core.HTTPRequest
}

func (h *loginHarness) Send(_ context.Context, req core.HTTPRequest) (core.HTTPResponse, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.sent = append(h.sent, req)
	if strings.HasSuffix(req.URL, "/login") {
		return core.HTTPResponse{Status: 200, Headers: map[string][]string{"Set-Cookie": {"sid=victim-session; Path=/"}}}, nil
	}
	return core.HTTPResponse{Status: 302, Headers: map[string][]string{"Location": {"/login"}}}, nil
}

func TestLoadHarnessSpecVictimCheckWired(t *testing.T) {
	dir := writeSpec(t, victimWithCheck)
	ph, err := loadHarnessSpec(Config{Target: core.Target{SourceDir: dir}})
	if err != nil {
		t.Fatalf("loadHarnessSpec: %v", err)
	}
	if ph.victim == nil {
		t.Fatal("victim not built")
	}
	if len(ph.notes) != 0 {
		t.Errorf("a victim with a check should leave no degradation note, got %v", ph.notes)
	}
	if ph.path != filepath.Join(dir, "zerotrust.yaml") {
		t.Errorf("spec path = %q, want the loaded file", ph.path)
	}

	// The check must actually run: log the victim in through a browser whose
	// target redirects the check. With the check wired the visit fails on it
	// (before any browser is dialled) after sending GET /me with the session
	// cookie; without it the login would be accepted unverified.
	h := &loginHarness{fakeHarness: newFakeHarness()}
	b, err := oracle.NewBrowser(h.BaseURL(), oracle.WithBrowserHost(h), oracle.WithVictim(ph.victim), oracle.WithLoginHarness(h))
	if err != nil {
		t.Fatalf("NewBrowser: %v", err)
	}
	_, err = b.Visit(context.Background(), core.HTTPRequest{Method: "GET", URL: "/"})
	if err == nil || !strings.Contains(err.Error(), "victim check") {
		t.Errorf("Visit err = %v, want the victim check to fail the login", err)
	}
	checked := false
	var sent []string // method and URL only: the login body holds the password
	for _, r := range h.sent {
		sent = append(sent, r.Method+" "+r.URL)
		if r.Method == "GET" && strings.HasSuffix(r.URL, "/me") && slices.Contains(r.Headers["Cookie"], "sid=victim-session") {
			checked = true
		}
	}
	if !checked {
		t.Errorf("requests sent = %q, want GET /me with the login's session cookie", sent)
	}
}

func TestLoadHarnessSpecVictimWithoutCheckNoted(t *testing.T) {
	// fullSpec's victim has no check: the login is accepted unverified, which
	// must surface as a note (and so a partial oracle stage).
	dir := writeSpec(t, fullSpec)
	ph, err := loadHarnessSpec(Config{Target: core.Target{SourceDir: dir}})
	if err != nil {
		t.Fatalf("loadHarnessSpec: %v", err)
	}
	if len(ph.notes) != 1 || !strings.Contains(ph.notes[0], "victim login unverified") {
		t.Errorf("notes = %v, want one victim-login-unverified note", ph.notes)
	}
}

func TestLoadHarnessSpecVictimCheckRejectsPassword(t *testing.T) {
	// The oracle refuses a check that carries the password; that must fail
	// the spec, not be dropped.
	body := strings.Replace(victimWithCheck, "path: /me", "path: /me\n    body: \"{{password}}\"", 1)
	dir := writeSpec(t, body)
	if _, err := loadHarnessSpec(Config{Target: core.Target{SourceDir: dir}}); err == nil {
		t.Error("a victim check carrying {{password}} must be refused")
	}
}

func TestLoadHarnessSpecEmptyFileIsClearError(t *testing.T) {
	for name, body := range map[string]string{"empty": "", "comments only": "# nothing yet\n"} {
		t.Run(name, func(t *testing.T) {
			dir := writeSpec(t, body)
			_, err := loadHarnessSpec(Config{Target: core.Target{SourceDir: dir}})
			if err == nil {
				t.Fatal("an empty harness spec must be an error")
			}
			if strings.Contains(err.Error(), "EOF") || !strings.Contains(err.Error(), "no YAML document") {
				t.Errorf("error should explain the empty file, got %v", err)
			}
		})
	}
}

func TestLoadHarnessSpecNoFileIsFine(t *testing.T) {
	// No zerotrust.yaml at the default path: anonymous victim, no canaries.
	dir := t.TempDir()
	ph, err := loadHarnessSpec(Config{Target: core.Target{SourceDir: dir}})
	if err != nil {
		t.Fatalf("loadHarnessSpec with no spec file: %v", err)
	}
	if len(ph.canaries) != 0 || ph.victim != nil || ph.path != "" {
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
