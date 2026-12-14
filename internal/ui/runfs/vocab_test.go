package runfs

import (
	"bufio"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/core"
)

// TestEngineVocabularyMatchesTheEngine holds the UI's lists of the engine's
// own names to the engine: stages to core's manifest, statuses to core's
// constants, scanners to the pinned tools.
func TestEngineVocabularyMatchesTheEngine(t *testing.T) {
	var stages []string
	for _, s := range core.NewRunManifest("r", time.Time{}).Stages {
		stages = append(stages, string(s.Stage))
	}
	if !slices.Equal(stages, EngineStages) {
		t.Errorf("EngineStages = %q, core has %q", EngineStages, stages)
	}
	statuses := []string{string(core.StatusPending), string(core.StatusComplete), string(core.StatusPartial), string(core.StatusFailed)}
	if !slices.Equal(statuses, EngineStatuses) {
		t.Errorf("EngineStatuses = %q, core has %q", EngineStatuses, statuses)
	}
	f, err := os.Open("../../../tools/tools.lock")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	var tools []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		l := sc.Text()
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		if name, _, _ := strings.Cut(l, "\t"); !slices.Contains(tools, name) {
			tools = append(tools, name)
		}
	}
	if !slices.Equal(tools, EngineScanners) {
		t.Errorf("EngineScanners = %q, tools.lock pins %q", EngineScanners, tools)
	}
}

// TestNamesOutsideTheVocabulary: a name the engine does not have is quoted
// and lowercased, so it never spells CONFIRMED.
func TestNamesOutsideTheVocabulary(t *testing.T) {
	for _, s := range EngineStages {
		if StageName(s) != s || !IsEngineStage(s) {
			t.Errorf("engine stage %q shown as %q", s, StageName(s))
		}
	}
	for in, want := range map[string]string{
		"confirmed": `"confirmed"`, "CONFIRMED": `"confirmed"`, "Attack": `"attack"`, "attack ": `"attack "`,
		"x\x1b[31mCONFIRMED\u202e": `"x\x1b[31mconfirmed\u202e"`,
	} {
		if got := StageName(in); got != want || IsEngineStage(in) {
			t.Errorf("StageName(%q) = %q, want %q", in, got, want)
		}
		if got := StatusName(in); got != want {
			t.Errorf("StatusName(%q) = %q, want %q", in, got, want)
		}
		if got := ScannerName(in); got != want {
			t.Errorf("ScannerName(%q) = %q, want %q", in, got, want)
		}
	}
	if StatusName("partial") != "partial" || ScannerName("gitleaks") != "gitleaks" {
		t.Error("an engine status or scanner is quoted")
	}
}

// TestCapGrants parses the engine's wording (the sandbox rewriter's grant)
// and keeps any other entry as recorded only.
func TestCapGrants(t *testing.T) {
	got := CapGrants([]string{
		"service db: granted cap_add [CHOWN SETGID SETUID] and relaxed no-new-privileges via the harness-spec opt-in (network, port, mount and resource isolation unchanged)",
		"job migrate: granted cap_add [CHOWN] and relaxed no-new-privileges via the harness-spec opt-in (network, port, mount and resource isolation unchanged)",
		"something else",
	})
	want := []CapGrant{
		{Kind: "service", Name: "db", Caps: "CHOWN SETGID SETUID"},
		{Kind: "job", Name: "migrate", Caps: "CHOWN"},
		{Text: "something else"},
	}
	for i := range want {
		g := got[i]
		if g.Kind != want[i].Kind || g.Name != want[i].Name || g.Caps != want[i].Caps || (want[i].Text != "" && g.Text != want[i].Text) || g.Text == "" {
			t.Errorf("CapGrants[%d] = %+v, want %+v", i, g, want[i])
		}
	}
}

// TestEmptyNameStaysEmpty: an absent stage, status or scanner name is not
// quoted, so each view shows its own placeholder for it.
func TestEmptyNameStaysEmpty(t *testing.T) {
	if StageName("") != "" || StatusName("") != "" || ScannerName("") != "" {
		t.Error(`an empty name is shown as ""`)
	}
}
