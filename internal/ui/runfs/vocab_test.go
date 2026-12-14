package runfs

import (
	"bufio"
	"go/ast"
	"go/constant"
	"go/importer"
	"go/parser"
	"go/token"
	"go/types"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/core"
)

// TestEngineVocabularyMatchesTheEngine holds the UI's lists of the engine's
// own names to the engine: stages to core's manifest, in order; statuses to
// every core.StageStatus constant core declares (read from its source, so a
// new one fails this test); scanners to the tools tools.lock pins. The last
// two are compared as sets.
func TestEngineVocabularyMatchesTheEngine(t *testing.T) {
	var stages []string
	for _, s := range core.NewRunManifest("r", time.Time{}).Stages {
		stages = append(stages, string(s.Stage))
	}
	if !slices.Equal(stages, EngineStages) {
		t.Errorf("EngineStages = %q, core has %q", EngineStages, stages)
	}
	if got, want := sorted(EngineStatuses), sorted(coreStatuses(t)); !slices.Equal(got, want) {
		t.Errorf("EngineStatuses = %q, core declares %q", got, want)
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
	if got, want := sorted(EngineScanners), sorted(tools); !slices.Equal(got, want) {
		t.Errorf("EngineScanners = %q, tools.lock pins %q", got, want)
	}
}

// coreStatuses is the value of every package-level constant of type
// core.StageStatus in internal/core, found by type-checking its source: a
// literal (StatusX StageStatus = "x"), a conversion (StageStatus("x")), a
// constant of an alias of the type, or one whose type is inferred from
// another all count.
func coreStatuses(t *testing.T) []string {
	t.Helper()
	paths, err := filepath.Glob("../../core/*.go")
	if err != nil || len(paths) == 0 {
		t.Fatalf("no core sources: %v", err)
	}
	fset := token.NewFileSet()
	var files []*ast.File
	for _, p := range paths {
		if strings.HasSuffix(p, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, p, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		files = append(files, f)
	}
	conf := types.Config{Importer: importer.ForCompiler(fset, "source", nil)}
	pkg, err := conf.Check("github.com/hoangharry-tm/ZeroTrust.sh/internal/core", fset, files, nil)
	if err != nil {
		t.Fatalf("type-checking internal/core: %v", err)
	}
	status := pkg.Scope().Lookup("StageStatus")
	if status == nil {
		t.Fatal("internal/core declares no StageStatus")
	}
	var out []string
	for _, name := range pkg.Scope().Names() {
		c, ok := pkg.Scope().Lookup(name).(*types.Const)
		if !ok || !types.Identical(types.Unalias(c.Type()), status.Type()) {
			continue
		}
		if c.Val().Kind() != constant.String {
			t.Fatalf("%s: a StageStatus constant that is not a string", name)
		}
		out = append(out, constant.StringVal(c.Val()))
	}
	if len(out) == 0 {
		t.Fatal("found no core.StageStatus constant")
	}
	// A second name for a value (StatusDone = StatusComplete) adds no
	// value.
	slices.Sort(out)
	return slices.Compact(out)
}

func sorted(s []string) []string {
	s = slices.Clone(s)
	slices.Sort(s)
	return s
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
	got, more := CapGrants([]string{
		"service db: granted cap_add [CHOWN SETGID SETUID] and relaxed no-new-privileges via the harness-spec opt-in (network, port, mount and resource isolation unchanged)",
		"job migrate: granted cap_add [CHOWN] and relaxed no-new-privileges via the harness-spec opt-in (network, port, mount and resource isolation unchanged)",
		"something else",
	})
	if more != 0 {
		t.Errorf("more = %d for three grants", more)
	}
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

// TestCapGrantsParsing: only an entry that starts in the engine's wording
// parses, and its name ends at the first ": granted cap_add [" (a greedy
// match would take a later one).
func TestCapGrantsParsing(t *testing.T) {
	got, _ := CapGrants([]string{
		"x service db: granted cap_add [X]",
		"service db: granted cap_add [CHOWN] note: granted cap_add [SETUID]",
	})
	if g := got[0]; g.Kind != "" || g.Name != "" || g.Caps != "" {
		t.Errorf("a prefixed entry parsed: %+v", g)
	}
	if g := got[1]; g.Kind != "service" || g.Name != "db" || g.Caps != "CHOWN" {
		t.Errorf("the name runs past the first grant: %+v", g)
	}
}

// TestCapGrantsCap: at most MaxGrants are parsed and shown, the rest
// counted; each Text is one line of at most MaxGrantBytes.
func TestCapGrantsCap(t *testing.T) {
	if MaxGrants != 100 || MaxGrantBytes != 2048 {
		t.Fatalf("MaxGrants = %d, MaxGrantBytes = %d", MaxGrants, MaxGrantBytes)
	}
	entries := make([]string, 10000)
	for i := range entries {
		entries[i] = "free\ntext " + strings.Repeat("y", 3000)
	}
	shown, more := CapGrants(entries)
	if len(shown) != MaxGrants || more != 10000-MaxGrants {
		t.Fatalf("shown %d, more %d", len(shown), more)
	}
	for _, g := range shown {
		if strings.Contains(g.Text, "\n") || len(g.Text) > MaxGrantBytes || len(g.Text) < MaxGrantBytes-8 {
			t.Fatalf("grant text is %d bytes or not one line: %.40q", len(g.Text), g.Text)
		}
	}
	if shown, more := CapGrants(entries[:MaxGrants]); len(shown) != MaxGrants || more != 0 {
		t.Errorf("exactly MaxGrants: shown %d, more %d", len(shown), more)
	}
	if n := MoreGrantsNote(9900); n != "+9900 more capability grant(s) not shown" {
		t.Errorf("MoreGrantsNote = %q", n)
	}
	if n := UnknownKindsNote(3); n != "3 event(s) of an unknown kind not shown" {
		t.Errorf("UnknownKindsNote = %q", n)
	}
}

// TestEmptyNameStaysEmpty: an absent stage, status or scanner name is not
// quoted, so each view shows its own placeholder for it.
func TestEmptyNameStaysEmpty(t *testing.T) {
	if StageName("") != "" || StatusName("") != "" || ScannerName("") != "" {
		t.Error(`an empty name is shown as ""`)
	}
}

func TestProvenBy(t *testing.T) {
	for _, tc := range []struct{ verdict, oracle, want string }{
		{"confirmed", "canary", "canary"},
		{"confirmed", "", ""},
		{"unconfirmed", "canary", ""},
		{"error", "browser", ""},
		{"not_evaluated", "oob", ""},
		{"", "oob", ""},
		{"Confirmed", "canary", ""},
		{"confirmed ", "canary", ""},
	} {
		if got := ProvenBy(tc.verdict, tc.oracle); got != tc.want {
			t.Errorf("ProvenBy(%q, %q) = %q, want %q", tc.verdict, tc.oracle, got, tc.want)
		}
	}
}
