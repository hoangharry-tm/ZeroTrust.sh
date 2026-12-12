package recon

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/core"
)

// fakeAnalyzer returns canned findings or an error, and counts its calls.
type fakeAnalyzer struct {
	id    string
	f     findings
	err   error
	block bool // wait for the context to end, then fail with its error
	calls atomic.Int32
}

func (a *fakeAnalyzer) name() string { return a.id }

func (a *fakeAnalyzer) run(ctx context.Context, srcDir string) (findings, error) {
	a.calls.Add(1)
	if !filepath.IsAbs(srcDir) {
		return findings{}, fmt.Errorf("srcDir %q is not absolute", srcDir)
	}
	if a.block {
		<-ctx.Done()
		return findings{}, ctx.Err()
	}
	return a.f, a.err
}

// staticFakes is a pair of analyzers whose output exercises merging, sorting
// and plan derivation.
func staticFakes() (*fakeAnalyzer, *fakeAnalyzer) {
	routes := &fakeAnalyzer{id: "routes", f: findings{
		routes: []route{
			{Route: core.Route{Method: "GET", Path: "/b/{id}", Handler: core.Location{File: "b.js", Line: 1}}, start: 1, end: 10},
			{Route: core.Route{Method: "POST", Path: "/a", Handler: core.Location{File: "a.js", Line: 5}}, start: 5, end: 9},
		},
		sinks: []core.Sink{
			{Class: core.ClassInjection, Location: core.Location{File: "b.js", Line: 4}, Detail: "SQL"},
			{Class: core.ClassSSRF, Location: core.Location{File: "a.js", Line: 6}, Detail: "fetch"},
		},
	}}
	scanner := &fakeAnalyzer{id: "scanner", f: findings{
		signals: []signal{
			{ScannerSignal: core.ScannerSignal{Tool: "opengrep", RuleID: "zt-js-sqli", Location: core.Location{File: "b.js", Line: 4}}, class: core.ClassInjection},
			{ScannerSignal: core.ScannerSignal{Tool: "gitleaks", RuleID: "aws-key", Location: core.Location{File: "a.env", Line: 1}}},
		},
	}}
	return routes, scanner
}

func target(t *testing.T) core.Target {
	t.Helper()
	return core.Target{SourceDir: t.TempDir()}
}

func TestBuildBlackboxTouchesNothing(t *testing.T) {
	a, b := staticFakes()
	bld := &Builder{analyzers: []analyzer{a, b}}
	// A source dir that does not exist: blackbox must not even look at it.
	pack, err := bld.Build(context.Background(), core.Target{SourceDir: "/nonexistent/zt"}, core.ContextBlackbox)
	if err != nil {
		t.Fatal(err)
	}
	if pack.Mode != core.ContextBlackbox || len(pack.Routes)+len(pack.Sinks)+len(pack.ScannerFindings)+len(pack.Plan)+len(pack.Gaps) != 0 {
		t.Errorf("blackbox pack not empty: %+v", pack)
	}
	if a.calls.Load()+b.calls.Load() != 0 {
		t.Error("blackbox mode ran an analyzer")
	}
}

func TestBuildSourceOnlyChecksReadability(t *testing.T) {
	a, b := staticFakes()
	bld := &Builder{analyzers: []analyzer{a, b}}
	pack, err := bld.Build(context.Background(), target(t), core.ContextSource)
	if err != nil {
		t.Fatal(err)
	}
	if pack.Mode != core.ContextSource || len(pack.Routes)+len(pack.Sinks)+len(pack.ScannerFindings)+len(pack.Plan)+len(pack.Gaps) != 0 {
		t.Errorf("source pack carries static signal or gaps: %+v", pack)
	}
	if a.calls.Load()+b.calls.Load() != 0 {
		t.Error("source mode ran an analyzer")
	}

	for _, dir := range []string{"", "   ", "/nonexistent/zt-recon"} {
		if _, err := bld.Build(context.Background(), core.Target{SourceDir: dir}, core.ContextSource); err == nil {
			t.Errorf("Build(source) with SourceDir %q succeeded, want error", dir)
		}
	}
}

func TestBuildStatic(t *testing.T) {
	a, b := staticFakes()
	bld := &Builder{analyzers: []analyzer{a, b}}
	pack, err := bld.Build(context.Background(), target(t), core.ContextSourceStatic)
	if err != nil {
		t.Fatal(err)
	}
	if len(pack.Plan) != 0 || len(pack.Gaps) != 0 {
		t.Errorf("source+static pack has plan %v / gaps %v", pack.Plan, pack.Gaps)
	}
	// Routes and sinks are sorted by file then line.
	if len(pack.Routes) != 2 || pack.Routes[0].Path != "/a" || pack.Routes[1].Path != "/b/{id}" {
		t.Errorf("routes = %+v", pack.Routes)
	}
	if len(pack.Sinks) != 2 || pack.Sinks[0].Location.File != "a.js" {
		t.Errorf("sinks = %+v", pack.Sinks)
	}
	// Signals are sorted by tool; the unclassified secret is kept.
	if len(pack.ScannerFindings) != 2 || pack.ScannerFindings[0].Tool != "gitleaks" || pack.ScannerFindings[1].Tool != "opengrep" {
		t.Errorf("scanner findings = %+v", pack.ScannerFindings)
	}
	if err := pack.Validate(); err != nil {
		t.Error(err)
	}
}

func TestBuildPlan(t *testing.T) {
	a, b := staticFakes()
	bld := &Builder{analyzers: []analyzer{a, b}}
	pack, err := bld.Build(context.Background(), target(t), core.ContextSourceStaticPlan)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, it := range pack.Plan {
		got = append(got, fmt.Sprintf("%s %s %s", it.Class, it.Target.Method, it.Target.Path))
	}
	want := []string{
		"injection GET /b/{id}", // two leads: ast-grep sink + opengrep hit
		"ssrf POST /a",
		"authz GET /b/{id}",
	}
	if !slices.Equal(got, want) {
		t.Errorf("plan = %q, want %q", got, want)
	}
	if err := pack.Validate(); err != nil {
		t.Error(err)
	}
}

func TestBuildRecordsGaps(t *testing.T) {
	a, _ := staticFakes()
	missing := &fakeAnalyzer{id: "opengrep", err: fmt.Errorf("%w: opengrep not found on PATH", errUnavailable)}
	broken := &fakeAnalyzer{id: "osv-scanner", err: errors.New("exit status 127: boom")}
	partial := &fakeAnalyzer{id: "ast-grep", f: findings{gaps: []string{"ast-grep found no HTTP routes"}}}
	bld := &Builder{analyzers: []analyzer{a, missing, broken, partial}}

	pack, err := bld.Build(context.Background(), target(t), core.ContextSourceStaticPlan)
	if err != nil {
		t.Fatal(err)
	}
	wantGaps := []string{
		"opengrep skipped: unavailable: opengrep not found on PATH",
		"osv-scanner failed: exit status 127: boom",
		"ast-grep found no HTTP routes",
	}
	if !slices.Equal(pack.Gaps, wantGaps) {
		t.Errorf("gaps = %q\nwant   %q", pack.Gaps, wantGaps)
	}
	// The analyzer that worked still contributes.
	if len(pack.Routes) != 2 || len(pack.Sinks) != 2 {
		t.Errorf("working analyzer's output dropped: %+v", pack)
	}
}

func TestBuildTimeoutIsAGap(t *testing.T) {
	slow := &fakeAnalyzer{id: "opengrep", block: true}
	bld := &Builder{ToolTimeout: 10 * time.Millisecond, analyzers: []analyzer{slow}}
	pack, err := bld.Build(context.Background(), target(t), core.ContextSourceStatic)
	if err != nil {
		t.Fatal(err)
	}
	if len(pack.Gaps) != 1 || !strings.Contains(pack.Gaps[0], "opengrep failed: timed out") {
		t.Errorf("gaps = %q", pack.Gaps)
	}
}

func TestBuildCancelledContextIsAnError(t *testing.T) {
	slow := &fakeAnalyzer{id: "opengrep", block: true}
	bld := &Builder{analyzers: []analyzer{slow}}
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		for slow.calls.Load() == 0 {
			time.Sleep(time.Millisecond)
		}
		cancel()
	}()
	if _, err := bld.Build(ctx, target(t), core.ContextSourceStatic); !errors.Is(err, context.Canceled) {
		t.Errorf("err = %v, want context.Canceled", err)
	}
}

func TestBuildRejectsUnknownMode(t *testing.T) {
	a, _ := staticFakes()
	bld := &Builder{analyzers: []analyzer{a}}
	if _, err := bld.Build(context.Background(), target(t), core.ContextMode(42)); err == nil {
		t.Error("Build accepted an unknown mode")
	}
}

func TestBuildZeroBuilderFailsLoudly(t *testing.T) {
	if _, err := (&Builder{}).Build(context.Background(), target(t), core.ContextSourceStatic); err == nil {
		t.Error("a Builder with no analyzers produced a static pack")
	}
}

func TestBuildResolvesSymlinkedSourceDir(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks need privileges on Windows")
	}
	realDir := t.TempDir()
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(realDir, link); err != nil {
		t.Fatal(err)
	}
	var seen string
	spy := &spyAnalyzer{fn: func(srcDir string) { seen = srcDir }}
	if _, err := (&Builder{analyzers: []analyzer{spy}}).Build(context.Background(), core.Target{SourceDir: link}, core.ContextSourceStatic); err != nil {
		t.Fatal(err)
	}
	want, _ := filepath.EvalSymlinks(realDir)
	if seen != want {
		t.Errorf("analyzer got srcDir %q, want resolved %q", seen, want)
	}
}

type spyAnalyzer struct{ fn func(string) }

func (*spyAnalyzer) name() string { return "spy" }

func (s *spyAnalyzer) run(_ context.Context, srcDir string) (findings, error) {
	s.fn(srcDir)
	return findings{}, nil
}

// TestNewWithoutToolsDegradesToGaps runs the real Builder with every tool
// pointed at a missing binary: static recon must still return a valid pack,
// with one gap per scanner, and never an error.
func TestNewWithoutToolsDegradesToGaps(t *testing.T) {
	for _, env := range []string{"ZT_OPENGREP", "ZT_ASTGREP", "ZT_OSV", "ZT_GITLEAKS"} {
		t.Setenv(env, "/nonexistent/"+strings.ToLower(env))
	}
	pack, err := New().Build(context.Background(), target(t), core.ContextSourceStaticPlan)
	if err != nil {
		t.Fatal(err)
	}
	if len(pack.Gaps) != 4 {
		t.Fatalf("gaps = %q, want one per scanner", pack.Gaps)
	}
	for i, name := range []string{"opengrep", "ast-grep", "osv-scanner", "gitleaks"} {
		if !strings.HasPrefix(pack.Gaps[i], name+" skipped: unavailable") {
			t.Errorf("gap %d = %q, want %s skipped", i, pack.Gaps[i], name)
		}
	}
	if len(pack.Routes)+len(pack.Sinks)+len(pack.ScannerFindings)+len(pack.Plan) != 0 {
		t.Errorf("pack has content without any tool: %+v", pack)
	}
}
