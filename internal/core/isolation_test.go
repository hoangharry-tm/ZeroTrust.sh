package core

import (
	"context"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// engineModule is the module path; the engine packages live under it.
const engineModule = "github.com/hoangharry-tm/ZeroTrust.sh"

// enginePackages are the packages that make up the engine. None may depend,
// directly or transitively, on a UI package or a TUI library.
var enginePackages = []string{
	engineModule + "/internal/core",
	engineModule + "/internal/pipeline",
	engineModule + "/internal/agent",
	engineModule + "/internal/sandbox",
	engineModule + "/internal/sandbox/ztproxy",
	engineModule + "/internal/oracle",
	engineModule + "/internal/recon",
	engineModule + "/internal/report",
}

// forbiddenForEngine reports whether an import path is off-limits to the
// engine: the UI packages and the TUI libraries.
func forbiddenForEngine(path string) bool {
	ui := engineModule + "/internal/ui"
	return path == ui || strings.HasPrefix(path, ui+"/") ||
		strings.HasPrefix(path, "charm.land/") ||
		strings.HasPrefix(path, "github.com/charmbracelet/")
}

// TestEngineDoesNotDependOnUI backs the depguard rule in .golangci.yml with a
// check that runs under plain `go test`: it lists the full dependency graph of
// every engine package, test files included, and fails on any UI import.
func TestEngineDoesNotDependOnUI(t *testing.T) {
	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Fatalf("the go tool is needed to list engine dependencies: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	args := append([]string{"list", "-deps", "-test", "-f", "{{.ImportPath}}"}, enginePackages...)
	out, err := exec.CommandContext(ctx, goBin, args...).Output()
	if err != nil {
		t.Fatalf("go list -deps: %v", err)
	}
	deps := strings.Fields(string(out))
	if len(deps) < len(enginePackages) {
		t.Fatalf("go list returned %d packages, want at least %d", len(deps), len(enginePackages))
	}
	for _, dep := range deps {
		if forbiddenForEngine(dep) {
			t.Errorf("engine depends on %s: the events seam is one-way, the engine must not import UI code", dep)
		}
	}
}

func TestForbiddenForEngine(t *testing.T) {
	for path, want := range map[string]bool{
		engineModule + "/internal/ui":       true,
		engineModule + "/internal/ui/tui":   true,
		engineModule + "/internal/uikit":    false,
		"charm.land/bubbletea/v2":           true,
		"github.com/charmbracelet/lipgloss": true,
		engineModule + "/internal/core":     false,
		"google.golang.org/adk/v2/agent":    false,
	} {
		if got := forbiddenForEngine(path); got != want {
			t.Errorf("forbiddenForEngine(%q) = %v, want %v", path, got, want)
		}
	}
}
