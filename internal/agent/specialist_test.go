package agent

import (
	"slices"
	"testing"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/core"
)

func TestDefaultRegistryCoversEveryV1Class(t *testing.T) {
	reg := DefaultRegistry()
	if got, want := reg.Classes(), core.VulnClasses(); !slices.Equal(got, want) {
		t.Fatalf("registry classes = %v, want every v1 class %v", got, want)
	}
	for _, c := range core.VulnClasses() {
		m, ok := reg.Module(c)
		if !ok {
			t.Fatalf("no module for class %s", c)
		}
		if m.Class() != c {
			t.Errorf("module for %s reports class %s", c, m.Class())
		}
		if m.SystemPrompt() == "" {
			t.Errorf("module %s has an empty system prompt", c)
		}
		if m.BenchmarkTag() == "" {
			t.Errorf("module %s has an empty benchmark tag", c)
		}
		if !slices.Contains(m.Tools(), toolSubmitFinding) {
			t.Errorf("module %s cannot submit findings", c)
		}
		if len(m.OracleKinds()) == 0 {
			t.Errorf("module %s declares no oracle kinds", c)
		}
	}
}

func TestNewRegistryRejectsDuplicateClass(t *testing.T) {
	if _, err := NewRegistry(injectionModule, injectionModule); err == nil {
		t.Fatal("want an error for two modules of the same class")
	}
}

func TestModuleToolsAreImmutable(t *testing.T) {
	// Tools() must hand back a copy; mutating it must not corrupt the module.
	got := injectionModule.Tools()
	got[0] = "tampered"
	if injectionModule.Tools()[0] == "tampered" {
		t.Fatal("Tools() exposed the module's backing slice")
	}
}
