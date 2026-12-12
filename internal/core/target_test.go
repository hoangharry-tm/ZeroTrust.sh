package core

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseContextMode(t *testing.T) {
	cases := []struct {
		in      string
		want    ContextMode
		wantErr bool
	}{
		{"blackbox", ContextBlackbox, false},
		{"source", ContextSource, false},
		{"source+static", ContextSourceStatic, false},
		{"source+static+plan", ContextSourceStaticPlan, false},
		{"  SOURCE+Static ", ContextSourceStatic, false}, // trimmed + case-folded
		{"", 0, true},
		{"nonsense", 0, true},
		{"source+static+plan+extra", 0, true},
	}
	for _, c := range cases {
		got, err := ParseContextMode(c.in)
		if c.wantErr {
			if err == nil {
				t.Errorf("ParseContextMode(%q): want error, got %v", c.in, got)
			}
			continue
		}
		if err != nil {
			t.Errorf("ParseContextMode(%q): unexpected error: %v", c.in, err)
			continue
		}
		if got != c.want {
			t.Errorf("ParseContextMode(%q) = %v, want %v", c.in, got, c.want)
		}
	}
}

func TestContextModeRoundTrip(t *testing.T) {
	// Every canonical name must parse back to the mode it names.
	for _, name := range ContextModeNames() {
		mode, err := ParseContextMode(name)
		if err != nil {
			t.Fatalf("ParseContextMode(%q): %v", name, err)
		}
		if mode.String() != name {
			t.Errorf("round trip: %q -> %v -> %q", name, mode, mode.String())
		}
	}
}

func TestContextModeIncludes(t *testing.T) {
	cases := []struct {
		mode                 ContextMode
		source, static, plan bool
	}{
		{ContextBlackbox, false, false, false},
		{ContextSource, true, false, false},
		{ContextSourceStatic, true, true, false},
		{ContextSourceStaticPlan, true, true, true},
	}
	for _, c := range cases {
		if got := c.mode.IncludesSource(); got != c.source {
			t.Errorf("%v.IncludesSource() = %v, want %v", c.mode, got, c.source)
		}
		if got := c.mode.IncludesStatic(); got != c.static {
			t.Errorf("%v.IncludesStatic() = %v, want %v", c.mode, got, c.static)
		}
		if got := c.mode.IncludesPlan(); got != c.plan {
			t.Errorf("%v.IncludesPlan() = %v, want %v", c.mode, got, c.plan)
		}
	}
}

func TestContextModeStringUnknown(t *testing.T) {
	if got := ContextMode(99).String(); got != "ContextMode(99)" {
		t.Errorf("unknown mode String() = %q", got)
	}
}

func TestContextModeJSONRoundTrip(t *testing.T) {
	type wrap struct {
		Mode ContextMode `json:"mode"`
	}
	for _, mode := range []ContextMode{ContextBlackbox, ContextSource, ContextSourceStatic, ContextSourceStaticPlan} {
		b, err := json.Marshal(wrap{Mode: mode})
		if err != nil {
			t.Fatalf("marshal %v: %v", mode, err)
		}
		// Must serialise as the canonical string, not an integer.
		if want := `"` + mode.String() + `"`; !strings.Contains(string(b), want) {
			t.Errorf("marshal %v = %s, want it to contain %s", mode, b, want)
		}
		var got wrap
		if err := json.Unmarshal(b, &got); err != nil {
			t.Fatalf("unmarshal %s: %v", b, err)
		}
		if got.Mode != mode {
			t.Errorf("round trip %v -> %s -> %v", mode, b, got.Mode)
		}
	}
	// An unknown mode string is rejected on unmarshal.
	var w struct {
		Mode ContextMode `json:"mode"`
	}
	if err := json.Unmarshal([]byte(`{"mode":"telepathy"}`), &w); err == nil {
		t.Error("unmarshal of unknown mode: want error")
	}
	// An unrepresentable mode is rejected on marshal.
	if _, err := json.Marshal(struct {
		Mode ContextMode `json:"mode"`
	}{Mode: ContextMode(99)}); err == nil {
		t.Error("marshal of unknown mode: want error")
	}
}

func TestTargetResolve(t *testing.T) {
	dir := t.TempDir()
	compose := filepath.Join(dir, "compose.yaml")
	if err := os.WriteFile(compose, []byte("services: {}\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	t.Run("discovers compose.yaml", func(t *testing.T) {
		got, err := Target{SourceDir: dir}.Resolve()
		if err != nil {
			t.Fatalf("Resolve: %v", err)
		}
		if got.SourceDir != dir || got.ComposeFile != compose {
			t.Errorf("Resolve = %+v, want dir=%s compose=%s", got, dir, compose)
		}
	})

	t.Run("relative compose joined to source dir", func(t *testing.T) {
		got, err := Target{SourceDir: dir, ComposeFile: "compose.yaml"}.Resolve()
		if err != nil {
			t.Fatalf("Resolve: %v", err)
		}
		if got.ComposeFile != compose {
			t.Errorf("ComposeFile = %s, want %s", got.ComposeFile, compose)
		}
	})

	t.Run("rejects empty source dir", func(t *testing.T) {
		if _, err := (Target{}).Resolve(); err == nil {
			t.Error("want error for empty source dir")
		}
	})

	t.Run("rejects missing source dir", func(t *testing.T) {
		if _, err := (Target{SourceDir: filepath.Join(dir, "nope")}).Resolve(); err == nil {
			t.Error("want error for missing source dir")
		}
	})

	t.Run("rejects missing compose file", func(t *testing.T) {
		empty := t.TempDir()
		if _, err := (Target{SourceDir: empty}).Resolve(); err == nil {
			t.Error("want error when no compose file is present")
		}
	})

	t.Run("rejects named-but-absent compose file", func(t *testing.T) {
		if _, err := (Target{SourceDir: dir, ComposeFile: "ghost.yaml"}).Resolve(); err == nil {
			t.Error("want error for a named compose file that does not exist")
		}
	})
}
