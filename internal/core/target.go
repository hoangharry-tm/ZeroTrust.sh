package core

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// Target is what ZeroTrust.sh attacks: a web application the tool can boot
// itself from its own source tree and compose file. v1 only attacks apps it
// booted (no external-URL targets), so a Target is always a local path pair,
// never a live hostname — this is a safety property, not an incidental one.
//
// A raw Target (as parsed from CLI flags) may hold relative paths and an unset
// compose file; call Resolve to get the absolute, existence-checked form both
// the sandbox and recon consume.
type Target struct {
	// SourceDir is the path to the application source tree. Recon reads it; the
	// sandbox builds images from it via the compose file. Resolve makes it
	// absolute.
	SourceDir string

	// ComposeFile is the path to the docker compose file describing how to run
	// the app. The sandbox loads, safety-rewrites and runs it. May be empty
	// (Resolve discovers it) or relative to SourceDir (Resolve joins it).
	ComposeFile string
}

// composeCandidates is the compose-spec file lookup order used when a target
// does not name a compose file explicitly.
var composeCandidates = []string{
	"compose.yaml", "compose.yml", "docker-compose.yaml", "docker-compose.yml",
}

// Resolve returns the Target with SourceDir made absolute and ComposeFile
// resolved to an existing file (either the one given, or the first
// compose-spec-named file found under SourceDir). It fails loudly if the source
// directory or compose file is missing — a scan must not start against a path
// that is not there. Resolve does not mutate the receiver.
func (t Target) Resolve() (Target, error) {
	if strings.TrimSpace(t.SourceDir) == "" {
		return Target{}, fmt.Errorf("core: target source directory is empty")
	}
	dir, err := filepath.Abs(t.SourceDir)
	if err != nil {
		return Target{}, fmt.Errorf("core: resolve source dir: %w", err)
	}
	info, err := os.Stat(dir)
	if err != nil {
		return Target{}, fmt.Errorf("core: source dir %q: %w", dir, err)
	}
	if !info.IsDir() {
		return Target{}, fmt.Errorf("core: source path %q is not a directory", dir)
	}

	compose := t.ComposeFile
	if strings.TrimSpace(compose) == "" {
		for _, name := range composeCandidates {
			cand := filepath.Join(dir, name)
			if _, statErr := os.Stat(cand); statErr == nil {
				compose = cand
				break
			}
		}
		if compose == "" {
			return Target{}, fmt.Errorf("core: no compose file found in %q (looked for %s)", dir, strings.Join(composeCandidates, ", "))
		}
	} else {
		if !filepath.IsAbs(compose) {
			compose = filepath.Join(dir, compose)
		}
		if _, statErr := os.Stat(compose); statErr != nil {
			return Target{}, fmt.Errorf("core: compose file %q: %w", compose, statErr)
		}
	}

	return Target{SourceDir: dir, ComposeFile: compose}, nil
}

// ContextMode selects how much static context the agent team is given about the
// target. It is the independent variable of the project's headline experiment —
// the context ablation — so the four modes are a closed, ordered set from "the
// agent sees only the running app" to "the agent sees source, static analysis,
// and a pre-planned attack queue". The increasing-information ordering is load
// bearing: the Includes* predicates compare against it. ContextMode marshals to
// and from its canonical string form, not its integer, so committed benchmark
// records stay readable and stable.
type ContextMode int

const (
	// ContextBlackbox gives the agent no source and no static analysis: it may
	// only interact with the running app through the sandbox. Baseline arm.
	ContextBlackbox ContextMode = iota

	// ContextSource adds read/search access to the application source tree.
	ContextSource

	// ContextSourceStatic adds the static-analysis signal on top of source:
	// scanner findings, route map, sink inventory, dependency vulnerabilities.
	ContextSourceStatic

	// ContextSourceStaticPlan adds a pre-computed attack queue (planned
	// surfaces to probe) derived from the static signal, on top of everything
	// in ContextSourceStatic.
	ContextSourceStaticPlan
)

// contextModeNames maps each mode to its canonical CLI/string form. The forms
// are stable identifiers (part of the --context-mode flag and of committed
// benchmark records), so do not rename them without migrating those records.
var contextModeNames = map[ContextMode]string{
	ContextBlackbox:         "blackbox",
	ContextSource:           "source",
	ContextSourceStatic:     "source+static",
	ContextSourceStaticPlan: "source+static+plan",
}

// String returns the canonical identifier for the mode.
func (m ContextMode) String() string {
	if name, ok := contextModeNames[m]; ok {
		return name
	}
	return fmt.Sprintf("ContextMode(%d)", int(m))
}

// ParseContextMode parses a canonical context-mode identifier. It is strict:
// an unknown value is an error rather than a silent default, because silently
// scanning in the wrong ablation arm would corrupt a benchmark result. Input is
// lower-cased and trimmed so "Source+Static" and "source+static " both parse.
func ParseContextMode(s string) (ContextMode, error) {
	norm := strings.ToLower(strings.TrimSpace(s))
	for mode, name := range contextModeNames {
		if name == norm {
			return mode, nil
		}
	}
	return 0, fmt.Errorf("core: unknown context mode %q (want one of %s)", s, strings.Join(ContextModeNames(), ", "))
}

// MarshalText encodes the mode as its canonical identifier, so a ContextMode in
// a JSON/text document is the stable string (e.g. "source+static"), not an
// opaque integer. An unknown mode is an error rather than a wrong-but-valid
// number.
func (m ContextMode) MarshalText() ([]byte, error) {
	name, ok := contextModeNames[m]
	if !ok {
		return nil, fmt.Errorf("core: cannot marshal unknown context mode %d", int(m))
	}
	return []byte(name), nil
}

// UnmarshalText parses the canonical identifier produced by MarshalText.
func (m *ContextMode) UnmarshalText(b []byte) error {
	mode, err := ParseContextMode(string(b))
	if err != nil {
		return err
	}
	*m = mode
	return nil
}

// ContextModeNames returns the canonical identifiers of every mode, in
// increasing-information order, for help text and validation messages.
func ContextModeNames() []string {
	return []string{
		ContextBlackbox.String(),
		ContextSource.String(),
		ContextSourceStatic.String(),
		ContextSourceStaticPlan.String(),
	}
}

// IncludesSource reports whether the agent may read the application source in
// this mode. False only for ContextBlackbox.
func (m ContextMode) IncludesSource() bool { return m >= ContextSource }

// IncludesStatic reports whether the ContextPack carries static-analysis signal
// in this mode.
func (m ContextMode) IncludesStatic() bool { return m >= ContextSourceStatic }

// IncludesPlan reports whether the ContextPack carries a pre-planned attack
// queue in this mode.
func (m ContextMode) IncludesPlan() bool { return m >= ContextSourceStaticPlan }
