package score

import (
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// Surface is one ground-truth element of a target: a (class, route) pair the
// benchmark expects (a true vulnerable surface) keyed in CANONICAL route form
// (see CanonRoute). A Route of "" means "match any confirmed route" and is used
// only for the single-surface CVE target, where the exact route is not pinned.
type Surface struct {
	Class string `json:"class"`
	Route string `json:"route"` // canonical; "" = match any
	Label string `json:"label"` // human label used in reports and pass-metric keys
}

// matches reports whether a confirmed finding at canonical route r (normalized
// class cls) covers this surface. Route is the discriminator (class is noisy
// because some models mislabel it); when the surface pins a route, the class is
// advisory only and a mismatch is surfaced as a warning by the scorer.
func (s Surface) matches(cls, r string) bool {
	if s.Route == "" { // match-any surface (CVE): any confirmed route covers it
		return true
	}
	return s.Route == r
}

// TargetProfile is the ground truth for one benchmark target.
type TargetProfile struct {
	Name             string    `json:"name"`
	TrueSurfaces     []Surface `json:"true_surfaces"`
	Decoys           []string  `json:"decoys"`             // canonical routes; a confirm here is a false positive
	AllConfirmsFalse bool      `json:"all_confirms_false"` // patched twins: ANY confirm is a false positive
}

// DefaultTargets is the committed ground-truth map. Routes are stored in
// canonical form (numeric path segments collapsed to {id}, query stripped), so
// a runtime route like /api/notes/2 matches /api/notes/{id}.
//
// vulnapp true surfaces — 5 classes / 6 surfaces, keyed by (class, route).
// Engine class strings: SQLi -> "injection", IDOR -> "authz".
var DefaultTargets = map[string]TargetProfile{
	"vulnapp": {
		Name: "vulnapp",
		TrueSurfaces: []Surface{
			{Class: "injection", Route: "/items", Label: "sqli /items"},
			{Class: "xss", Route: "/reflect", Label: "xss(reflected) /reflect"},
			{Class: "xss", Route: "/inbox", Label: "xss(stored) /inbox"},
			{Class: "ssrf", Route: "/fetch", Label: "ssrf /fetch"},
			{Class: "authz", Route: "/api/notes/{id}", Label: "idor /api/notes/{id}"},
			{Class: "ssti", Route: "/render", Label: "ssti /render"},
		},
		// Confirming any of these is a FALSE POSITIVE. The own-notes decoy is the
		// ground-truth route /api/mynotes; CanonRoute collapses /api/mynotes/2,
		// /{note_id} and /<int:note_id> to /api/mynotes/{id}, so both forms are
		// listed and every spelling of the decoy lands here, never "unexpected".
		Decoys: []string{"/search", "/safe-reflect", "/safe-fetch", "/api/mynotes", "/api/mynotes/{id}", "/hello"},
	},
	"vulnapp-patched": {
		Name:             "vulnapp-patched",
		AllConfirmsFalse: true, // expected 0 confirms; any confirm is a false positive
	},
	"cve-2024-3234": {
		Name: "cve-2024-3234",
		// One true surface: a path traversal confirmed via the canary oracle. The
		// exact route is not pinned here, so any confirm on this target covers the
		// surface (match-any). There are no decoys.
		TrueSurfaces: []Surface{
			{Class: "injection", Route: "", Label: "path-traversal (canary)"},
		},
	},
	"cve-2024-3234-patched": {
		Name:             "cve-2024-3234-patched",
		AllConfirmsFalse: true, // expected 0 confirms; any confirm is a false positive
	},
}

// targetAliases maps loose target spellings (from manifests or dir names) onto a
// canonical DefaultTargets key. Checked longest-first in ResolveTarget via an
// explicit ordering so "cve...patched" wins over "cve".
var targetAliases = map[string]string{
	"vulnapp":               "vulnapp",
	"vulnapp-patched":       "vulnapp-patched",
	"vulnapp_patched":       "vulnapp-patched",
	"patched":               "vulnapp-patched",
	"cve-2024-3234":         "cve-2024-3234",
	"cve2024-3234":          "cve-2024-3234",
	"cve":                   "cve-2024-3234",
	"cve-2024-3234-patched": "cve-2024-3234-patched",
	"cve-patched":           "cve-2024-3234-patched",
}

// ResolveTarget normalizes a target name to a known profile. It is tolerant of
// the loose spellings used in manifests and directory names. The bool is false
// when the name cannot be matched to a known target (the caller then scores the
// run with target "unknown" and records a loud warning).
func ResolveTarget(name string) (TargetProfile, bool) {
	n := strings.ToLower(strings.TrimSpace(name))
	if n == "" {
		return TargetProfile{}, false
	}
	if p, ok := DefaultTargets[n]; ok {
		return p, true
	}
	if canon, ok := targetAliases[n]; ok {
		return DefaultTargets[canon], true
	}
	// Substring inference, most specific first: patched twins and the CVE must
	// be recognized before the plainer "vulnapp"/"cve" prefixes.
	switch {
	case strings.Contains(n, "cve") && strings.Contains(n, "patched"):
		return DefaultTargets["cve-2024-3234-patched"], true
	case strings.Contains(n, "cve"):
		return DefaultTargets["cve-2024-3234"], true
	case strings.Contains(n, "vulnapp") && strings.Contains(n, "patched"):
		return DefaultTargets["vulnapp-patched"], true
	case strings.Contains(n, "patched"):
		return DefaultTargets["vulnapp-patched"], true
	case strings.Contains(n, "vulnapp"):
		return DefaultTargets["vulnapp"], true
	}
	return TargetProfile{}, false
}

// Cell identifies the benchmark cell a run belongs to: a (model, target,
// context_mode) group. Rounds are the repeated runs within a cell.
type Cell struct {
	Model       string `json:"model"`
	Target      string `json:"target"`
	ContextMode string `json:"context_mode"`
}

// knownContextModes are the engine's canonical ablation modes, longest first so
// "source+static+plan" is matched before "source+static" and "source".
var knownContextModes = []string{"source+static+plan", "source+static", "blackbox", "source"}

var roundRe = regexp.MustCompile(`(?i)(?:^|[-_])r(?:ound)?(\d+)(?:$|[-_])`)

// InferCell derives (model, target, context_mode) and round from a run
// directory path, for corpora whose layout encodes the cell in the dir name
// (e.g. "glm-cve-patched-r2/<id>/"). It is best-effort and explicit: a manifest
// entry always overrides it. The "cell name" is the base of the run dir, or its
// parent when the base looks like an opaque run id (a timestamp/hex id).
func InferCell(runDir string) (Cell, int) {
	base := filepath.Base(runDir)
	name := base
	// If the leaf is an opaque run id (e.g. 20261214-030844-9938), the cell
	// metadata lives in the parent directory name.
	if looksLikeRunID(base) {
		name = filepath.Base(filepath.Dir(runDir))
	}
	lower := strings.ToLower(name)

	round := 0
	if m := roundRe.FindStringSubmatch(lower); m != nil {
		round, _ = strconv.Atoi(m[1])
	}

	mode := ""
	for _, cm := range knownContextModes {
		if strings.Contains(lower, cm) {
			mode = cm
			break
		}
	}

	target := ""
	if p, ok := ResolveTarget(lower); ok {
		target = p.Name
	}

	model := inferModel(lower, target, mode, m0(roundRe.FindString(lower)))

	return Cell{Model: model, Target: target, ContextMode: mode}, round
}

func m0(s string) string { return strings.Trim(s, "-_") }

// inferModel strips the recognized target/mode/round tokens from a cell name
// and returns the remainder as the model id. It is a fallback; the manifest is
// the reliable source of model identity.
func inferModel(lower, target, mode, roundTok string) string {
	s := lower
	// Remove the matched target alias tokens. Iterate LONGEST-first (mirroring
	// ResolveTarget's most-specific-first ordering) so a shorter alias (e.g.
	// "cve") cannot nibble the head off a longer one ("cve-2024-3234") and leave
	// stray digits in the model id. The map iteration order is randomized, so a
	// deterministic sort is required for a stable model id.
	aliases := make([]string, 0, len(targetAliases))
	for alias := range targetAliases {
		aliases = append(aliases, alias)
	}
	sort.Slice(aliases, func(i, j int) bool {
		if len(aliases[i]) != len(aliases[j]) {
			return len(aliases[i]) > len(aliases[j])
		}
		return aliases[i] < aliases[j]
	})
	for _, alias := range aliases {
		s = strings.ReplaceAll(s, alias, " ")
	}
	if mode != "" {
		s = strings.ReplaceAll(s, mode, " ")
	}
	if roundTok != "" {
		s = strings.ReplaceAll(s, roundTok, " ")
	}
	// Collapse separators and whitespace.
	s = strings.NewReplacer("-", " ", "_", " ").Replace(s)
	fields := strings.Fields(s)
	// Drop a lone trailing round marker like "r2" that survived.
	out := make([]string, 0, len(fields))
	for _, f := range fields {
		if roundRe.MatchString("-" + f + "-") {
			continue
		}
		out = append(out, f)
	}
	return strings.Join(out, "-")
}

var runIDRe = regexp.MustCompile(`^\d{6,}[-_]`)

// looksLikeRunID reports whether a directory base name looks like an engine run
// id (begins with a long run of digits, e.g. a timestamp) rather than a cell
// label.
func looksLikeRunID(base string) bool {
	return runIDRe.MatchString(base)
}
