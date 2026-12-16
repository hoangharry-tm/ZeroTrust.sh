package score

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"strings"
)

// GroundTruthSchema is the schema tag of an external ground-truth file.
const GroundTruthSchema = "zerotrust-bench/groundtruth@1"

// GroundTruthFile is the on-disk shape of an external ground-truth file: a list
// of TargetProfile entries that augment the committed DefaultTargets.
//
// It exists so a corpus that cannot be published (third-party-derived, private)
// keeps its target-to-route ground truth beside the corpus instead of in tracked
// source. A minimal entry:
//
//	{"schema": "zerotrust-bench/groundtruth@1",
//	 "targets": [
//	   {"name": "t1", "true_surfaces": [{"class": "ssrf", "route": "/fetch", "label": "ssrf /fetch"}],
//	    "decoys": ["/ping"], "aliases": ["t1-short"]},
//	   {"name": "t1-patched", "all_confirms_false": true}
//	 ]}
type GroundTruthFile struct {
	Schema  string          `json:"schema,omitempty"`
	Targets []TargetProfile `json:"targets"`
}

// LoadGroundTruthFile reads and validates one external ground-truth file. Unknown
// fields are an error (a typo in a route key must not silently drop a surface).
func LoadGroundTruthFile(path string) ([]TargetProfile, error) {
	b, err := os.ReadFile(path) //nolint:gosec // G304: operator-provided ground-truth file
	if err != nil {
		return nil, fmt.Errorf("read ground-truth file %q: %w", path, err)
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	var f GroundTruthFile
	if err := dec.Decode(&f); err != nil {
		return nil, fmt.Errorf("decode ground-truth file %q: %w", path, err)
	}
	if f.Schema != "" && f.Schema != GroundTruthSchema {
		return nil, fmt.Errorf("ground-truth file %q: schema %q, want %q", path, f.Schema, GroundTruthSchema)
	}
	if len(f.Targets) == 0 {
		return nil, fmt.Errorf("ground-truth file %q: no targets", path)
	}
	for i := range f.Targets {
		if err := normalizeProfile(&f.Targets[i]); err != nil {
			return nil, fmt.Errorf("ground-truth file %q: %w", path, err)
		}
		f.Targets[i].External = true
	}
	return f.Targets, nil
}

// LoadTargets returns a copy of base augmented with the profiles from each file.
// A name or alias that collides with an existing target is an error: external
// ground truth augments the committed map and never silently overrides it.
func LoadTargets(base map[string]TargetProfile, paths ...string) (map[string]TargetProfile, error) {
	out := make(map[string]TargetProfile, len(base))
	for k, v := range base {
		out[k] = v
	}
	taken := aliasIndex(out)
	for _, path := range paths {
		profs, err := LoadGroundTruthFile(path)
		if err != nil {
			return nil, err
		}
		for _, p := range profs {
			if _, dup := out[p.Name]; dup {
				return nil, fmt.Errorf("ground-truth file %q: target %q already defined", path, p.Name)
			}
			if _, dup := taken[p.Name]; dup {
				return nil, fmt.Errorf("ground-truth file %q: target name %q collides with an alias", path, p.Name)
			}
			for _, a := range p.Aliases {
				if _, dup := out[a]; dup {
					return nil, fmt.Errorf("ground-truth file %q: alias %q of %q collides with a target name", path, a, p.Name)
				}
				if owner, dup := taken[a]; dup {
					return nil, fmt.Errorf("ground-truth file %q: alias %q of %q already maps to %q", path, a, p.Name, owner)
				}
			}
			out[p.Name] = p
			for _, a := range p.Aliases {
				taken[a] = p.Name
			}
		}
	}
	return out, nil
}

// normalizeProfile lowercases names, validates the profile and rejects routes
// that are not already in canonical form (a non-canonical ground-truth route can
// never equal a canonicalized finding route, so it would silently never match).
func normalizeProfile(p *TargetProfile) error {
	p.Name = strings.ToLower(strings.TrimSpace(p.Name))
	if p.Name == "" {
		return fmt.Errorf("target with empty name")
	}
	for i, a := range p.Aliases {
		p.Aliases[i] = strings.ToLower(strings.TrimSpace(a))
		if p.Aliases[i] == "" {
			return fmt.Errorf("target %q: empty alias", p.Name)
		}
	}
	if p.AllConfirmsFalse {
		if len(p.TrueSurfaces) > 0 || len(p.Decoys) > 0 {
			return fmt.Errorf("target %q: all_confirms_false twin must not list surfaces or decoys", p.Name)
		}
		return nil
	}
	if len(p.TrueSurfaces) == 0 {
		return fmt.Errorf("target %q: no true_surfaces (set all_confirms_false for a patched twin)", p.Name)
	}
	seen := map[string]bool{}
	for _, s := range p.TrueSurfaces {
		if strings.TrimSpace(s.Class) == "" || strings.TrimSpace(s.Label) == "" {
			return fmt.Errorf("target %q: surface %+v needs class and label", p.Name, s)
		}
		if seen[s.Label] {
			return fmt.Errorf("target %q: duplicate surface label %q", p.Name, s.Label)
		}
		seen[s.Label] = true
		for _, r := range append([]string{s.Route}, s.AltRoutes...) {
			if r != "" && CanonRoute(r) != r {
				return fmt.Errorf("target %q: surface %q route %q is not canonical (want %q)", p.Name, s.Label, r, CanonRoute(r))
			}
		}
		if s.Route == "" && len(s.AltRoutes) > 0 {
			return fmt.Errorf("target %q: surface %q has alt_routes but no route", p.Name, s.Label)
		}
	}
	for _, d := range p.Decoys {
		if d == "" || CanonRoute(d) != d {
			return fmt.Errorf("target %q: decoy %q is not a canonical route (want %q)", p.Name, d, CanonRoute(d))
		}
	}
	return nil
}
