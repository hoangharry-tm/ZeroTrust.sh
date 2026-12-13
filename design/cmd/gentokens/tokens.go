package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"regexp"
	"strings"
)

// Tokens mirrors design/tokens.json. Every list is ordered so that the
// generated outputs are deterministic and follow the source order.
type Tokens struct {
	Name        string      `json:"name"`
	Description string      `json:"description"`
	Color       ColorSet    `json:"color"`
	Contrast    []Pair      `json:"contrast"`
	Verdicts    []Verdict   `json:"verdicts"`
	Selection   Selection   `json:"selection"`
	ANSI16      []ANSIToken `json:"ansi16"`
	Font        Font        `json:"font"`
	Weights     []Named     `json:"weights"`
	Type        []TypeStep  `json:"type"`
	Label       Label       `json:"label"`
	Space       []int       `json:"space"`
	Radius      []Named     `json:"radius"`
	Rule        []Named     `json:"rule"`
	Layout      Layout      `json:"layout"`
}

// ColorSet holds the adopted roles and any candidate alternates.
type ColorSet struct {
	Roles      []Role `json:"roles"`
	Alternates []Role `json:"alternates"`
}

// Role is one colour role with its dark and light values.
type Role struct {
	Name  string `json:"name"`
	Dark  string `json:"dark"`
	Light string `json:"light"`
	Use   string `json:"use"`
}

// Pair is a contrast requirement: Fg against every surface, in both modes.
type Pair struct {
	Fg  string  `json:"fg"`
	Min float64 `json:"min"`
	Why string  `json:"why"`
}

// Verdict maps a confirmation verdict to its word and colour.
type Verdict struct {
	Key  string `json:"key"`
	Word string `json:"word"`
	Role string `json:"role"`
	ANSI string `json:"ansi"`
	Rule bool   `json:"rule"`
}

// Selection describes how the selected row is drawn in each colour mode.
type Selection struct {
	Background string `json:"background"`
	Foreground string `json:"foreground"`
	Marker     string `json:"marker"`
	NoColor    string `json:"noColor"`
	Use        string `json:"use"`
}

// ANSIToken is one semantic token of the 16-colour terminal palette.
type ANSIToken struct {
	Name    string `json:"name"`
	Index   int    `json:"index"`
	Faint   bool   `json:"faint"`
	Reverse bool   `json:"reverse"`
	Bold    bool   `json:"bold"`
	Use     string `json:"use"`
}

// Font names the two families and their fallbacks.
type Font struct {
	Sans         string `json:"sans"`
	Mono         string `json:"mono"`
	SansFallback string `json:"sansFallback"`
	MonoFallback string `json:"monoFallback"`
}

// Named is a named integer value (weights, radii, rules).
type Named struct {
	Name  string `json:"name"`
	Value int    `json:"value"`
	Use   string `json:"use,omitempty"`
}

// TypeStep is one step of the type scale; Tracking is in em.
type TypeStep struct {
	Name       string  `json:"name"`
	Size       int     `json:"size"`
	LineHeight float64 `json:"lineHeight"`
	Tracking   float64 `json:"tracking"`
}

// Label is the mono uppercase label style.
type Label struct {
	Size       int     `json:"size"`
	LineHeight float64 `json:"lineHeight"`
	Tracking   float64 `json:"tracking"`
	Weight     int     `json:"weight"`
	Use        string  `json:"use"`
}

// Layout holds the two measure caps.
type Layout struct {
	Prose     string `json:"prose"`
	Container string `json:"container"`
}

var (
	hexRe  = regexp.MustCompile(`^#[0-9A-F]{6}$`)
	nameRe = regexp.MustCompile(`^[a-z0-9]+(-[a-z0-9]+)*$`)
)

// Parse decodes and validates tokens.json. Unknown fields are rejected so a
// typo in the source cannot silently drop a token.
func Parse(data []byte) (*Tokens, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var t Tokens
	if err := dec.Decode(&t); err != nil {
		return nil, fmt.Errorf("decode tokens: %w", err)
	}
	if err := t.validate(); err != nil {
		return nil, err
	}
	return &t, nil
}

var requiredRoles = []string{
	"surface-0", "surface-1", "surface-2", "line", "line-strong",
	"text-faint", "text-muted", "text-body", "text-emph", "accent", "alarm",
}

var requiredANSI = []string{"fg", "muted", "faint", "accent", "alarm", "selection"}

func (t *Tokens) validate() error {
	seen := map[string]bool{}
	for _, r := range append(append([]Role{}, t.Color.Roles...), t.Color.Alternates...) {
		if !nameRe.MatchString(r.Name) {
			return fmt.Errorf("colour role %q: name must be lower-kebab-case", r.Name)
		}
		if seen[r.Name] {
			return fmt.Errorf("colour role %q: duplicate", r.Name)
		}
		seen[r.Name] = true
		if !hexRe.MatchString(r.Dark) || !hexRe.MatchString(r.Light) {
			return fmt.Errorf("colour role %q: values must be #RRGGBB in upper case", r.Name)
		}
	}
	for _, name := range requiredRoles {
		if t.role(name) == nil {
			return fmt.Errorf("colour role %q is required", name)
		}
	}
	for _, p := range t.Contrast {
		if !seen[p.Fg] {
			return fmt.Errorf("contrast pair: unknown role %q", p.Fg)
		}
	}
	ansi := map[string]bool{}
	for _, a := range t.ANSI16 {
		if a.Index < -1 || a.Index > 15 {
			return fmt.Errorf("ansi16 %q: index %d outside -1..15", a.Name, a.Index)
		}
		ansi[a.Name] = true
	}
	for _, name := range requiredANSI {
		if !ansi[name] {
			return fmt.Errorf("ansi16 token %q is required", name)
		}
	}
	for _, v := range t.Verdicts {
		if t.role(v.Role) == nil {
			return fmt.Errorf("verdict %q: unknown role %q", v.Key, v.Role)
		}
		if !ansi[v.ANSI] {
			return fmt.Errorf("verdict %q: unknown ansi16 token %q", v.Key, v.ANSI)
		}
	}
	for _, name := range []string{t.Selection.Background, t.Selection.Foreground} {
		if r := t.role(name); r == nil || !t.adopted(name) {
			return fmt.Errorf("selection: unknown role %q", name)
		}
	}
	if t.Selection.Marker == "" || t.Selection.NoColor != "reverse" {
		return fmt.Errorf("selection: a marker is required and noColor must be \"reverse\"")
	}
	if len(t.Type) == 0 || len(t.Space) == 0 || len(t.Weights) == 0 {
		return fmt.Errorf("type, space and weights must not be empty")
	}
	return nil
}

// adopted reports whether name is an adopted role, not an alternate.
func (t *Tokens) adopted(name string) bool {
	for _, r := range t.Color.Roles {
		if r.Name == name {
			return true
		}
	}
	return false
}

// role finds an adopted role or an alternate by name.
func (t *Tokens) role(name string) *Role {
	for i := range t.Color.Roles {
		if t.Color.Roles[i].Name == name {
			return &t.Color.Roles[i]
		}
	}
	for i := range t.Color.Alternates {
		if t.Color.Alternates[i].Name == name {
			return &t.Color.Alternates[i]
		}
	}
	return nil
}

// surfaces are the backgrounds every contrast pair is checked against.
var surfaces = []string{"surface-0", "surface-1", "surface-2"}

// Ratio is one computed contrast ratio.
type Ratio struct {
	Pair    Pair
	Mode    string // "dark" or "light"
	Surface string
	Value   float64
}

// TextFloor is the contrast every text role, the accent and the alarm must
// reach on every surface, in both modes. It is enforced here in code: a pair's
// min in tokens.json can raise the requirement but never lower it, and a
// floored role missing from the contrast list is still checked.
const TextFloor = 4.5

// floored reports whether a role is drawn as text and so carries TextFloor.
func floored(name string) bool {
	return strings.HasPrefix(name, "text-") || name == "accent" || name == "alarm" || strings.HasPrefix(name, "accent-")
}

// Required is the effective requirement for a pair: its min, raised to
// TextFloor for floored roles.
func Required(p Pair) float64 {
	if floored(p.Fg) {
		return max(p.Min, TextFloor)
	}
	return p.Min
}

// pairs is the contrast list plus a floor pair for every floored role the
// list leaves out.
func (t *Tokens) pairs() []Pair {
	out := append([]Pair{}, t.Contrast...)
	listed := map[string]bool{}
	for _, p := range t.Contrast {
		listed[p.Fg] = true
	}
	for _, r := range append(append([]Role{}, t.Color.Roles...), t.Color.Alternates...) {
		if floored(r.Name) && !listed[r.Name] {
			out = append(out, Pair{Fg: r.Name, Min: TextFloor, Why: "text floor"})
		}
	}
	return out
}

// Ratios computes every contrast pair against every surface in both modes.
func (t *Tokens) Ratios() []Ratio {
	var out []Ratio
	for _, p := range t.pairs() {
		fg := t.role(p.Fg)
		for _, mode := range []string{"dark", "light"} {
			for _, s := range surfaces {
				bg := t.role(s)
				out = append(out, Ratio{Pair: p, Mode: mode, Surface: s, Value: contrast(pick(fg, mode), pick(bg, mode))})
			}
		}
	}
	return out
}

func pick(r *Role, mode string) string {
	if mode == "light" {
		return r.Light
	}
	return r.Dark
}

// rgb parses a validated #RRGGBB value.
func rgb(s string) (r, g, b uint8) {
	b3, _ := hex.DecodeString(strings.TrimPrefix(s, "#"))
	return b3[0], b3[1], b3[2]
}

// luminance is the WCAG 2.x relative luminance.
func luminance(s string) float64 {
	r, g, b := rgb(s)
	ch := func(c uint8) float64 {
		s := float64(c) / 255
		if s <= 0.04045 {
			return s / 12.92
		}
		return math.Pow((s+0.055)/1.055, 2.4)
	}
	return 0.2126*ch(r) + 0.7152*ch(g) + 0.0722*ch(b)
}

// contrast is the WCAG 2.x contrast ratio between two colours.
func contrast(a, b string) float64 {
	la, lb := luminance(a), luminance(b)
	if la < lb {
		la, lb = lb, la
	}
	return (la + 0.05) / (lb + 0.05)
}
