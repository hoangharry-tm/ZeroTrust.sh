package main

import (
	"bytes"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const repoRoot = "../../.."

// TestNoDrift regenerates every output in memory and fails if the committed
// files differ: edit design/tokens.json, then run `go generate ./internal/ui/theme`.
func TestNoDrift(t *testing.T) {
	outs, err := Generate(repoRoot)
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	for rel, want := range outs {
		got, err := os.ReadFile(filepath.Join(repoRoot, rel))
		if err != nil {
			t.Fatalf("read %s: %v", rel, err)
		}
		if !bytes.Equal(got, want) {
			t.Errorf("%s is stale: run `go generate ./internal/ui/theme`", rel)
		}
	}
}

func TestContrastMeetsRequirements(t *testing.T) {
	src, err := os.ReadFile(filepath.Join(repoRoot, srcPath))
	if err != nil {
		t.Fatal(err)
	}
	tok, err := Parse(src)
	if err != nil {
		t.Fatal(err)
	}
	if err := CheckContrast(tok); err != nil {
		t.Fatal(err)
	}
	// Every verdict word is text and must clear 4.5:1 whatever its role.
	for _, v := range tok.Verdicts {
		r := tok.role(v.Role)
		for _, s := range surfaces {
			bg := tok.role(s)
			if c := contrast(r.Dark, bg.Dark); c < 4.5 {
				t.Errorf("dark %s on %s: %.2f", v.Word, s, c)
			}
			if c := contrast(r.Light, bg.Light); c < 4.5 {
				t.Errorf("light %s on %s: %.2f", v.Word, s, c)
			}
		}
	}
}

func TestContrastFormula(t *testing.T) {
	for _, tc := range []struct {
		a, b string
		want float64
	}{
		{"#000000", "#FFFFFF", 21},
		{"#FFFFFF", "#FFFFFF", 1},
		{"#777777", "#FFFFFF", 4.48}, // the well-known just-failing grey
	} {
		if got := contrast(tc.a, tc.b); math.Abs(got-tc.want) > 0.01 {
			t.Errorf("contrast(%s, %s) = %.3f, want %.2f", tc.a, tc.b, got, tc.want)
		}
	}
}

func TestParseRejects(t *testing.T) {
	src, err := os.ReadFile(filepath.Join(repoRoot, srcPath))
	if err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(string) string{
		"unknown field": func(s string) string {
			return strings.Replace(s, `"name": "containment"`, `"name": "containment", "colour": 1`, 1)
		},
		"lower-case hex": func(s string) string { return strings.Replace(s, `"#0B0C0D"`, `"#0b0c0d"`, 1) },
		"missing role":   func(s string) string { return strings.Replace(s, `"name": "alarm"`, `"name": "alarm-x"`, 1) },
		"bad ansi index": func(s string) string { return strings.Replace(s, `"index": 8`, `"index": 16`, 1) },
		"verdict role":   func(s string) string { return strings.Replace(s, `"role": "alarm"`, `"role": "nope"`, 1) },
	} {
		mutated := mutate(string(src))
		if mutated == string(src) {
			t.Fatalf("%s: mutation did not apply", name)
		}
		if _, err := Parse([]byte(mutated)); err == nil {
			t.Errorf("%s: Parse accepted invalid tokens", name)
		}
	}
}

func TestCheckContrastFailsLoudly(t *testing.T) {
	src, err := os.ReadFile(filepath.Join(repoRoot, srcPath))
	if err != nil {
		t.Fatal(err)
	}
	// Faint grey indistinguishable from the page must be refused.
	tok, err := Parse(bytes.Replace(src, []byte(`"dark": "#84868A"`), []byte(`"dark": "#1A1B1C"`), 1))
	if err != nil {
		t.Fatal(err)
	}
	if err := CheckContrast(tok); err == nil {
		t.Fatal("CheckContrast accepted text-faint at ~1:1")
	}
}

// The 4.5:1 floor for text, accent and alarm lives in code, so editing the
// data cannot switch it off: neither lowering a pair's min nor deleting the
// pair lets an illegible colour through.
func TestTextFloorCannotBeBypassedByData(t *testing.T) {
	src, err := os.ReadFile(filepath.Join(repoRoot, srcPath))
	if err != nil {
		t.Fatal(err)
	}
	for name, edits := range map[string][][2]string{
		"faint min lowered": {
			{`{ "fg": "text-faint", "min": 4.5,`, `{ "fg": "text-faint", "min": 0,`},
			{`"dark": "#84868A"`, `"dark": "#2A2B2D"`},
		},
		"faint pair deleted": {
			{`    { "fg": "text-faint", "min": 4.5, "why": "metadata, NOT EVALUATED" },` + "\n", ``},
			{`"dark": "#84868A"`, `"dark": "#2A2B2D"`},
		},
		"accent min lowered": {
			{`{ "fg": "accent", "min": 4.5,`, `{ "fg": "accent", "min": 1,`},
			{`"light": "#8C5A00"`, `"light": "#E8C48A"`},
		},
		"alarm min lowered": {
			{`{ "fg": "alarm", "min": 4.5,`, `{ "fg": "alarm", "min": 0,`},
			{`"light": "#BF2A16"`, `"light": "#FFB0A6"`},
		},
	} {
		mutated := string(src)
		for _, e := range edits {
			next := strings.Replace(mutated, e[0], e[1], 1)
			if next == mutated {
				t.Fatalf("%s: edit %q did not apply", name, e[0])
			}
			mutated = next
		}
		tok, err := Parse([]byte(mutated))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if err := CheckContrast(tok); err == nil {
			t.Errorf("%s: CheckContrast accepted an illegible colour", name)
		}
	}
}
