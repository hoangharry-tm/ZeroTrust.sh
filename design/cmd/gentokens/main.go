// Command gentokens generates the design-token outputs from design/tokens.json:
//
//   - design/tokens.css: CSS custom properties for the site and HTML report
//   - internal/ui/theme/tokens_gen.go: the Go theme for the TUI
//   - the contrast table in design/README.md
//
// It runs from `go generate ./internal/ui/theme` and fails if any contrast
// requirement in tokens.json is not met, so a palette change that breaks
// legibility cannot be generated.
package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
)

// Output paths, relative to the repository root.
const (
	srcPath    = "design/tokens.json"
	cssPath    = "design/tokens.css"
	goPath     = "internal/ui/theme/tokens_gen.go"
	readmePath = "design/README.md"
)

func main() {
	root := flag.String("root", "", "repository root (default: nearest directory with go.mod)")
	flag.Parse()
	if err := run(*root); err != nil {
		fmt.Fprintln(os.Stderr, "gentokens:", err)
		os.Exit(1)
	}
}

func run(root string) error {
	if root == "" {
		var err error
		if root, err = findRoot(); err != nil {
			return err
		}
	}
	outs, err := Generate(root)
	if err != nil {
		return err
	}
	for rel, data := range outs {
		if err := os.WriteFile(filepath.Join(root, rel), data, 0o644); err != nil { //nolint:gosec // generated sources are meant to be world-readable
			return err
		}
	}
	return nil
}

// Generate reads the token source under root and returns every output keyed
// by its path relative to root. It writes nothing.
func Generate(root string) (map[string][]byte, error) {
	src, err := os.ReadFile(filepath.Join(root, srcPath)) //nolint:gosec // path is the fixed token source under the repository root
	if err != nil {
		return nil, err
	}
	t, err := Parse(src)
	if err != nil {
		return nil, err
	}
	if err := CheckContrast(t); err != nil {
		return nil, err
	}
	goSrc, err := Go(t)
	if err != nil {
		return nil, fmt.Errorf("format generated Go: %w", err)
	}
	readme, err := os.ReadFile(filepath.Join(root, readmePath)) //nolint:gosec // fixed path under the repository root
	if err != nil {
		return nil, err
	}
	readme, err = SpliceReadme(readme, t)
	if err != nil {
		return nil, err
	}
	return map[string][]byte{cssPath: CSS(t), goPath: goSrc, readmePath: readme}, nil
}

// CheckContrast reports every pair below its required WCAG ratio (see
// Required: text roles, the accent and the alarm never go below TextFloor).
func CheckContrast(t *Tokens) error {
	var errs []error
	for _, r := range t.Ratios() {
		if need := Required(r.Pair); r.Value < need {
			errs = append(errs, fmt.Errorf("%s %s on %s: %.2f:1 < %s:1 (%s)",
				r.Mode, r.Pair.Fg, r.Surface, r.Value, num(need), r.Pair.Why))
		}
	}
	return errors.Join(errs...)
}

func findRoot() (string, error) {
	dir, err := os.Getwd()
	if err != nil {
		return "", err
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir, nil
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "", errors.New("no go.mod found above the working directory")
		}
		dir = parent
	}
}
