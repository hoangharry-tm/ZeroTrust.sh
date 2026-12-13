// Package htmlreport writes runs/<id>/report.html: one self-contained,
// offline HTML page per run, built only from the files in the run directory
// (run.json, events.jsonl, pocs/*.json and proxy.jsonl).
//
// The page shows attacker-controlled data: response bodies, headers, routes
// and agent-written titles. It is built so that none of it can execute:
//
//   - html/template does the contextual escaping; no value is ever marked as
//     trusted HTML, and every untrusted string first passes through
//     internal/ui/sanitize so control and bidi characters are shown, not
//     interpreted.
//   - The page carries no script at all. Rows expand with <details>.
//   - A meta Content-Security-Policy allows only the one inline stylesheet,
//     by its sha256 hash, and data: fonts and images. Nothing is fetched.
//   - Bodies are capped per pane, with a visible "truncated N bytes" note.
//
// The same run directory always yields byte-identical HTML: maps are sorted
// and no generation time is recorded.
//
// The package never calls engine logic; it only decodes the engine's output
// files, reusing exported engine types for the decoding.
package htmlreport

import (
	"bytes"
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"fmt"
	"html/template"
	"os"
	"path/filepath"
	"sync"
)

//go:embed report.html.tmpl
var pageTemplate string

//go:embed style.css
var baseCSS string

var (
	tmplOnce sync.Once
	tmpl     *template.Template
	cssOnce  sync.Once
	css      string
)

func parsed() *template.Template {
	tmplOnce.Do(func() {
		tmpl = template.Must(template.New("report").Parse(pageTemplate))
	})
	return tmpl
}

func stylesheet() string {
	cssOnce.Do(func() { css = fontFaces() + tokenCSS() + baseCSS })
	return css
}

// cspHash is the CSP source expression for an inline element's exact bytes.
func cspHash(s string) string {
	sum := sha256.Sum256([]byte(s))
	return "'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) + "'"
}

// policy is the page's Content-Security-Policy. There is no script, so
// script-src is left to default-src 'none'.
func policy(style string) string {
	return "default-src 'none'; style-src " + cspHash(style) +
		"; img-src data:; font-src data:; base-uri 'none'; form-action 'none'"
}

type templateData struct {
	CSP string
	CSS template.CSS //nolint:gosec // G203: generated in this package from embedded files and theme constants; carries no run data
	P   page
}

// render produces the page bytes for a run.
func render(in *inputs) ([]byte, error) {
	style := stylesheet()
	var buf bytes.Buffer
	if err := parsed().Execute(&buf, templateData{CSP: policy(style), CSS: template.CSS(style), P: build(in)}); err != nil { //nolint:gosec // G203: see templateData.CSS
		return nil, fmt.Errorf("htmlreport: render: %w", err)
	}
	return buf.Bytes(), nil
}

// Write reads runDir and writes runDir/report.html, returning its path. It
// returns an error only when run.json is missing or invalid or the page
// cannot be written; every other missing or unreadable input is shown as a
// note in the report.
func Write(runDir string) (string, error) {
	in, err := load(runDir)
	if err != nil {
		return "", err
	}
	b, err := render(in)
	if err != nil {
		return "", err
	}
	out := filepath.Join(runDir, "report.html")
	// Write via a temporary file so a failed write never leaves half a page.
	tmp, err := os.CreateTemp(runDir, ".report.html.*")
	if err != nil {
		return "", fmt.Errorf("htmlreport: create report.html: %w", err)
	}
	name := tmp.Name()
	defer func() { _ = os.Remove(name) }()
	// 0o600: evidence panes may carry the victim's per-run session.
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return "", fmt.Errorf("htmlreport: write report.html: %w", err)
	}
	if _, err := tmp.Write(b); err != nil {
		_ = tmp.Close()
		return "", fmt.Errorf("htmlreport: write report.html: %w", err)
	}
	// Flush to disk before the rename makes the new page visible.
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return "", fmt.Errorf("htmlreport: write report.html: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return "", fmt.Errorf("htmlreport: write report.html: %w", err)
	}
	if err := os.Rename(name, out); err != nil {
		return "", fmt.Errorf("htmlreport: write report.html: %w", err)
	}
	return out, nil
}
