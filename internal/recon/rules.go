package recon

import (
	"embed"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
)

// rulesFS holds the rule sets this package owns. They are embedded so a
// release binary scans with exactly the rules it was tested with, and are
// written to a private temp dir per run because the scanners read rules from
// disk.
//
//go:embed rules/opengrep/*.yaml rules/astgrep/*.yml
var rulesFS embed.FS

// sgConfig is the ast-grep project config written next to the rules. It is
// always passed explicitly with --config: ast-grep otherwise discovers an
// sgconfig.yml from its working directory upward, and a scanned repo's own
// sgconfig.yml can load native custom-language libraries (code execution).
// languageGlobs parses .js with the TypeScript grammar so one Express rule set
// covers both.
const sgConfig = `ruleDirs: [rules]
languageGlobs:
  typescript: ["*.js", "*.mjs", "*.cjs"]
`

// writeRules copies the embedded rules under sub (e.g. "rules/opengrep") into
// dst/rules and returns that rules directory.
func writeRules(dst, sub string) (string, error) {
	out := filepath.Join(dst, "rules")
	if err := os.MkdirAll(out, 0o700); err != nil {
		return "", err
	}
	entries, err := fs.ReadDir(rulesFS, sub)
	if err != nil {
		return "", fmt.Errorf("read embedded rules %s: %w", sub, err)
	}
	for _, e := range entries {
		data, err := rulesFS.ReadFile(path.Join(sub, e.Name()))
		if err != nil {
			return "", err
		}
		if err := os.WriteFile(filepath.Join(out, e.Name()), data, 0o600); err != nil {
			return "", err
		}
	}
	return out, nil
}
