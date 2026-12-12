package recon

import (
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/core"
)

var (
	ruleIDRE  = regexp.MustCompile(`(?m)^\s*(?:- )?id: ([\w-]+)$`)
	ruleKind  = regexp.MustCompile(`zt_kind: (\w+)`)
	ruleClass = regexp.MustCompile(`zt_class: (\w+)`)
	yamlAlias = regexp.MustCompile(`(?m):\s+\*[\w-]+\s*$`)
)

func embeddedDocs(t *testing.T, sub string) map[string]string {
	t.Helper()
	entries, err := fs.ReadDir(rulesFS, sub)
	if err != nil || len(entries) == 0 {
		t.Fatalf("no embedded rules under %s: %v", sub, err)
	}
	docs := map[string]string{}
	for _, e := range entries {
		b, err := rulesFS.ReadFile(path.Join(sub, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		docs[e.Name()] = string(b)
	}
	return docs
}

// TestASTGrepRules checks the metadata contract parseASTGrep relies on: every
// rule declares a known zt_kind, every sink a valid core.VulnClass, rule IDs
// are unique, and every route rule ID has a case in parseRoute.
func TestASTGrepRules(t *testing.T) {
	routeIDs := []string{"zt-route-express", "zt-route-flask", "zt-route-nethttp", "zt-route-go-method"}
	seen := map[string]bool{}
	for file, content := range embeddedDocs(t, "rules/astgrep") {
		for _, doc := range strings.Split(content, "\n---\n") {
			id := ruleIDRE.FindStringSubmatch(doc)
			kind := ruleKind.FindStringSubmatch(doc)
			if id == nil || kind == nil {
				t.Errorf("%s: rule without id or zt_kind:\n%s", file, doc)
				continue
			}
			if seen[id[1]] {
				t.Errorf("%s: duplicate rule id %s", file, id[1])
			}
			seen[id[1]] = true
			switch kind[1] {
			case "route":
				if !slices.Contains(routeIDs, id[1]) {
					t.Errorf("%s: route rule %s has no case in parseRoute", file, id[1])
				}
			case "func":
			case "sink":
				class := ruleClass.FindStringSubmatch(doc)
				if class == nil {
					t.Errorf("%s: sink rule %s has no zt_class", file, id[1])
				} else if _, err := core.ParseVulnClass(class[1]); err != nil {
					t.Errorf("%s: sink rule %s: %v", file, id[1], err)
				}
			default:
				t.Errorf("%s: rule %s has unknown zt_kind %q", file, id[1], kind[1])
			}
		}
	}
	for _, id := range routeIDs {
		if !seen[id] {
			t.Errorf("parseRoute handles %s but no embedded rule has that id", id)
		}
	}
}

// TestOpenGrepRules checks every taint rule carries a valid zt_class (which
// parseOpenGrep attaches to its hits), opts into interfile analysis, and has a
// unique ID without dots (ruleName relies on that).
func TestOpenGrepRules(t *testing.T) {
	seen := map[string]bool{}
	for file, content := range embeddedDocs(t, "rules/opengrep") {
		if yamlAlias.MatchString(content) {
			t.Errorf("%s uses a YAML alias, which opengrep's parser rejects", file)
		}
		blocks := strings.Split(content, "\n  - id: ")[1:]
		if len(blocks) == 0 {
			t.Errorf("%s: no rules", file)
		}
		for _, b := range blocks {
			id := strings.TrimSpace(strings.SplitN(b, "\n", 2)[0])
			if strings.Contains(id, ".") || seen[id] {
				t.Errorf("%s: rule id %q is dotted or duplicated", file, id)
			}
			seen[id] = true
			class := ruleClass.FindStringSubmatch(b)
			if class == nil {
				t.Errorf("%s: rule %s has no zt_class", file, id)
			} else if _, err := core.ParseVulnClass(class[1]); err != nil {
				t.Errorf("%s: rule %s: %v", file, id, err)
			}
			if !strings.Contains(b, "interfile: true") || !strings.Contains(b, "mode: taint") {
				t.Errorf("%s: rule %s is not an interfile taint rule", file, id)
			}
		}
	}
}

func TestWriteRules(t *testing.T) {
	for _, sub := range []string{"rules/opengrep", "rules/astgrep"} {
		dst := t.TempDir()
		dir, err := writeRules(dst, sub)
		if err != nil {
			t.Fatal(err)
		}
		want := embeddedDocs(t, sub)
		for name, content := range want {
			got, err := os.ReadFile(filepath.Join(dir, name))
			if err != nil || string(got) != content {
				t.Errorf("%s/%s not written faithfully: %v", sub, name, err)
			}
		}
	}
}
