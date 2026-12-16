// Package scrub copies the committable, known-safe artifacts out of an engine
// run directory into bench/results/<id>/ and refuses (fails loud) if a copied
// file still contains a secret.
//
// It is ALLOWLIST-based: only files whose base name is in the allowlist are
// copied. Everything else — including proxy.jsonl (victim creds/session),
// trace/ (raw LLM transcripts with creds), .env, and pocs/ by default — is left
// behind. After copying, every copied file is scanned for secret patterns
// (OpenRouter sk-or- keys and other obvious tokens); any hit aborts the scrub,
// the just-copied files are deleted, and a non-zero error is returned so a leak
// can never be committed.
package scrub

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// Allowlist is the set of run-directory file base names that are safe to commit.
var Allowlist = []string{"run.json", "findings.sarif", "report.md"}

// SensitiveNames are files/dirs known to carry secrets. They are never in the
// allowlist (so they are already excluded); listing them lets Scrub report them
// as deliberately skipped, and documents intent.
var SensitiveNames = []string{"proxy.jsonl", "trace", ".env", "pocs"}

// Options configures a scrub.
type Options struct {
	SrcDir   string // engine run directory to read from
	DestRoot string // results root to write into (e.g. bench/results)
	ID       string // destination subdir name; default run.json run_id, else SrcDir base
	// IncludePOCs additionally copies pocs/*.json. Off by default because PoC
	// files may embed the victim's per-run credentials. Even when on, the copied
	// PoCs go through the same secret scan.
	IncludePOCs bool
	// ExtraSecretPatterns are additional regexes to treat as secrets.
	ExtraSecretPatterns []string
}

// SecretHit is one secret pattern match in a copied file.
type SecretHit struct {
	File    string // path of the copied file
	Pattern string // the pattern name that matched
	Line    int    // 1-based line number
}

func (h SecretHit) String() string {
	return fmt.Sprintf("%s:%d matched secret pattern %q", h.File, h.Line, h.Pattern)
}

// Result reports what a scrub did.
type Result struct {
	DestDir string   // where artifacts were written
	Copied  []string // base names copied
	Skipped []string // sensitive base names present in SrcDir that were deliberately not copied
}

type namedPattern struct {
	name string
	re   *regexp.Regexp
}

// secretPatterns are the built-in secret signatures. sk-or- (OpenRouter) is the
// required one; the rest are common high-signal tokens.
var secretPatterns = []namedPattern{
	{"openrouter-key(sk-or-)", regexp.MustCompile(`sk-or-[A-Za-z0-9\-]{8,}`)},
	{"anthropic-key(sk-ant-)", regexp.MustCompile(`sk-ant-[A-Za-z0-9\-]{8,}`)},
	{"openai-project-key(sk-proj-)", regexp.MustCompile(`sk-proj-[A-Za-z0-9\-_]{8,}`)},
	{"generic-sk-key", regexp.MustCompile(`\bsk-[A-Za-z0-9]{20,}\b`)},
	{"aws-access-key", regexp.MustCompile(`\bAKIA[0-9A-Z]{16}\b`)},
	{"github-token", regexp.MustCompile(`\bgh[pousr]_[A-Za-z0-9]{20,}\b`)},
	{"slack-token", regexp.MustCompile(`\bxox[baprs]-[A-Za-z0-9-]{10,}\b`)},
	{"private-key-block", regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----`)},
}

// ErrSecretFound is returned (wrapped) when a copied file contains a secret.
var ErrSecretFound = errors.New("scrub: secret pattern found in a copied artifact")

// Scrub copies the allowlisted artifacts from SrcDir into DestRoot/<id> and
// scans them for secrets. On a secret hit it deletes the copied files and
// returns an error wrapping ErrSecretFound, so nothing leaked is left on disk
// to be committed.
func Scrub(opts Options) (*Result, error) {
	if opts.SrcDir == "" || opts.DestRoot == "" {
		return nil, errors.New("scrub: SrcDir and DestRoot are required")
	}
	info, err := os.Stat(opts.SrcDir)
	if err != nil {
		return nil, fmt.Errorf("scrub: stat src: %w", err)
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("scrub: src %q is not a directory", opts.SrcDir)
	}

	id := opts.ID
	if id == "" {
		id = deriveID(opts.SrcDir)
	}
	destDir := filepath.Join(opts.DestRoot, id)

	destPreexisted := dirExists(destDir)
	if err := os.MkdirAll(destDir, 0o750); err != nil {
		return nil, fmt.Errorf("scrub: mkdir dest: %w", err)
	}

	res := &Result{DestDir: destDir}
	var copiedPaths []string

	// Copy the top-level allowlisted files.
	for _, name := range Allowlist {
		src := filepath.Join(opts.SrcDir, name)
		if !fileExists(src) {
			continue
		}
		dst := filepath.Join(destDir, name)
		if err := copyFile(src, dst); err != nil {
			cleanup(copiedPaths, destDir, destPreexisted)
			return nil, fmt.Errorf("scrub: copy %s: %w", name, err)
		}
		copiedPaths = append(copiedPaths, dst)
		res.Copied = append(res.Copied, name)
	}

	// Optionally copy pocs/*.json (default off).
	if opts.IncludePOCs {
		pocDir := filepath.Join(opts.SrcDir, "pocs")
		entries, _ := os.ReadDir(pocDir)
		for _, e := range entries {
			if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
				continue
			}
			rel := filepath.Join("pocs", e.Name())
			dst := filepath.Join(destDir, rel)
			if err := os.MkdirAll(filepath.Dir(dst), 0o750); err != nil {
				cleanup(copiedPaths, destDir, destPreexisted)
				return nil, fmt.Errorf("scrub: mkdir pocs: %w", err)
			}
			if err := copyFile(filepath.Join(pocDir, e.Name()), dst); err != nil {
				cleanup(copiedPaths, destDir, destPreexisted)
				return nil, fmt.Errorf("scrub: copy %s: %w", rel, err)
			}
			copiedPaths = append(copiedPaths, dst)
			res.Copied = append(res.Copied, rel)
		}
	}

	// Record sensitive files that were present and deliberately left behind.
	for _, name := range SensitiveNames {
		if name == "pocs" && opts.IncludePOCs {
			continue
		}
		if pathExists(filepath.Join(opts.SrcDir, name)) {
			res.Skipped = append(res.Skipped, name)
		}
	}

	// Secret scan over every copied file. Fail loud on any hit.
	pats, err := allPatterns(opts.ExtraSecretPatterns)
	if err != nil {
		cleanup(copiedPaths, destDir, destPreexisted)
		return nil, err
	}
	var hits []SecretHit
	for _, p := range copiedPaths {
		h, serr := scanFile(p, pats)
		if serr != nil {
			cleanup(copiedPaths, destDir, destPreexisted)
			return nil, fmt.Errorf("scrub: scan %s: %w", p, serr)
		}
		hits = append(hits, h...)
	}
	if len(hits) > 0 {
		cleanup(copiedPaths, destDir, destPreexisted)
		var sb strings.Builder
		fmt.Fprintf(&sb, "%d secret(s) found; copied artifacts deleted, nothing committed:\n", len(hits))
		for _, h := range hits {
			sb.WriteString("  - " + h.String() + "\n")
		}
		return nil, fmt.Errorf("%w: %s", ErrSecretFound, sb.String())
	}

	return res, nil
}

func allPatterns(extra []string) ([]namedPattern, error) {
	pats := append([]namedPattern(nil), secretPatterns...)
	for i, e := range extra {
		re, err := regexp.Compile(e)
		if err != nil {
			return nil, fmt.Errorf("scrub: bad extra secret pattern %q: %w", e, err)
		}
		pats = append(pats, namedPattern{name: fmt.Sprintf("extra[%d]", i), re: re})
	}
	return pats, nil
}

// scanFile scans one file line by line for secret patterns.
func scanFile(path string, pats []namedPattern) ([]SecretHit, error) {
	f, err := os.Open(path) //nolint:gosec // G304: scrubber scans caller-provided run-artifact paths
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	var hits []SecretHit
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 8*1024*1024) // tolerate long JSON lines
	line := 0
	for sc.Scan() {
		line++
		text := sc.Text()
		for _, p := range pats {
			if p.re.MatchString(text) {
				hits = append(hits, SecretHit{File: path, Pattern: p.name, Line: line})
			}
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return hits, nil
}

// cleanup removes the files this scrub copied; if it created the dest dir and
// the dir is now empty, it removes the dir too.
func cleanup(copied []string, destDir string, destPreexisted bool) {
	for _, p := range copied {
		_ = os.Remove(p)
	}
	if !destPreexisted {
		// Remove the id dir (and any empty subdirs like pocs/) we created.
		_ = os.RemoveAll(destDir)
	}
}

func deriveID(srcDir string) string {
	if run, err := os.ReadFile(filepath.Join(srcDir, "run.json")); err == nil { //nolint:gosec // G304: caller-provided run dir, fixed filename
		if id := runIDFromJSON(run); id != "" {
			return id
		}
	}
	return filepath.Base(filepath.Clean(srcDir))
}

var runIDRe = regexp.MustCompile(`"run_id"\s*:\s*"([^"]+)"`)

func runIDFromJSON(b []byte) string {
	if m := runIDRe.FindSubmatch(b); m != nil {
		return string(m[1])
	}
	return ""
}

func copyFile(src, dst string) error {
	in, err := os.Open(src) //nolint:gosec // G304: scrubber copies caller-provided run-artifact paths
	if err != nil {
		return err
	}
	defer func() { _ = in.Close() }()
	out, err := os.Create(dst) //nolint:gosec // G304: scrubber writes under the caller-provided destination root
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		return err
	}
	return out.Close()
}

func fileExists(p string) bool {
	info, err := os.Stat(p)
	return err == nil && !info.IsDir()
}

func dirExists(p string) bool {
	info, err := os.Stat(p)
	return err == nil && info.IsDir()
}

func pathExists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}
