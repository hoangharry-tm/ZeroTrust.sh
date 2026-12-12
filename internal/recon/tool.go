package recon

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// errUnavailable marks a scanner that is not installed or is older than the
// pinned minimum. Build records it as a gap (recon partial), not a failure.
var errUnavailable = errors.New("unavailable")

// tool is one pinned external scanner. Each is located via its environment
// variable first (an absolute path, which must exist — no silent fallback to
// PATH), then PATH, and its --version output is checked against min.
type tool struct {
	name        string   // binary looked up on PATH
	envVar      string   // explicit-path override
	min         semver   // oldest supported version
	versionArgs []string // argv that prints the version
}

// The pinned scanners. Minimums are the oldest versions whose CLI surface this
// package uses: opengrep 2.0 for --enable-interfile; ast-grep 0.44 is the
// version the rules were written and tested against (0.x minors may change
// behaviour); osv-scanner 2.0 for `scan source` and the v2 JSON shape;
// gitleaks 8.19 for the `dir` subcommand.
var (
	toolOpenGrep = tool{name: "opengrep", envVar: "ZT_OPENGREP", min: semver{2, 0, 0}, versionArgs: []string{"--version"}}
	toolASTGrep  = tool{name: "ast-grep", envVar: "ZT_ASTGREP", min: semver{0, 44, 0}, versionArgs: []string{"--version"}}
	toolOSV      = tool{name: "osv-scanner", envVar: "ZT_OSV", min: semver{2, 0, 0}, versionArgs: []string{"--version"}}
	toolGitleaks = tool{name: "gitleaks", envVar: "ZT_GITLEAKS", min: semver{8, 19, 0}, versionArgs: []string{"version"}}
)

// versionTimeout bounds the version probe on its own.
const versionTimeout = 30 * time.Second

// resolve returns the path of a usable binary. When explicit is non-empty it
// is the caller-supplied path (the canonical path preflight vetted): it must
// be absolute, exist and pass the version check, with no fallback to the env
// override or PATH, so a run cannot silently use a different install than the
// one preflight vetted. A relative path is refused rather than resolved
// against the working directory. An empty explicit falls back to locate's
// env-then-PATH discovery.
func (t tool) resolve(ctx context.Context, explicit string) (string, error) {
	if strings.TrimSpace(explicit) == "" {
		return t.locate(ctx)
	}
	if !filepath.IsAbs(explicit) {
		return "", fmt.Errorf("%w: %s path %q is not absolute", errUnavailable, t.name, explicit)
	}
	if _, err := exec.LookPath(explicit); err != nil {
		return "", fmt.Errorf("%w: %s path %q is not an executable: %v", errUnavailable, t.name, explicit, err)
	}
	return t.verify(ctx, explicit)
}

// locate returns the path of a usable binary, or an error wrapping
// errUnavailable that says why not and how to fix it. A ZT_* override must be
// an absolute path, the same rule doctor applies: a relative one would name a
// different file depending on the working directory.
func (t tool) locate(ctx context.Context) (string, error) {
	bin := os.Getenv(t.envVar)
	if bin != "" {
		if !filepath.IsAbs(bin) {
			return "", fmt.Errorf("%w: %s=%q must be an absolute path to the %s binary", errUnavailable, t.envVar, bin, t.name)
		}
		if _, err := exec.LookPath(bin); err != nil {
			return "", fmt.Errorf("%w: %s=%q is not an executable: %v", errUnavailable, t.envVar, bin, err)
		}
	} else {
		p, err := exec.LookPath(t.name)
		if err != nil {
			return "", fmt.Errorf("%w: %s not found on PATH (install %s >= %s or set %s)", errUnavailable, t.name, t.name, t.min, t.envVar)
		}
		// Scanners run with their working directory set to a private temp
		// dir, so a relative PATH entry must be pinned to an absolute path.
		abs, err := filepath.Abs(p)
		if err != nil {
			return "", fmt.Errorf("%w: resolve %s path %q: %v", errUnavailable, t.name, p, err)
		}
		bin = abs
	}
	return t.verify(ctx, bin)
}

// verify runs bin's version command and checks it against the pin. bin must
// already be an absolute path.
func (t tool) verify(ctx context.Context, bin string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, versionTimeout)
	defer cancel()
	out, err := runTool(ctx, "", bin, []int{0}, t.versionArgs...)
	if err != nil {
		return "", fmt.Errorf("%w: %s version probe: %v", errUnavailable, t.name, err)
	}
	v, ok := parseSemver(out)
	if !ok {
		return "", fmt.Errorf("%w: cannot parse %s version from %q", errUnavailable, t.name, firstLine(out))
	}
	if v.less(t.min) {
		return "", fmt.Errorf("%w: %s %s is older than the required %s", errUnavailable, t.name, v, t.min)
	}
	return bin, nil
}

// maxToolOutput caps how much stdout a scanner may produce. Scanned code is
// untrusted; a pathological tree must not be able to exhaust memory through
// tool output.
const maxToolOutput = 64 << 20

// maxStderr caps the stderr kept for error messages.
const maxStderr = 64 << 10

// runTool runs bin with args in dir (the current directory when empty) under a
// scrubbed environment and returns stdout. Exit codes in okCodes are success;
// scanners commonly exit 1 for "found something".
func runTool(ctx context.Context, dir, bin string, okCodes []int, args ...string) ([]byte, error) {
	// bin comes from locate (env override or PATH lookup), args are built in
	// this package; neither is derived from scanned source.
	cmd := exec.CommandContext(ctx, bin, args...) //nolint:gosec // G204: see above
	cmd.Dir = dir
	cmd.Env = toolEnv()
	cmd.WaitDelay = 5 * time.Second
	setProcessGroup(cmd)
	stdout := &capped{max: maxToolOutput}
	stderr := &capped{max: maxStderr, truncate: true}
	cmd.Stdout = stdout
	cmd.Stderr = stderr

	err := cmd.Run()
	if stdout.overflow {
		return nil, fmt.Errorf("output exceeded %d bytes", maxToolOutput)
	}
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) && ctx.Err() == nil {
			code := exitErr.ExitCode()
			for _, ok := range okCodes {
				if code == ok {
					return stdout.buf.Bytes(), nil
				}
			}
			return nil, fmt.Errorf("exit status %d: %s", code, firstLine(stderr.buf.Bytes()))
		}
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, ctxErr
		}
		return nil, err
	}
	return stdout.buf.Bytes(), nil
}

// passEnv is the environment a scanner inherits. Everything else — notably
// LLM provider API keys — is withheld: these binaries parse untrusted code and
// some (osv-scanner) talk to the network, and none of them needs our secrets.
var passEnv = []string{
	"PATH", "HOME", "USER", "TMPDIR", "LANG", "LC_ALL", "XDG_CACHE_HOME",
	"HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "http_proxy", "https_proxy", "no_proxy",
	"SSL_CERT_FILE", "SSL_CERT_DIR",
}

// toolEnv builds the scrubbed scanner environment. The GIT_CONFIG_* entries
// force core.fsmonitor off ahead of any repo-local config, so a hostile
// .git/config in the scanned tree cannot run a command if a tool shells out to
// git there.
func toolEnv() []string {
	env := make([]string, 0, len(passEnv)+5)
	for _, k := range passEnv {
		if v, ok := os.LookupEnv(k); ok {
			env = append(env, k+"="+v)
		}
	}
	return append(env,
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_TERMINAL_PROMPT=0",
		"GIT_CONFIG_COUNT=1",
		"GIT_CONFIG_KEY_0=core.fsmonitor",
		"GIT_CONFIG_VALUE_0=false",
	)
}

// capped is an io.Writer that keeps at most max bytes. Past the cap it either
// drops the rest silently (truncate) or records overflow, so the caller can
// fail instead of parsing a cut-off document.
type capped struct {
	buf      bytes.Buffer
	max      int
	truncate bool
	overflow bool
}

func (c *capped) Write(p []byte) (int, error) {
	room := c.max - c.buf.Len()
	if len(p) > room {
		if !c.truncate {
			c.overflow = true
		}
		if room > 0 {
			c.buf.Write(p[:room])
		}
		return len(p), nil
	}
	return c.buf.Write(p)
}

// semver is a MAJOR.MINOR.PATCH version.
type semver [3]int

var semverRE = regexp.MustCompile(`(\d+)\.(\d+)\.(\d+)`)

// parseSemver extracts the first MAJOR.MINOR.PATCH in b, so it accepts
// "1.2.3", "ast-grep 0.44.0" and "osv-scanner version: 2.4.0".
func parseSemver(b []byte) (semver, bool) {
	m := semverRE.FindSubmatch(b)
	if m == nil {
		return semver{}, false
	}
	var v semver
	for i := range v {
		n, err := strconv.Atoi(string(m[i+1]))
		if err != nil {
			return semver{}, false
		}
		v[i] = n
	}
	return v, true
}

func (v semver) less(o semver) bool {
	for i := range v {
		if v[i] != o[i] {
			return v[i] < o[i]
		}
	}
	return false
}

func (v semver) String() string { return fmt.Sprintf("%d.%d.%d", v[0], v[1], v[2]) }

// firstLine returns the first non-empty line of b, trimmed and bounded, for
// error messages.
func firstLine(b []byte) string {
	for _, line := range strings.Split(string(b), "\n") {
		if s := strings.TrimSpace(line); s != "" {
			return truncate(s, 200)
		}
	}
	return ""
}

// truncate bounds s to n bytes (on a rune boundary), marking the cut.
func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !isRuneStart(s[n]) {
		n--
	}
	return s[:n] + "..."
}

func isRuneStart(b byte) bool { return b&0xC0 != 0x80 }
