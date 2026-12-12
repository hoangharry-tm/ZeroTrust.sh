package main

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/pipeline"
)

// probeTimeout bounds each dependency probe on its own, so one slow tool does
// not make the probes after it fail with a misleading deadline error.
const probeTimeout = 10 * time.Second

// pinnedToolsDir returns the directory holding the pinned, checksum-verified
// scanners from `make tools`. It is located from the running binary, never
// from the working directory: `make build` writes build/zerotrust and `make
// tools` writes .tools/bin beside build/, so the directory is
// <real executable dir>/../.tools/bin. Resolving it from the working directory
// would let `cd untrusted && zerotrust doctor` run binaries the untrusted
// directory ships. It returns "" when the executable cannot be located; the
// pinned step is then skipped.
func pinnedToolsDir() string {
	exe, err := os.Executable()
	if err != nil {
		return ""
	}
	exe, err = filepath.EvalSymlinks(exe)
	if err != nil {
		return ""
	}
	return filepath.Join(filepath.Dir(exe), "..", ".tools", "bin")
}

// semver is a coarse major.minor.patch version. Pre-release/build suffixes are
// ignored — we only gate on the release triple.
type semver struct{ major, minor, patch int }

func (v semver) String() string { return fmt.Sprintf("%d.%d.%d", v.major, v.minor, v.patch) }

// atLeast reports whether v >= min.
func (v semver) atLeast(min semver) bool {
	switch {
	case v.major != min.major:
		return v.major > min.major
	case v.minor != min.minor:
		return v.minor > min.minor
	default:
		return v.patch >= min.patch
	}
}

var semverRe = regexp.MustCompile(`(\d+)\.(\d+)\.(\d+)`)

// parseSemver extracts the first major.minor.patch triple from arbitrary
// --version output (the tools disagree on format), so "ast-grep 0.44.0",
// "1.22.0" and "osv-scanner version: 2.4.0" all parse.
func parseSemver(s string) (semver, bool) {
	m := semverRe.FindStringSubmatch(s)
	if m == nil {
		return semver{}, false
	}
	maj, _ := strconv.Atoi(m[1])
	minr, _ := strconv.Atoi(m[2])
	pat, _ := strconv.Atoi(m[3])
	return semver{maj, minr, pat}, true
}

// externalTool describes one scanner the pipeline shells out to. The minimum
// versions mirror what internal/recon requires (opengrep's interfile flags need
// 2.0+); keep them in step with recon's pins.
type externalTool struct {
	name        string   // display + binary name, e.g. "opengrep"
	envVar      string   // override, e.g. "ZT_OPENGREP" (matches recon)
	versionArgs []string // args after the binary to print a version
	min         semver
}

var externalTools = []externalTool{
	{"opengrep", "ZT_OPENGREP", []string{"--version"}, semver{2, 0, 0}},
	{"ast-grep", "ZT_ASTGREP", []string{"--version"}, semver{0, 44, 0}},
	{"osv-scanner", "ZT_OSV", []string{"--version"}, semver{2, 0, 0}},
	{"gitleaks", "ZT_GITLEAKS", []string{"version"}, semver{8, 19, 0}},
}

func newDoctorCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "doctor",
		Short: "Check that every external dependency is present and usable",
		Long: "doctor probes the tools zerotrust shells out to (the Docker daemon, the\n" +
			"docker compose plugin, and the pinned scanners opengrep, ast-grep, osv-scanner\n" +
			"and gitleaks) and reports each one's version. Scanners are resolved from the\n" +
			"pinned tools directory next to the binary (<binary dir>/../.tools/bin, which\n" +
			"is where `make tools` installs them for build/zerotrust), then the ZT_* env\n" +
			"override (an absolute path), then PATH; never from the working directory.\n" +
			"It exits non-zero if any required dependency is missing, unusable, or older\n" +
			"than the pinned minimum, so a broken environment fails loudly instead of at\n" +
			"scan time.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			results := runChecks(cmd.Context(), pinnedToolsDir())
			out := cmd.OutOrStdout()
			for _, r := range results {
				if _, err := fmt.Fprintln(out, formatCheck(r)); err != nil {
					return err
				}
			}
			return summarizeChecks(results)
		},
	}
}

// checkResult is the outcome of one dependency probe.
type checkResult struct {
	name     string
	required bool
	path     string // resolved binary path, when applicable
	version  string
	err      error
}

func (r checkResult) ok() bool { return r.err == nil }

// runChecks probes every dependency, with scanners looked up in pinnedDir
// first. docker compose is a required subcommand of docker, so it is probed
// independently of the daemon. doctor has no target, so no binary is refused
// for where it lives.
func runChecks(ctx context.Context, pinnedDir string) []checkResult {
	results := []checkResult{
		probeDockerDaemon(ctx, nil),
		probeDockerCompose(ctx, nil),
	}
	for _, t := range externalTools {
		results = append(results, probeTool(ctx, t, pinnedDir, nil))
	}
	return results
}

// toolGuard vets a resolved binary path before anything executes it. A nil
// guard allows every path.
type toolGuard func(path string) error

func (g toolGuard) check(path string) error {
	if g == nil {
		return nil
	}
	return g(path)
}

// outsideTree refuses a binary reached through the source tree root (see
// pipeline.InsideTree: decided by file identity, every symlink and alias
// followed). The target is untrusted code: a ZT_* override, a PATH entry or a
// pinned directory inside it could otherwise point the preflight version
// probe, the scanners or docker itself at a binary it ships.
func outsideTree(root string) toolGuard {
	return func(path string) error {
		inside, err := pipeline.InsideTree(root, path)
		if err != nil {
			return fmt.Errorf("resolve %q: %w", path, err)
		}
		if inside {
			return fmt.Errorf("%q is inside the target source tree %q; refusing to execute a binary from the code under test", path, root)
		}
		return nil
	}
}

// resolveTool finds a tool binary, preferring the checksum-verified copy in
// pinnedDir (see pinnedToolsDir; "" skips it), then the ZT_* override, then
// PATH. A ZT_* value must be an absolute path: a bare name would be stat'ed
// relative to the working directory but looked up on PATH when executed, so
// the check and the run could name different files.
func resolveTool(t externalTool, pinnedDir string) (string, error) {
	if pinnedDir != "" {
		pinned := filepath.Join(pinnedDir, t.name)
		if fi, statErr := os.Stat(pinned); statErr == nil && !fi.IsDir() {
			return pinned, nil
		}
	}
	if env := os.Getenv(t.envVar); env != "" {
		if !filepath.IsAbs(env) {
			return "", fmt.Errorf("%s=%q must be an absolute path to the %s binary", t.envVar, env, t.name)
		}
		// env is an operator-set override naming their own tool binary.
		if _, statErr := os.Stat(env); statErr != nil { //nolint:gosec // G703: operator-provided tool path
			return "", fmt.Errorf("%s=%q does not exist", t.envVar, env)
		}
		return env, nil
	}
	path, err := exec.LookPath(t.name)
	if err != nil {
		return "", fmt.Errorf("%q not found in the pinned tools dir, $%s, or PATH", t.name, t.envVar)
	}
	return path, nil
}

// vetTool checks a resolved binary with guard and returns its canonical path
// (absolute, no symlinks, no ".."): the one path the probe executes, the
// toolchain records and recon runs, so nothing downstream can reinterpret
// the name the guard approved.
func vetTool(bin string, guard toolGuard) (string, error) {
	if err := guard.check(bin); err != nil {
		return "", err
	}
	canonical, err := filepath.EvalSymlinks(bin)
	if err != nil {
		return "", fmt.Errorf("resolve %q: %w", bin, err)
	}
	if err := guard.check(canonical); err != nil {
		return "", err
	}
	return canonical, nil
}

// probeTool resolves a scanner, vets it with guard, runs its version command
// on the canonical path, and checks the pin. The result's path is that
// canonical path.
func probeTool(ctx context.Context, t externalTool, pinnedDir string, guard toolGuard) checkResult {
	resolved, err := resolveTool(t, pinnedDir)
	if err != nil {
		return checkResult{name: t.name, required: true, err: err}
	}
	bin, err := vetTool(resolved, guard)
	if err != nil {
		return checkResult{name: t.name, required: true, path: resolved, err: err}
	}
	ctx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()
	argv := append([]string{bin}, t.versionArgs...)
	// argv[0] is a resolved path and argv[1:] are in-code constants.
	out, err := exec.CommandContext(ctx, argv[0], argv[1:]...).CombinedOutput() //nolint:gosec // G204: resolved path + constant args
	if err != nil {
		return checkResult{name: t.name, required: true, err: fmt.Errorf("%v: %s", err, firstLine(out))}
	}
	v, ok := parseSemver(string(out))
	if !ok {
		return checkResult{name: t.name, required: true, path: bin, err: fmt.Errorf("could not parse version from %q", firstLine(out))}
	}
	if !v.atLeast(t.min) {
		return checkResult{name: t.name, required: true, path: bin, err: fmt.Errorf("version %s is older than the required %s", v, t.min)}
	}
	return checkResult{name: t.name, required: true, path: bin, version: v.String()}
}

// resolveDocker finds the docker CLI on PATH and vets it with guard. The
// sandbox later runs docker by the same PATH lookup, so vetting it here covers
// every docker invocation of the run.
func resolveDocker(guard toolGuard) (string, error) {
	bin, err := exec.LookPath("docker")
	if err != nil {
		return "", fmt.Errorf("docker CLI not found in PATH")
	}
	if err := guard.check(bin); err != nil {
		return "", err
	}
	return bin, nil
}

// probeDockerDaemon checks both that the docker CLI exists and that the daemon
// answers — a present CLI with a dead daemon is a common and silent failure.
func probeDockerDaemon(ctx context.Context, guard toolGuard) checkResult {
	const name = "docker daemon"
	bin, err := resolveDocker(guard)
	if err != nil {
		return checkResult{name: name, required: true, err: err}
	}
	ctx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()
	out, err := exec.CommandContext(ctx, bin, "version", "--format", "{{.Server.Version}}").CombinedOutput() //nolint:gosec // G204: vetted docker path + constant args
	if err != nil {
		return checkResult{name: name, required: true, path: bin, err: fmt.Errorf("daemon not reachable (%v): %s", err, firstLine(out))}
	}
	return checkResult{name: name, required: true, path: bin, version: strings.TrimSpace(string(out))}
}

// probeDockerCompose checks the compose v2 plugin is present.
func probeDockerCompose(ctx context.Context, guard toolGuard) checkResult {
	const name = "docker compose"
	bin, err := resolveDocker(guard)
	if err != nil {
		return checkResult{name: name, required: true, err: err}
	}
	ctx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()
	out, err := exec.CommandContext(ctx, bin, "compose", "version", "--short").CombinedOutput() //nolint:gosec // G204: vetted docker path + constant args
	if err != nil {
		return checkResult{name: name, required: true, path: bin, err: fmt.Errorf("%v: %s", err, firstLine(out))}
	}
	return checkResult{name: name, required: true, path: bin, version: firstLine(out)}
}

// toolchain is the preflight-resolved external tooling a run depends on: the
// docker/compose versions and, in the static modes, each scanner's resolved
// path and version. The pipeline hands the paths to recon so a run cannot
// silently use a different install than preflight vetted.
type toolchain struct {
	dockerVersion   string
	composeVersion  string
	scannerPaths    map[string]string
	scannerVersions map[string]string
}

// resolvePreflight runs the dependency probes a run depends on and returns the
// resolved toolchain. Docker and the compose plugin are always required; the
// four scanners are required only when needScanners is set (the static context
// modes). It returns the probe results (so the caller can display them) and an
// error naming any missing required dependency, so `run` refuses to start when
// a dependency it needs is absent. It shares probeTool/probeDockerDaemon/
// probeDockerCompose with `doctor`, so a green run path and a green doctor mean
// the same thing.
//
// sourceRoot is the target's real source tree (from pipeline.CheckTarget,
// which the caller runs first). Every resolved binary is refused, before it
// is executed, if it is reached through that tree. pinnedDir is where the
// pinned scanners are looked up first (pinnedToolsDir in production).
func resolvePreflight(ctx context.Context, needScanners bool, sourceRoot, pinnedDir string) (toolchain, []checkResult, error) {
	guard := outsideTree(sourceRoot)
	results := []checkResult{probeDockerDaemon(ctx, guard), probeDockerCompose(ctx, guard)}
	tc := toolchain{scannerPaths: map[string]string{}, scannerVersions: map[string]string{}}
	if results[0].ok() {
		tc.dockerVersion = results[0].version
	}
	if results[1].ok() {
		tc.composeVersion = results[1].version
	}
	if needScanners {
		for _, t := range externalTools {
			r := probeTool(ctx, t, pinnedDir, guard)
			results = append(results, r)
			if r.ok() {
				tc.scannerPaths[t.name] = r.path
				tc.scannerVersions[t.name] = r.version
			}
		}
	}
	if err := summarizeChecks(results); err != nil {
		return toolchain{}, results, fmt.Errorf("%w%s", err, failureDetails(results))
	}
	return tc, results, nil
}

// failureDetails lists each failed check's reason, so `run` (which does not
// print the probe table) still says why it refused to start.
func failureDetails(results []checkResult) string {
	var b strings.Builder
	for _, r := range results {
		if r.required && !r.ok() {
			fmt.Fprintf(&b, "\n  %s: %v", r.name, r.err)
		}
	}
	return b.String()
}

// summarizeChecks returns an error naming the failed required dependencies, or
// nil if every required check passed. It is pure so it can be unit-tested.
func summarizeChecks(results []checkResult) error {
	var missing []string
	for _, r := range results {
		if r.required && !r.ok() {
			missing = append(missing, r.name)
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf("doctor: required dependencies missing or unusable: %s", strings.Join(missing, ", "))
	}
	return nil
}

// formatCheck renders one result as a single status line.
func formatCheck(r checkResult) string {
	tag := "optional"
	if r.required {
		tag = "required"
	}
	if r.ok() {
		return fmt.Sprintf("ok    %-15s (%s) %s", r.name, tag, r.version)
	}
	return fmt.Sprintf("FAIL  %-15s (%s) %v", r.name, tag, r.err)
}

func firstLine(b []byte) string {
	s := strings.TrimSpace(string(b))
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return strings.TrimSpace(s[:i])
	}
	return s
}
