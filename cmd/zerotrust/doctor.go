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
)

// probeTimeout bounds each dependency probe on its own, so one slow tool does
// not make the probes after it fail with a misleading deadline error.
const probeTimeout = 10 * time.Second

// toolsBinDir is where `make tools` installs pinned, checksum-verified binaries.
// It is resolved relative to the current working directory.
const toolsBinDir = ".tools/bin"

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
			"and gitleaks) and reports each one's version. Scanners are resolved from\n" +
			"./.tools/bin (populated by `make tools`), then the ZT_* env override, then\n" +
			"PATH. It exits non-zero if any required dependency is missing, unusable, or\n" +
			"older than the pinned minimum, so a broken environment fails loudly instead of\n" +
			"at scan time.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			results := runChecks(cmd.Context())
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

// runChecks probes every dependency. docker compose is a required subcommand of
// docker, so it is probed independently of the daemon.
func runChecks(ctx context.Context) []checkResult {
	results := []checkResult{
		probeDockerDaemon(ctx),
		probeDockerCompose(ctx),
	}
	for _, t := range externalTools {
		results = append(results, probeTool(ctx, t))
	}
	return results
}

// resolveTool finds a tool binary, preferring the checksum-verified copy from
// `make tools`, then the ZT_* override, then PATH — the same precedence
// internal/recon uses (plus .tools/bin), so a green doctor implies a working scan.
func resolveTool(t externalTool) (string, error) {
	if cwd, err := os.Getwd(); err == nil {
		pinned := filepath.Join(cwd, toolsBinDir, t.name)
		if fi, statErr := os.Stat(pinned); statErr == nil && !fi.IsDir() {
			return pinned, nil
		}
	}
	if env := strings.TrimSpace(os.Getenv(t.envVar)); env != "" {
		// env is an operator-set override naming their own tool binary.
		if _, statErr := os.Stat(env); statErr != nil { //nolint:gosec // G703: operator-provided tool path
			return "", fmt.Errorf("%s=%q does not exist", t.envVar, env)
		}
		return env, nil
	}
	path, err := exec.LookPath(t.name)
	if err != nil {
		return "", fmt.Errorf("%q not found in %s, $%s, or PATH", t.name, toolsBinDir, t.envVar)
	}
	return path, nil
}

// probeTool resolves a scanner, runs its version command, and checks the pin.
func probeTool(ctx context.Context, t externalTool) checkResult {
	bin, err := resolveTool(t)
	if err != nil {
		return checkResult{name: t.name, required: true, err: err}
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

// probeDockerDaemon checks both that the docker CLI exists and that the daemon
// answers — a present CLI with a dead daemon is a common and silent failure.
func probeDockerDaemon(ctx context.Context) checkResult {
	const name = "docker daemon"
	if _, err := exec.LookPath("docker"); err != nil {
		return checkResult{name: name, required: true, err: fmt.Errorf("docker CLI not found in PATH")}
	}
	ctx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()
	out, err := exec.CommandContext(ctx, "docker", "version", "--format", "{{.Server.Version}}").CombinedOutput()
	if err != nil {
		return checkResult{name: name, required: true, err: fmt.Errorf("daemon not reachable (%v): %s", err, firstLine(out))}
	}
	return checkResult{name: name, required: true, version: strings.TrimSpace(string(out))}
}

// probeDockerCompose checks the compose v2 plugin is present.
func probeDockerCompose(ctx context.Context) checkResult {
	const name = "docker compose"
	if _, err := exec.LookPath("docker"); err != nil {
		return checkResult{name: name, required: true, err: fmt.Errorf("docker CLI not found in PATH")}
	}
	ctx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()
	out, err := exec.CommandContext(ctx, "docker", "compose", "version", "--short").CombinedOutput()
	if err != nil {
		return checkResult{name: name, required: true, err: fmt.Errorf("%v: %s", err, firstLine(out))}
	}
	return checkResult{name: name, required: true, version: firstLine(out)}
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
func resolvePreflight(ctx context.Context, needScanners bool) (toolchain, []checkResult, error) {
	results := []checkResult{probeDockerDaemon(ctx), probeDockerCompose(ctx)}
	tc := toolchain{scannerPaths: map[string]string{}, scannerVersions: map[string]string{}}
	if results[0].ok() {
		tc.dockerVersion = results[0].version
	}
	if results[1].ok() {
		tc.composeVersion = results[1].version
	}
	if needScanners {
		for _, t := range externalTools {
			r := probeTool(ctx, t)
			results = append(results, r)
			if r.ok() {
				tc.scannerPaths[t.name] = r.path
				tc.scannerVersions[t.name] = r.version
			}
		}
	}
	if err := summarizeChecks(results); err != nil {
		return toolchain{}, results, err
	}
	return tc, results, nil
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
