package main

import (
	"context"
	"fmt"
	"os/exec"
	"strings"
	"time"

	"github.com/spf13/cobra"
)

// checkResult is the outcome of one dependency probe.
type checkResult struct {
	name     string // dependency name, e.g. "docker"
	required bool   // whether a run cannot proceed without it
	version  string // detected version/identifier, when available
	err      error  // non-nil if the probe failed
}

func (r checkResult) ok() bool { return r.err == nil }

func newDoctorCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "doctor",
		Short: "Check that every external dependency is present and usable",
		Long: "doctor probes the tools zerotrust shells out to (the Docker daemon, the\n" +
			"docker compose plugin, opengrep, ast-grep) and reports each one's version. It\n" +
			"exits non-zero if any required dependency is missing or unusable, so a broken\n" +
			"environment fails loudly instead of at scan time.",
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

// probeTimeout bounds each dependency probe on its own, so one slow tool does
// not make the probes after it fail with a misleading deadline error.
const probeTimeout = 10 * time.Second

// runChecks probes every dependency. docker compose is a required subcommand of
// docker, so it is probed independently of the daemon.
func runChecks(ctx context.Context) []checkResult {
	return []checkResult{
		probeDockerDaemon(ctx),
		probeVersion(ctx, "docker compose", true, "docker", "compose", "version", "--short"),
		probeVersion(ctx, "opengrep", true, "opengrep", "--version"),
		probeVersion(ctx, "ast-grep", true, "ast-grep", "--version"),
	}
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

// probeVersion checks a tool is on PATH and runs its version command.
func probeVersion(ctx context.Context, name string, required bool, argv ...string) checkResult {
	bin := argv[0]
	if _, err := exec.LookPath(bin); err != nil {
		return checkResult{name: name, required: required, err: fmt.Errorf("%q not found in PATH", bin)}
	}
	ctx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()
	// argv is built from in-code constants in runChecks, never user input.
	out, err := exec.CommandContext(ctx, argv[0], argv[1:]...).CombinedOutput() //nolint:gosec // G204: constant argv
	if err != nil {
		return checkResult{name: name, required: required, err: fmt.Errorf("%v: %s", err, firstLine(out))}
	}
	return checkResult{name: name, required: required, version: firstLine(out)}
}

// summarizeChecks returns an error naming the missing required dependencies, or
// nil if every required check passed. It is pure so it can be unit-tested.
func summarizeChecks(results []checkResult) error {
	var missing []string
	for _, r := range results {
		if r.required && !r.ok() {
			missing = append(missing, r.name)
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf("doctor: missing required dependencies: %s", strings.Join(missing, ", "))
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
