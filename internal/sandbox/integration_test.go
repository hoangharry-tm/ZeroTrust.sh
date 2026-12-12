//go:build integration

package sandbox

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/docker/docker/api/types/container"
	"github.com/docker/docker/api/types/network"
	"github.com/docker/docker/api/types/volume"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/core"
	"github.com/hoangharry-tm/ZeroTrust.sh/internal/itest"
)

// dockerOrSkip returns a live engine for project, or skips the test when no
// daemon is reachable (fails it when ZT_REQUIRE_INTEGRATION is set).
func dockerOrSkip(t *testing.T, project string) *dockerEngine {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	eng, err := newDockerEngine(ctx, project, t.TempDir(), slog.New(slog.DiscardHandler))
	if err != nil {
		itest.SkipOrFail(t, "docker daemon unreachable: %v", err)
	}
	return eng.(*dockerEngine)
}

// TestIntegrationSandbox boots a real target, exercises every Harness method
// against it, proves the isolation from inside the containers, and checks that
// Teardown leaves nothing behind. The first run builds the toolbox image
// (compiling nuclei), which takes several minutes.
func TestIntegrationSandbox(t *testing.T) {
	runID := fmt.Sprintf("e1it%d", time.Now().UnixNano()%1_000_000)
	probe := dockerOrSkip(t, "run-"+runID)
	defer func() { _ = probe.close() }()

	sb, err := New(Config{
		Target:      core.Target{SourceDir: copyFixture(t, "integration")},
		RunID:       runID,
		StateDir:    t.TempDir(),
		BootTimeout: 30 * time.Minute,
		Logger:      slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo})),
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	t.Cleanup(func() {
		cctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
		defer cancel()
		if err := sb.Teardown(cctx); err != nil {
			t.Errorf("cleanup teardown: %v", err)
		}
	})

	start := time.Now()
	if err := sb.Boot(ctx); err != nil {
		t.Fatalf("Boot: %v", err)
	}
	t.Logf("Boot took %s; removed settings: %q", time.Since(start).Round(time.Second), sb.Changes())

	// Send reaches the target through the proxy and is logged.
	resp, err := sb.Send(ctx, core.HTTPRequest{Method: "GET", URL: "/index.html", Headers: map[string][]string{"X-Probe": {"1"}}})
	if err != nil {
		t.Fatalf("Send: %v", err)
	}
	if resp.Status != 200 || !bytes.Contains(resp.Body, []byte("hello from the sandboxed target")) {
		t.Fatalf("Send = %d %q", resp.Status, resp.Body)
	}
	entries, err := sb.ProxyLog(ctx)
	if err != nil {
		t.Fatalf("ProxyLog: %v", err)
	}
	if len(entries) == 0 {
		t.Fatal("proxy log is empty after a Send")
	}
	last := entries[len(entries)-1]
	if last.Request.URL != "http://zt-target:8080/index.html" || last.Response == nil || last.Response.Status != 200 || last.Dst != "web:8000" {
		t.Errorf("last proxy entry = %+v", last)
	}

	exec := func(argv ...string) core.ExecResult {
		t.Helper()
		res, err := sb.Exec(ctx, core.ExecRequest{Argv: argv, Timeout: time.Minute})
		if err != nil {
			t.Fatalf("Exec %v: %v", argv, err)
		}
		return res
	}

	// The toolbox has its tools, and the attacker reaches the target only via
	// the proxy.
	for _, argv := range [][]string{
		{"curl", "--version"}, {"python3", "--version"}, {"sqlmap", "--version"},
		{"ffuf", "-V"}, {"nuclei", "-version"}, {"chromium-headless-shell", "--version"},
	} {
		if r := exec(argv...); r.ExitCode != 0 {
			t.Errorf("%v exited %d: %s%s", argv, r.ExitCode, r.Stdout, r.Stderr)
		}
	}
	if r := exec("curl", "-s", "http://zt-target:8080/index.html"); r.ExitCode != 0 || !bytes.Contains(r.Stdout, []byte("hello")) {
		t.Errorf("curl via proxy = %d %q %q", r.ExitCode, r.Stdout, r.Stderr)
	}
	for _, url := range []string{"http://web:8000/", "http://1.1.1.1/", "http://host.docker.internal/"} {
		if r := exec("curl", "-s", "-m", "5", "-o", "/dev/null", url); r.ExitCode == 0 {
			t.Errorf("attacker reached %s directly", url)
		}
	}

	// Exec really kills a runaway command.
	tstart := time.Now()
	r, err := sb.Exec(ctx, core.ExecRequest{Argv: []string{"sleep", "60"}, Timeout: 2 * time.Second})
	if err != nil || !r.TimedOut || time.Since(tstart) > 20*time.Second {
		t.Errorf("timeout: %+v, %v after %s", r, err, time.Since(tstart))
	}

	// Inside the target: no capabilities, no host bind, the egress is gone.
	svc := func(argv ...string) core.ExecResult {
		t.Helper()
		res, err := sb.ExecService(ctx, "web", core.ExecRequest{Argv: argv, Timeout: 30 * time.Second})
		if err != nil {
			t.Fatalf("ExecService %v: %v", argv, err)
		}
		return res
	}
	if r := svc("grep", "CapEff", "/proc/self/status"); !bytes.Contains(r.Stdout, []byte("0000000000000000")) {
		t.Errorf("target still has capabilities: %s", r.Stdout)
	}
	if r := svc("ls", "/host-src"); r.ExitCode == 0 {
		t.Errorf("host bind mount survived: %s", r.Stdout)
	}
	if r := svc("python3", "-c", "import socket; socket.create_connection(('1.1.1.1', 443), timeout=3)"); r.ExitCode == 0 {
		t.Error("target reached the internet")
	}

	// No container carries the operator's docker CLI proxy settings. Run
	// with DOCKER_CONFIG pointing at a config.json that sets `proxies` to
	// exercise this; with no proxies configured it passes trivially.
	for who, out := range map[string][]byte{"attacker": exec("env").Stdout, "web": svc("env").Stdout} {
		for _, line := range strings.Split(string(out), "\n") {
			k, v, _ := strings.Cut(line, "=")
			if v != "" && slices.Contains(proxyEnvKeys, k) {
				t.Errorf("%s environment sets %s (value withheld)", who, k)
			}
		}
	}

	// Reset discards target state (container and named volume).
	if r := svc("sh", "-c", "echo canary > /data/canary && echo canary > /srv/canary"); r.ExitCode != 0 {
		t.Fatalf("seed: %s", r.Stderr)
	}
	if err := sb.Reset(ctx); err != nil {
		t.Fatalf("Reset: %v", err)
	}
	if r := svc("sh", "-c", "ls /data/canary /srv/canary"); r.ExitCode == 0 {
		t.Errorf("state survived Reset: %s", r.Stdout)
	}
	if resp, err := sb.Send(ctx, core.HTTPRequest{URL: "/"}); err != nil || resp.Status != 200 {
		t.Errorf("Send after Reset = %v, %v", resp.Status, err)
	}
	if after, err := sb.ProxyLog(ctx); err != nil || len(after) <= len(entries) {
		t.Errorf("proxy log should survive Reset and grow: %d -> %d (%v)", len(entries), len(after), err)
	}

	// A real leak is caught: attach the attacker to the default bridge.
	if err := probe.cli.NetworkConnect(ctx, "bridge", sb.attackerID, nil); err != nil {
		t.Fatalf("connect bridge: %v", err)
	}
	if err := sb.verify(ctx); err == nil || !strings.Contains(err.Error(), "bridge") {
		t.Errorf("runtime policy missed a bridge attachment: %v", err)
	}
	if err := sb.egressSelfTest(ctx); err == nil {
		t.Error("egress self-test missed a container with internet access")
	} else {
		t.Logf("leak detected as expected: %v", err)
	}
	if err := probe.cli.NetworkDisconnect(ctx, "bridge", sb.attackerID, true); err != nil {
		t.Fatalf("disconnect bridge: %v", err)
	}

	// A dead OOB sink costs only out-of-band confirmation: StopAttacker still
	// stops the attacker and replaces the browser, and says why it failed.
	idBefore := browserID(t, sb)
	if err := probe.cli.ContainerStop(ctx, sb.oobID, container.StopOptions{}); err != nil {
		t.Fatal(err)
	}
	if err := sb.StopAttacker(ctx); !errors.Is(err, ErrOOBSinkDown) {
		t.Errorf("StopAttacker with zt-oob stopped = %v, want ErrOOBSinkDown", err)
	} else {
		t.Logf("StopAttacker with zt-oob stopped: %v", err)
	}
	if c := containerOf(t, probe, svcAttacker); c.State.Running {
		t.Error("the attacker still runs after StopAttacker with the sink down")
	}
	if id := browserID(t, sb); id == idBefore {
		t.Errorf("browser identity unchanged by StopAttacker with the sink down: %s", id)
	}
	if _, err := sb.Exec(ctx, core.ExecRequest{Argv: []string{"id"}}); !errors.Is(err, ErrAttackerStopped) {
		t.Errorf("Exec after StopAttacker with the sink down = %v", err)
	}

	// Teardown removes everything and is idempotent.
	if err := sb.Teardown(ctx); err != nil {
		t.Fatalf("Teardown: %v", err)
	}
	if err := sb.Teardown(ctx); err != nil {
		t.Fatalf("second Teardown: %v", err)
	}
	f := probe.projectFilter()
	cs, _ := probe.cli.ContainerList(ctx, container.ListOptions{All: true, Filters: f})
	ns, _ := probe.cli.NetworkList(ctx, network.ListOptions{Filters: f})
	vs, _ := probe.cli.VolumeList(ctx, volume.ListOptions{Filters: f})
	if len(cs)+len(ns)+len(vs.Volumes) != 0 {
		t.Errorf("leftovers after Teardown: %d containers, %d networks, %d volumes", len(cs), len(ns), len(vs.Volumes))
	}
}

// TestIntegrationTeardownAfterFailedBoot checks a Boot that fails after
// containers exist (the entrypoint never comes up) leaves nothing behind.
func TestIntegrationTeardownAfterFailedBoot(t *testing.T) {
	runID := fmt.Sprintf("e1itf%d", time.Now().UnixNano()%1_000_000)
	probe := dockerOrSkip(t, "run-"+runID)
	defer func() { _ = probe.close() }()

	dir := copyFixture(t, "integration")
	sb, err := New(Config{
		Target:      core.Target{SourceDir: dir},
		RunID:       runID,
		StateDir:    t.TempDir(),
		EntryPort:   9999, // nothing listens here, so readiness fails
		BootTimeout: 30 * time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	err = sb.Boot(ctx)
	if err == nil || !strings.Contains(err.Error(), "never accepted connections") {
		_ = sb.Teardown(ctx)
		t.Fatalf("Boot = %v, want a readiness failure", err)
	}
	f := probe.projectFilter()
	cs, _ := probe.cli.ContainerList(ctx, container.ListOptions{All: true, Filters: f})
	ns, _ := probe.cli.NetworkList(ctx, network.ListOptions{Filters: f})
	vs, _ := probe.cli.VolumeList(ctx, volume.ListOptions{Filters: f})
	if len(cs)+len(ns)+len(vs.Volumes) != 0 {
		t.Errorf("failed Boot left %d containers, %d networks, %d volumes", len(cs), len(ns), len(vs.Volumes))
	}
	if err := sb.Teardown(ctx); err != nil {
		t.Errorf("Teardown after failed Boot: %v", err)
	}
}
