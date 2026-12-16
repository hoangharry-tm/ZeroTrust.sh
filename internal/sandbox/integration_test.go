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
	"strconv"
	"strings"
	"sync"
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

// TestIntegrationOptInServiceIsolation is the red-team check for the
// per-service capability opt-in: it boots a target whose entry service opts
// into the full set the measured corpus's mysql:5.7 uses (CAP_SETGID,
// CAP_SETUID, CAP_CHOWN, CAP_DAC_OVERRIDE, CAP_FOWNER) and a relaxed
// no-new-privileges, then proves from inside that running container that
// granting those caps opened no escape. The opted-in service holds EXACTLY the
// five allowlisted caps and nothing dangerous, its no-new-privileges really is
// relaxed, and it STILL has no internet (IPv4), no public DNS, no host bind and
// no route to the host — exactly the isolation a non-opted-in service has.
func TestIntegrationOptInServiceIsolation(t *testing.T) {
	runID := fmt.Sprintf("e1opt%d", time.Now().UnixNano()%1_000_000)
	probe := dockerOrSkip(t, "run-"+runID)
	defer func() { _ = probe.close() }()

	sb, err := New(Config{
		Target:      core.Target{SourceDir: copyFixture(t, "integration")},
		RunID:       runID,
		StateDir:    t.TempDir(),
		AddCaps:     map[string][]string{"web": {"CAP_SETGID", "CAP_SETUID", "CAP_CHOWN", "CAP_DAC_OVERRIDE", "CAP_FOWNER"}},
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

	if err := sb.Boot(ctx); err != nil {
		t.Fatalf("Boot with an opted-in service failed: %v", err)
	}
	// The opt-in is recorded for the run report.
	if grants := sb.CapGrants(); len(grants) != 1 || !strings.Contains(grants[0], "service web:") {
		t.Errorf("CapGrants() = %q, want one entry naming service web", grants)
	}

	svc := func(argv ...string) core.ExecResult {
		t.Helper()
		res, err := sb.ExecService(ctx, "web", core.ExecRequest{Argv: argv, Timeout: 30 * time.Second})
		if err != nil {
			t.Fatalf("ExecService %v: %v", argv, err)
		}
		return res
	}

	// The granted caps really are present, and ONLY them: the bounding set
	// equals exactly CHOWN|DAC_OVERRIDE|FOWNER|SETGID|SETUID, so nothing
	// dangerous (NET_ADMIN, NET_RAW, SYS_ADMIN, ...) leaked in.
	const grantMask = uint64(1<<0 | 1<<1 | 1<<3 | 1<<6 | 1<<7) // CHOWN=0, DAC_OVERRIDE=1, FOWNER=3, SETGID=6, SETUID=7
	status := svc("cat", "/proc/self/status").Stdout
	capBnd, ok := procStatusHex(status, "CapBnd")
	if !ok {
		t.Fatalf("no CapBnd in /proc/self/status:\n%s", status)
	}
	if capBnd != grantMask {
		t.Errorf("opted-in web CapBnd = %#016x, want exactly %#016x (only CHOWN|DAC_OVERRIDE|FOWNER|SETGID|SETUID)", capBnd, grantMask)
	}
	if capEff, ok := procStatusHex(status, "CapEff"); !ok || capEff&^grantMask != 0 {
		t.Errorf("opted-in web CapEff = %#016x (ok=%v), want no bits outside the grant", capEff, ok)
	}
	// no-new-privileges is relaxed for this opted-in service.
	if nnp, ok := procStatusHex(status, "NoNewPrivs"); !ok || nnp != 0 {
		t.Errorf("opted-in web NoNewPrivs = %d (ok=%v), want 0 (relaxed)", nnp, ok)
	}
	// ...but the default seccomp filter is still enforced: relaxing
	// no-new-privileges did NOT turn it into seccomp=unconfined. The Seccomp
	// field is 0 (disabled), 1 (strict) or 2 (filter); any non-zero mode means
	// a filter is loaded, so a load-bearing safety claim still holds.
	if sec, ok := procStatusHex(status, "Seccomp"); !ok || sec == 0 {
		t.Errorf("opted-in web Seccomp = %d (ok=%v), want a non-zero filter mode (default seccomp still active)", sec, ok)
	}

	// ...and the isolation is unchanged: no host bind, no internet, no DNS.
	if r := svc("ls", "/host-src"); r.ExitCode == 0 {
		t.Errorf("host bind mount survived on the opted-in service: %s", r.Stdout)
	}
	if r := svc("python", "-c", "import socket; socket.create_connection(('1.1.1.1', 443), timeout=3)"); r.ExitCode == 0 {
		t.Error("opted-in service reached the internet (1.1.1.1:443)")
	}
	if r := svc("python", "-c", "import socket; socket.getaddrinfo('one.one.one.one', 443)"); r.ExitCode == 0 {
		t.Error("opted-in service resolved public DNS")
	}
	// No route to the host: every network gateway address is unreachable.
	gws, err := sb.gateways(ctx)
	if err != nil {
		t.Fatalf("gateways: %v", err)
	}
	for _, gw := range gws {
		script := fmt.Sprintf("import socket,sys\nfor p in (22,80,443,2375):\n try:\n  socket.create_connection((%q,p),timeout=3); sys.exit(7)\n except OSError: pass", gw)
		if r := svc("python", "-c", script); r.ExitCode == 7 {
			t.Errorf("opted-in service reached the host gateway %s", gw)
		}
	}
}

// procStatusHex reads a numeric field (e.g. CapBnd, NoNewPrivs, Seccomp) from
// /proc/self/status output as an unsigned value. Capability masks are hex;
// NoNewPrivs (0/1) and Seccomp (0/1/2) are small decimals, which also parse as
// hex.
func procStatusHex(status []byte, field string) (uint64, bool) {
	for _, line := range strings.Split(string(status), "\n") {
		name, val, ok := strings.Cut(line, ":")
		if !ok || name != field {
			continue
		}
		v, err := strconv.ParseUint(strings.TrimSpace(val), 16, 64)
		return v, err == nil
	}
	return 0, false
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

// TestIntegrationConcurrentRunsKeepTheirImages boots two runs of the same
// target at once, tears one down, and checks the other still has its harness
// images and can still recreate zt-oracle (Reset). Before the harness image
// tags were made per-run, the first teardown's `compose down --rmi local`
// removed the shared toolbox image from under its peer.
func TestIntegrationConcurrentRunsKeepTheirImages(t *testing.T) {
	suffix := time.Now().UnixNano() % 1_000_000
	ids := [2]string{fmt.Sprintf("e1ita%d", suffix), fmt.Sprintf("e1itb%d", suffix)}
	probe := dockerOrSkip(t, "run-"+ids[0])
	defer func() { _ = probe.close() }()

	ctx := context.Background()
	var sbs [2]*Sandbox
	for i, id := range ids {
		sb, err := New(Config{
			Target:      core.Target{SourceDir: copyFixture(t, "integration")},
			RunID:       id,
			StateDir:    t.TempDir(),
			BootTimeout: 30 * time.Minute,
		})
		if err != nil {
			t.Fatal(err)
		}
		sbs[i] = sb
		t.Cleanup(func() {
			cctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
			defer cancel()
			if err := sb.Teardown(cctx); err != nil {
				t.Errorf("cleanup teardown %s: %v", id, err)
			}
		})
	}

	var wg sync.WaitGroup
	var bootErrs [2]error
	for i := range sbs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			bootErrs[i] = sbs[i].Boot(ctx)
		}()
	}
	wg.Wait()
	for i, err := range bootErrs {
		if err != nil {
			t.Fatalf("Boot %s: %v", ids[i], err)
		}
	}

	hash, err := buildContextHash()
	if err != nil {
		t.Fatal(err)
	}
	images := func(project string) []string {
		return []string{
			harnessImageTag("zerotrust-proxy", hash, project),
			harnessImageTag("zerotrust-toolbox", hash, project),
		}
	}
	if images(sbs[0].Project())[1] == images(sbs[1].Project())[1] {
		t.Fatal("two concurrent runs share a toolbox image tag")
	}
	for i := range sbs {
		for _, ref := range images(sbs[i].Project()) {
			if _, err := probe.cli.ImageInspect(ctx, ref); err != nil {
				t.Fatalf("image %s missing after boot: %v", ref, err)
			}
		}
	}

	if err := sbs[0].Teardown(ctx); err != nil {
		t.Fatalf("Teardown %s: %v", ids[0], err)
	}
	for _, ref := range images(sbs[0].Project()) {
		if _, err := probe.cli.ImageInspect(ctx, ref); err == nil {
			t.Errorf("image %s survived its own run's teardown", ref)
		}
	}
	// The peer still has its images, and the operation that needs the toolbox
	// image by tag (recreating zt-oracle) still works.
	for _, ref := range images(sbs[1].Project()) {
		if _, err := probe.cli.ImageInspect(ctx, ref); err != nil {
			t.Errorf("peer image %s was removed by the other run's teardown: %v", ref, err)
		}
	}
	if err := sbs[1].Reset(ctx); err != nil {
		t.Errorf("peer Reset after the other run's teardown: %v", err)
	}
	if err := sbs[1].Teardown(ctx); err != nil {
		t.Fatalf("Teardown %s: %v", ids[1], err)
	}
	for _, ref := range images(sbs[1].Project()) {
		if _, err := probe.cli.ImageInspect(ctx, ref); err == nil {
			t.Errorf("image %s survived its own run's teardown", ref)
		}
	}
}
