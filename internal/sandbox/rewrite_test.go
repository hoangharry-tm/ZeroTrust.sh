package sandbox

import (
	"context"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/compose-spec/compose-go/v2/types"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/core"
)

const testProject = "run-test"

func testHarness() harnessSpec {
	return harnessSpec{
		BuildDir:       "/zt-build",
		ProxyImage:     "zerotrust-proxy:test",
		ToolboxImage:   "zerotrust-toolbox:test",
		ProxyLimits:    proxyLimits,
		AttackerLimits: defaultAttackerLimits,
		OracleLimits:   oracleLimits,
	}
}

// copyFixture copies testdata/<name> into a fresh temp dir so tests can add
// files (a .env, symlinks) without touching the tree.
func copyFixture(t *testing.T, name string) string {
	t.Helper()
	src := filepath.Join("testdata", name)
	dst := filepath.Join(t.TempDir(), name)
	err := filepath.WalkDir(src, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(src, path)
		out := filepath.Join(dst, rel)
		if d.IsDir() {
			return os.MkdirAll(out, 0o755)
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		return os.WriteFile(out, b, 0o644)
	})
	if err != nil {
		t.Fatal(err)
	}
	return dst
}

// shortTempDir is a temp dir whose path is short enough to hold a unix
// socket: macOS caps socket paths at 104 bytes, which t.TempDir() can exceed.
func shortTempDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "zt")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

// listenUnix creates a unix socket at path (local IPC, no network).
func listenUnix(t *testing.T, path string) {
	t.Helper()
	l, err := (&net.ListenConfig{}).Listen(t.Context(), "unix", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
}

func symlink(t *testing.T, target, link string) {
	t.Helper()
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
}

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func loadAndRewrite(t *testing.T, dir string, mut func(*rewriteOptions)) (*rewriteResult, error) {
	t.Helper()
	target, err := core.Target{SourceDir: dir}.Resolve()
	if err != nil {
		t.Fatal(err)
	}
	roots := []string{target.SourceDir, filepath.Dir(target.ComposeFile)}
	p, err := loadProject(context.Background(), target, testProject, roots)
	if err != nil {
		return nil, err
	}
	opts := rewriteOptions{
		ProjectName: testProject,
		Roots:       roots,
		Limits:      defaultTargetLimits,
		SecretsDir:  filepath.Join(t.TempDir(), "secrets"),
		Harness:     testHarness(),
	}
	if mut != nil {
		mut(&opts)
	}
	return rewrite(p, opts)
}

func mustRewrite(t *testing.T, dir string, mut func(*rewriteOptions)) *rewriteResult {
	t.Helper()
	rw, err := loadAndRewrite(t, dir, mut)
	if err != nil {
		t.Fatalf("rewrite: %v", err)
	}
	return rw
}

// reload writes the rewritten project and loads it back the way docker compose
// will: through compose-go with normalisation, and with no environment at all.
// Properties asserted on the reloaded model are properties of the file compose
// actually runs, not just of our in-memory struct.
func reload(t *testing.T, rw *rewriteResult) (*types.Project, string) {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "compose.yaml")
	if err := writeProject(path, rw.Project); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	p, err := loadProject(context.Background(), core.Target{SourceDir: dir, ComposeFile: path}, testProject, []string{dir})
	if err != nil {
		t.Fatalf("rewritten compose file does not load: %v\n%s", err, raw)
	}
	return p, string(raw)
}

// assertHardened checks the sandbox invariants on a (reloaded) project.
func assertHardened(t *testing.T, p *types.Project, addCaps []string) {
	t.Helper()
	if got := sortedKeys(p.Networks); !slices.Equal(got, []string{netAttack, netOracle, netTarget}) {
		t.Errorf("project networks = %v, want only attack, oracle and target", got)
	}
	for _, key := range sandboxNetworks {
		n, ok := p.Networks[key]
		if !ok || !n.Internal || bool(n.External) || n.Driver != "" || len(n.DriverOpts) != 1 || n.DriverOpts[inhibitIPv4] != "true" {
			t.Errorf("network %s = %+v, want an internal network with no host address on the bridge", key, n)
		}
		if n.EnableIPv6 == nil || *n.EnableIPv6 {
			t.Errorf("network %s does not pin IPv6 off", key)
		}
	}
	for name, v := range p.Volumes {
		if v.Driver != "" || len(v.DriverOpts) > 0 || bool(v.External) {
			t.Errorf("volume %s = %+v, want a plain project-local volume", name, v)
		}
		if v.Name != testProject+"_"+name {
			t.Errorf("volume %s named %q, want project-scoped", name, v.Name)
		}
	}
	for name, svc := range p.Services {
		where := "service " + name
		if len(svc.Ports) > 0 {
			t.Errorf("%s still publishes ports %v", where, svc.Ports)
		}
		if svc.ContainerName != "" || len(svc.ExternalLinks) > 0 || svc.Provider != nil {
			t.Errorf("%s keeps container_name/external_links/provider", where)
		}
		for _, h := range append(slices.Clone(svc.PostStart), svc.PreStop...) {
			if h.Privileged {
				t.Errorf("%s has a privileged hook", where)
			}
		}
		if b := svc.Build; b != nil {
			if b.Network == "host" || b.Privileged || len(b.SSH) > 0 || len(b.Entitlements) > 0 || len(b.CacheTo) > 0 || len(b.Tags) > 0 {
				t.Errorf("%s build keeps a dangerous option: %+v", where, b)
			}
		}
		if d := svc.Deploy; d != nil {
			if l := d.Resources.Limits; l != nil && (int64(l.MemoryBytes) != int64(svc.MemLimit) || l.Pids != svc.PidsLimit) {
				t.Errorf("%s deploy limits %v/%d differ from mem_limit/pids_limit %v/%d", where, l.MemoryBytes, l.Pids, svc.MemLimit, svc.PidsLimit)
			}
			if r := d.Resources.Reservations; r != nil && len(r.Devices) > 0 {
				t.Errorf("%s reserves devices", where)
			}
		}
		caps := addCaps
		lim := defaultTargetLimits
		wantNets := []string{netTarget}
		switch name {
		case svcProxy:
			caps, lim, wantNets = nil, proxyLimits, []string{netAttack, netOracle, netTarget}
		case svcAttacker:
			caps, lim, wantNets = nil, defaultAttackerLimits, []string{netAttack}
		case svcOOB:
			caps, lim, wantNets = nil, proxyLimits, []string{netTarget}
		case svcOracle:
			caps, lim, wantNets = nil, oracleLimits, []string{netOracle}
		}
		if svc.NetworkMode == "none" || strings.HasPrefix(svc.NetworkMode, "service:") {
			wantNets = nil
		}
		assertContainerHardened(t, where, svc.ContainerSpec, caps, lim, wantNets)
	}
}

func assertContainerHardened(t *testing.T, where string, c types.ContainerSpec, addCaps []string, lim Limits, wantNets []string) {
	t.Helper()
	if c.Privileged || c.UseAPISocket {
		t.Errorf("%s: privileged=%v use_api_socket=%v", where, c.Privileged, c.UseAPISocket)
	}
	if !slices.Equal(c.CapDrop, []string{"ALL"}) {
		t.Errorf("%s: cap_drop = %v, want [ALL]", where, c.CapDrop)
	}
	for _, cp := range c.CapAdd {
		if !slices.Contains(addCaps, cp) {
			t.Errorf("%s: cap_add %s not allowed", where, cp)
		}
	}
	if !slices.Equal(c.SecurityOpt, []string{"no-new-privileges:true"}) {
		t.Errorf("%s: security_opt = %v", where, c.SecurityOpt)
	}
	mode := c.NetworkMode
	if mode != "" && mode != "none" && !strings.HasPrefix(mode, "service:") {
		t.Errorf("%s: network_mode %q", where, mode)
	}
	for field, v := range map[string]string{"pid": c.Pid, "ipc": c.Ipc, "uts": c.Uts, "userns_mode": c.UserNSMode, "cgroup": c.Cgroup} {
		if v == "host" || strings.HasPrefix(v, "container:") {
			t.Errorf("%s: %s %q", where, field, v)
		}
	}
	if c.CgroupParent != "" || len(c.Devices) > 0 || len(c.DeviceCgroupRules) > 0 || len(c.Gpus) > 0 {
		t.Errorf("%s: keeps cgroup_parent or device access", where)
	}
	for _, v := range c.Volumes {
		if v.Type != types.VolumeTypeVolume && v.Type != types.VolumeTypeTmpfs && v.Type != types.VolumeTypeImage {
			t.Errorf("%s: keeps %s mount %s", where, v.Type, v.Source)
		}
	}
	for _, f := range c.VolumesFrom {
		if strings.HasPrefix(f, "container:") {
			t.Errorf("%s: volumes_from %s", where, f)
		}
	}
	if c.Logging != nil || c.LogDriver != "" {
		t.Errorf("%s: keeps a logging driver", where)
	}
	for host, ips := range c.ExtraHosts {
		if slices.Contains(ips, "host-gateway") {
			t.Errorf("%s: extra_hosts %s:host-gateway", where, host)
		}
	}
	if c.OomKillDisable || c.OomScoreAdj < 0 {
		t.Errorf("%s: oom settings kept", where)
	}
	if c.MemLimit <= 0 || int64(c.MemLimit) > lim.MemoryBytes || c.MemSwapLimit != c.MemLimit {
		t.Errorf("%s: mem_limit %d / memswap %d, want 0 < limit <= %d and equal", where, c.MemLimit, c.MemSwapLimit, lim.MemoryBytes)
	}
	if c.PidsLimit <= 0 || c.PidsLimit > lim.Pids {
		t.Errorf("%s: pids_limit %d, want 0 < limit <= %d", where, c.PidsLimit, lim.Pids)
	}
	for k, v := range c.Environment {
		if v == nil {
			t.Errorf("%s: environment %s has no value (would come from the host)", where, k)
		}
	}
	for _, k := range proxyEnvKeys {
		if _, ok := c.Environment[k]; !ok {
			t.Errorf("%s: proxy variable %s not pinned (the docker CLI would inject the operator's)", where, k)
		}
	}
	if len(c.EnvFiles) > 0 || len(c.LabelFiles) > 0 {
		t.Errorf("%s: env_file/label_file still referenced", where)
	}
	if got := sortedKeys(c.Networks); !slices.Equal(got, wantNets) && (len(got) != 0 || len(wantNets) != 0) {
		t.Errorf("%s: networks %v, want %v", where, got, wantNets)
	}
}

func TestRewriteDangerousFixture(t *testing.T) {
	t.Setenv("FROM_HOST", "host-secret-value")
	dir := copyFixture(t, "dangerous")
	rw := mustRewrite(t, dir, nil)

	if rw.Entry != (entrypoint{Service: "web", Host: "web", Port: 3000}) {
		t.Errorf("entry = %+v", rw.Entry)
	}
	if want := []string{"breakout", "sidecar", "web", "worker"}; !slices.Equal(rw.TargetServices, want) {
		t.Errorf("target services = %v, want %v", rw.TargetServices, want)
	}

	// Every dangerous setting in the fixture must appear in the change record,
	// so the operator can see why their app behaves differently.
	changes := strings.Join(rw.Changes, "\n")
	for _, want := range []string{
		"service web: removed use_api_socket",
		"service web: removed privileged",
		"service web: removed cap_add [SYS_ADMIN NET_ADMIN]",
		"service web: replaced security_opt",
		`service web: removed pid "host"`,
		`service web: removed ipc "host"`,
		`service web: removed uts "host"`,
		`service web: removed userns_mode "host"`,
		`service web: removed cgroup "host"`,
		"service web: removed cgroup_parent",
		"service web: removed device access",
		"service web: removed bind mount / -> /host",
		"service web: removed bind mount /var/run -> /var/run",
		"/src -> /app/src",
		`service web: removed volumes_from "container:someone-else"`,
		"service web: removed logging driver configuration",
		"service web: removed extra_hosts entry host.docker.internal:host-gateway",
		"service web: removed oom_kill_disable",
		"service web: removed negative oom_score_adj -1000",
		"service web: removed external_links",
		`service web: removed container_name "fixed-web"`,
		"service web: removed 2 published port(s)",
		"service web: removed unset environment variable FROM_HOST",
		`service web: removed reserved alias "zt-target"`,
		"service web post_start: removed privileged",
		"service web build: removed network: host",
		"service web build: removed privileged",
		"service web build: removed entitlements",
		"service web build: removed ssh",
		"service web build: removed cache_from/cache_to",
		"service web build: removed extra image tags [golang:1.26-alpine]",
		"service web build: removed extra_hosts entry host.docker.internal:host-gateway",
		`service web: built image renamed from "debian:trixie-slim"`,
		`service worker: removed network_mode "host"`,
		"service worker: removed deploy device reservations",
		`service breakout: removed network_mode "container:host-agent"`,
		`service breakout: removed ipc "container:host-agent"`,
		"volume data: removed driver_opts",
		"volume shared: made project-local (was external)",
		`volume shared: removed global name "someone-elses-volume"`,
	} {
		if !strings.Contains(changes, want) {
			t.Errorf("change record is missing %q", want)
		}
	}

	p, raw := reload(t, rw)
	assertHardened(t, p, nil)

	if p.Name != testProject {
		t.Errorf("project name %q, want %q (the file's own name must not win)", p.Name, testProject)
	}
	if strings.Contains(raw, "host-secret-value") {
		t.Error("a host environment value leaked into the rewritten compose file")
	}

	web := p.Services["web"]
	if web.Image != "" {
		t.Errorf("built web image keeps name %q", web.Image)
	}
	if got := p.Services["worker"].Image; got != testProject+"-web" {
		t.Errorf("worker image = %q, want it pointed at web's project-scoped build", got)
	}
	if web.MemLimit != types.UnitBytes(defaultTargetLimits.MemoryBytes) || web.PidsLimit != defaultTargetLimits.Pids {
		t.Errorf("web limits = %d/%d, want clamped to defaults", web.MemLimit, web.PidsLimit)
	}
	if w := p.Services["worker"]; w.MemLimit != 512<<20 || w.PidsLimit != 100 {
		t.Errorf("worker limits = %d/%d, want the target's own lower 512m/100", w.MemLimit, w.PidsLimit)
	}
	if v := web.Environment["LITERAL"]; v == nil || *v != "$HOME" {
		t.Errorf("LITERAL = %v, want the literal $HOME to survive re-interpolation", v)
	}
	if _, ok := web.Environment["FROM_HOST"]; ok {
		t.Error("FROM_HOST survived")
	}
	if _, ok := web.Build.Args["FROM_HOST"]; ok {
		t.Error("build arg FROM_HOST survived")
	}
	if a := web.Networks[netTarget].Aliases; !slices.Equal(a, []string{"web.local"}) {
		t.Errorf("web aliases = %v, want [web.local]", a)
	}
	var kept []string
	for _, v := range web.Volumes {
		kept = append(kept, v.Type+":"+v.Target)
	}
	if !slices.Equal(kept, []string{"volume:/data", "tmpfs:/tmp"}) {
		t.Errorf("web volumes = %v, want only the named volume and tmpfs", kept)
	}
	if h := web.ExtraHosts["db.local"]; !slices.Equal(h, []string{"10.0.0.5"}) {
		t.Errorf("ordinary extra_hosts entry lost: %v", web.ExtraHosts)
	}
	if s := p.Services["sidecar"]; s.NetworkMode != "service:web" || s.Pid != "service:web" {
		t.Errorf("sidecar = network_mode %q pid %q, want project-scoped modes kept", s.NetworkMode, s.Pid)
	}

	proxy := p.Services[svcProxy]
	if a := proxy.Networks[netAttack].Aliases; !slices.Equal(a, []string{proxyAlias}) {
		t.Errorf("proxy attack-side aliases = %v", a)
	}
	if !slices.Contains(proxy.Command, "http://web:3000") || proxy.PullPolicy != types.PullPolicyNever {
		t.Errorf("proxy = command %v pull_policy %q", proxy.Command, proxy.PullPolicy)
	}
	if a := p.Services[svcAttacker]; a.Init == nil || !*a.Init || a.PullPolicy != types.PullPolicyNever {
		t.Errorf("attacker init/pull_policy wrong: %+v", a)
	}
}

// TestRewriteInjectsOracleTopology checks the harness containers the oracle
// layer relies on, in the file docker compose actually runs.
func TestRewriteInjectsOracleTopology(t *testing.T) {
	dir := copyFixture(t, "benign")
	writeFile(t, filepath.Join(dir, ".env"), "")
	rw := mustRewrite(t, dir, nil)
	p, raw := reload(t, rw)
	assertHardened(t, p, nil)

	proxy := p.Services[svcProxy]
	for _, key := range []string{netAttack, netOracle} {
		if a := proxy.Networks[key].Aliases; !slices.Equal(a, []string{proxyAlias}) {
			t.Errorf("proxy aliases on %s = %v, want [%s]", key, a, proxyAlias)
		}
	}
	if a := proxy.Networks[netTarget].Aliases; len(a) != 0 {
		t.Errorf("proxy aliases on target = %v, want none", a)
	}

	oob := p.Services[svcOOB]
	if a := oob.Networks[netTarget].Aliases; !slices.Equal(a, []string{oobAlias}) {
		t.Errorf("oob aliases = %v", a)
	}
	wantCmd := []string{
		"oob", "-listen", ":8081", "-log", oobLogPath, "-control", oobControlPath,
		"-max-records", "4096", "-max-field", "1024", "-max-rotations", "1", "-max-conns", "64",
	}
	if !slices.Equal(oob.Command, wantCmd) {
		t.Errorf("oob command = %v, want %v", oob.Command, wantCmd)
	}

	oracle := p.Services[svcOracle]
	if oracle.Init == nil || !*oracle.Init {
		t.Error("zt-oracle needs init to reap Chrome's helpers")
	}
	if !slices.Equal(oracle.Command, chromeCommand()) {
		t.Errorf("zt-oracle command changed in the round trip:\n got %q\nwant %q", oracle.Command, chromeCommand())
	}
	cmd := strings.Join(oracle.Command, " ")
	for _, want := range []string{
		"chromium-headless-shell", "--headless", "--disable-gpu", "--disable-dev-shm-usage", "--no-sandbox",
		"--remote-debugging-address=127.0.0.1", "--remote-debugging-port=9222", "mktemp -d", "--user-data-dir=",
		`HOME="$d" setsid -w chromium-headless-shell`, `rm -rf -- "$d"`,
	} {
		if !strings.Contains(cmd, want) {
			t.Errorf("zt-oracle command lacks %q: %s", want, cmd)
		}
	}
	if !strings.Contains(raw, "$$(mktemp -d ") {
		t.Error("the supervisor loop's $ must be escaped in the compose file, or compose interpolates it away")
	}

	// zt-oob and zt-oracle reuse the images the proxy and attacker build.
	for svc, image := range map[string]string{svcOOB: testHarness().ProxyImage, svcOracle: testHarness().ToolboxImage} {
		c := p.Services[svc]
		if c.Image != image || c.Build != nil || c.PullPolicy != types.PullPolicyNever {
			t.Errorf("%s = image %q build %v pull_policy %q, want %q, no build, never pull", svc, c.Image, c.Build, c.PullPolicy, image)
		}
	}
}

func TestRewriteBenignFixture(t *testing.T) {
	t.Setenv("ZT_TEST_HOST_SECRET", "LEAKED-FROM-HOST")
	t.Setenv("DOTENV_ONLY", "LEAKED-FROM-HOST")
	t.Setenv("API_TOKEN", "LEAKED-FROM-HOST")
	dir := copyFixture(t, "benign")
	writeFile(t, filepath.Join(dir, ".env"), "DB_PASSWORD=pw123\nDOTENV_ONLY=from-dotenv\nAPI_TOKEN=tok-from-dotenv\n")

	rw := mustRewrite(t, dir, nil)
	if want := []string{"service web: removed 1 published port(s)"}; !slices.Equal(rw.Changes, want) {
		t.Errorf("an ordinary app should only lose its published port; changes = %q", rw.Changes)
	}
	if rw.Entry != (entrypoint{Service: "web", Host: "web", Port: 3000}) {
		t.Errorf("entry = %+v", rw.Entry)
	}

	p, raw := reload(t, rw)
	assertHardened(t, p, nil)
	if strings.Contains(raw, "LEAKED-FROM-HOST") {
		t.Fatalf("host environment leaked into the rewritten file:\n%s", raw)
	}

	web := p.Services["web"]
	for k, want := range map[string]string{
		"DATABASE_URL":  "postgres://app:pw123@db:5432/app",
		"FROM_DOTENV":   "from-dotenv",
		"HOST_LEAK":     "not-from-host",
		"PRICE":         "$5",
		"FROM_ENV_FILE": "web-env-value",
	} {
		if got := web.Environment[k]; got == nil || *got != want {
			t.Errorf("web env %s = %v, want %q", k, got, want)
		}
	}
	if a := web.Networks[netTarget].Aliases; !slices.Equal(a, []string{"api.internal"}) {
		t.Errorf("web aliases = %v, want [api.internal]", a)
	}
	if dep, ok := web.DependsOn["db"]; !ok || dep.Condition != types.ServiceConditionHealthy {
		t.Errorf("depends_on lost: %+v", web.DependsOn)
	}
	db := p.Services["db"]
	if db.HealthCheck == nil || db.Image != "postgres:16" {
		t.Errorf("db healthcheck/image lost: %+v", db)
	}
	if len(db.Volumes) != 1 || db.Volumes[0].Source != "dbdata" {
		t.Errorf("db volumes = %+v", db.Volumes)
	}
	// The environment-backed secret is pinned to its .env value in a private
	// file, never left for compose to read from the host environment.
	s := p.Secrets["api_token"]
	if s.Environment != "" || s.File == "" || string(rw.SecretFiles[s.File]) != "tok-from-dotenv" {
		t.Errorf("env-backed secret = %+v, files %q; want it pinned to the .env value", s, rw.SecretFiles)
	}
	if s := p.Secrets["db_password"]; !strings.HasSuffix(s.File, "secrets/db_password.txt") {
		t.Errorf("file secret = %+v", s)
	}
}

// TestRewriteCapOptIn covers the per-service, opt-in capability knob: a named
// target service (here the benign fixture's "db") gets back exactly the
// allowlisted caps and has no-new-privileges relaxed, while every service that
// did not opt in — and every harness container — keeps cap_drop: ALL and
// no-new-privileges. The opt-in touches nothing else: the opted-in service
// still has no published ports, no host binds, its memory/pids limits and only
// the internal target network. Input is given mixed-case, CAP_-prefixed and
// duplicated to exercise normalisation.
func TestRewriteCapOptIn(t *testing.T) {
	dir := copyFixture(t, "benign")
	writeFile(t, filepath.Join(dir, ".env"), "")
	rw := mustRewrite(t, dir, func(o *rewriteOptions) {
		o.AddCaps = map[string][]string{"db": {"CAP_SETGID", "setuid", "chown", "CHOWN"}}
	})
	p, _ := reload(t, rw)

	want := []string{"CHOWN", "SETGID", "SETUID"} // normalised, deduped, sorted

	// The opted-in service: exactly the allowlisted caps, no-new-privileges
	// relaxed, but every other protection intact.
	db := p.Services["db"]
	if !slices.Equal(db.CapDrop, []string{"ALL"}) {
		t.Errorf("db cap_drop = %v, want [ALL]", db.CapDrop)
	}
	if !slices.Equal(db.CapAdd, want) {
		t.Errorf("db cap_add = %v, want %v", db.CapAdd, want)
	}
	if len(db.SecurityOpt) != 0 {
		t.Errorf("db security_opt = %v, want empty (no-new-privileges relaxed)", db.SecurityOpt)
	}
	if len(db.Ports) != 0 {
		t.Errorf("opted-in db still publishes ports: %v", db.Ports)
	}
	if db.MemLimit <= 0 || db.MemLimit != types.UnitBytes(defaultTargetLimits.MemoryBytes) || db.PidsLimit != defaultTargetLimits.Pids {
		t.Errorf("opted-in db limits = %d/%d, want %d/%d", db.MemLimit, db.PidsLimit, defaultTargetLimits.MemoryBytes, defaultTargetLimits.Pids)
	}
	if got := sortedKeys(db.Networks); !slices.Equal(got, []string{netTarget}) {
		t.Errorf("opted-in db networks = %v, want only the internal target network", got)
	}
	for _, v := range db.Volumes {
		if v.Type == types.VolumeTypeBind {
			t.Errorf("opted-in db kept a host bind mount: %s -> %s", v.Source, v.Target)
		}
	}
	if len(db.Volumes) != 1 || db.Volumes[0].Source != "dbdata" {
		t.Errorf("opted-in db volumes = %+v, want only the named dbdata volume", db.Volumes)
	}

	// A service that did NOT opt in keeps the full default hardening.
	web := p.Services["web"]
	if len(web.CapAdd) != 0 {
		t.Errorf("non-opted-in web has cap_add %v, want none", web.CapAdd)
	}
	if !slices.Equal(web.SecurityOpt, []string{"no-new-privileges:true"}) {
		t.Errorf("non-opted-in web security_opt = %v, want no-new-privileges", web.SecurityOpt)
	}

	// The harness never opts in.
	for _, h := range []string{svcProxy, svcAttacker, svcOOB, svcOracle} {
		c := p.Services[h]
		if len(c.CapAdd) != 0 {
			t.Errorf("harness %s has cap_add %v, want none", h, c.CapAdd)
		}
		if !slices.Equal(c.SecurityOpt, []string{"no-new-privileges:true"}) {
			t.Errorf("harness %s security_opt = %v, want no-new-privileges", h, c.SecurityOpt)
		}
	}

	// The grant is recorded for the run report.
	grants := strings.Join(rw.CapGrants, "\n")
	for _, want := range []string{"service db:", "CHOWN", "SETGID", "SETUID", "relaxed no-new-privileges"} {
		if !strings.Contains(grants, want) {
			t.Errorf("cap-grant record %q is missing %q", grants, want)
		}
	}
	if len(rw.CapGrants) != 1 {
		t.Errorf("cap-grant record has %d entries, want 1: %v", len(rw.CapGrants), rw.CapGrants)
	}
}

// TestRewriteCapOptInUnknownService fails loudly when the opt-in names a
// service that is not in the compose file (a harness-spec typo must not
// silently grant nothing).
func TestRewriteCapOptInUnknownService(t *testing.T) {
	dir := copyFixture(t, "benign")
	writeFile(t, filepath.Join(dir, ".env"), "")
	_, err := loadAndRewrite(t, dir, func(o *rewriteOptions) {
		o.AddCaps = map[string][]string{"cache": {"CHOWN"}}
	})
	if err == nil || !strings.Contains(err.Error(), "not a target service or job") {
		t.Fatalf("rewrite error = %v, want it to reject the unknown service", err)
	}
}

// TestRewriteCapOptInRejectsDangerousCaps proves the allowlist refuses every
// boundary-crossing capability, even when a harness spec names it.
func TestRewriteCapOptInRejectsDangerousCaps(t *testing.T) {
	for _, cap := range []string{"NET_ADMIN", "CAP_NET_RAW", "SYS_ADMIN", "SYS_PTRACE", "SYS_MODULE", "DAC_READ_SEARCH"} {
		t.Run(cap, func(t *testing.T) {
			dir := copyFixture(t, "benign")
			writeFile(t, filepath.Join(dir, ".env"), "")
			_, err := loadAndRewrite(t, dir, func(o *rewriteOptions) {
				o.AddCaps = map[string][]string{"db": {"CHOWN", cap}}
			})
			if err == nil || !strings.Contains(err.Error(), "may not be re-added") {
				t.Fatalf("rewrite error = %v, want %q rejected", err, cap)
			}
		})
	}
}

// TestRewriteHooksAndJobs covers container specs that are not services. They
// are built in code because the YAML forms are recent additions to the spec.
func TestRewriteHooksAndJobs(t *testing.T) {
	bad := func() types.ContainerSpec {
		return types.ContainerSpec{
			Image:        "busybox",
			Privileged:   true,
			UseAPISocket: true,
			NetworkMode:  "host",
			CapAdd:       []string{"SYS_ADMIN"},
			Volumes:      []types.ServiceVolumeConfig{{Type: types.VolumeTypeBind, Source: "/", Target: "/host"}},
		}
	}
	web := types.ServiceConfig{Name: "web"}
	web.Image = "nginx"
	web.Ports = []types.ServicePortConfig{{Target: 80, Published: "8080"}}
	web.PreStart = []types.PreStartHook{{ContainerSpec: bad()}}
	web.PostStart = []types.ServiceHook{{Command: types.ShellCommand{"true"}, Environment: types.MappingWithEquals{"FROM_HOST": nil}}}
	// compose-go already drops unresolved build args on load; the rewrite
	// drops them too in case a loader change ever lets one through.
	pinned := "1"
	web.Build = &types.BuildConfig{Context: "https://example.invalid/app.git", Args: types.MappingWithEquals{"FROM_HOST": nil, "PINNED": &pinned}}
	web.Image = ""
	job := types.JobConfig{Name: "migrate", ContainerSpec: bad()}
	job.Ports = []types.ServicePortConfig{{Target: 9000}}
	p := &types.Project{
		Name:     testProject,
		Services: types.Services{"web": web},
		Jobs:     types.Jobs{"migrate": job},
	}
	rw, err := rewrite(p, rewriteOptions{ProjectName: testProject, Limits: defaultTargetLimits, Harness: testHarness()})
	if err != nil {
		t.Fatal(err)
	}
	args := rw.Project.Services["web"].Build.Args
	if _, ok := args["FROM_HOST"]; ok || args["PINNED"] == nil || *args["PINNED"] != "1" {
		t.Errorf("build args = %v, want PINNED kept and FROM_HOST dropped", args)
	}
	for _, k := range proxyEnvKeys {
		if v := args[k]; v == nil || *v != "" {
			t.Errorf("build arg %s = %v, want pinned empty (the docker CLI would pass the operator's)", k, v)
		}
	}
	hook := rw.Project.Services["web"].PreStart[0].ContainerSpec
	assertContainerHardened(t, "pre_start hook", hook, nil, defaultTargetLimits, []string{netTarget})
	j := rw.Project.Jobs["migrate"]
	assertContainerHardened(t, "job", j.ContainerSpec, nil, defaultTargetLimits, []string{netTarget})
	if len(j.Ports) > 0 {
		t.Error("job keeps published ports")
	}
	post := rw.Project.Services["web"].PostStart[0].Environment
	if _, ok := post["FROM_HOST"]; ok {
		t.Error("post_start hook keeps a valueless variable (would come from the host)")
	}
	if v := post["HTTPS_PROXY"]; v == nil || *v != "" {
		t.Errorf("post_start hook HTTPS_PROXY = %v, want pinned empty", v)
	}
}

// TestMarshalOmitsJobNames: docker compose (v5.8) refuses jobs.<name>.name,
// which compose-go writes by default.
func TestMarshalOmitsJobNames(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "compose.yaml"),
		"services:\n  web:\n    image: nginx\n    ports: [\"80:80\"]\njobs:\n  migrate:\n    image: busybox\n    command: [\"true\"]\n    triggers:\n      manual: true\n")
	rw := mustRewrite(t, dir, nil)
	b, err := marshalProject(rw.Project)
	if err != nil {
		t.Fatal(err)
	}
	// The jobs section runs from "jobs:" to the next top-level key.
	_, jobs, ok := strings.Cut(string(b), "\njobs:\n")
	if !ok || !strings.Contains(jobs, "  migrate:\n") {
		t.Fatalf("no migrate job in the marshalled file:\n%s", b)
	}
	for _, line := range strings.Split(jobs, "\n") {
		if line != "" && line[0] != ' ' {
			break
		}
		if strings.HasPrefix(line, "    name:") {
			t.Errorf("jobs section still writes %q:\n%s", line, b)
		}
	}
	if rw.Project.Jobs["migrate"].Name != "migrate" {
		t.Error("marshalling must not modify the project")
	}
	if p, _ := reload(t, rw); p.Jobs["migrate"].Name != "migrate" {
		t.Errorf("reloaded job name = %q", p.Jobs["migrate"].Name)
	}
}

func TestRewriteKeepsDeclaredProxyEnv(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "Dockerfile"), "FROM scratch\n")
	writeFile(t, filepath.Join(dir, "compose.yaml"),
		"services:\n  web:\n    build:\n      context: .\n      args:\n        https_proxy: http://squid:3128\n    ports: [\"80:80\"]\n    environment:\n      HTTP_PROXY: http://squid:3128\n  squid:\n    image: squid\n")
	rw := mustRewrite(t, dir, nil)
	web, squid := rw.Project.Services["web"].Environment, rw.Project.Services["squid"].Environment
	if v := web["HTTP_PROXY"]; v == nil || *v != "http://squid:3128" {
		t.Errorf("declared HTTP_PROXY = %v, want it kept", v)
	}
	if v := web["http_proxy"]; v == nil || *v != "" {
		t.Errorf("undeclared http_proxy = %v, want pinned empty", v)
	}
	if v := squid["HTTP_PROXY"]; v == nil || *v != "" {
		t.Errorf("other service HTTP_PROXY = %v, want pinned empty", v)
	}
	args := rw.Project.Services["web"].Build.Args
	if v := args["https_proxy"]; v == nil || *v != "http://squid:3128" {
		t.Errorf("declared build arg https_proxy = %v, want it kept", v)
	}
	if v := args["HTTPS_PROXY"]; v == nil || *v != "" {
		t.Errorf("undeclared build arg HTTPS_PROXY = %v, want pinned empty", v)
	}
	p, _ := reload(t, rw)
	if v := p.Services["zt-attacker"].Environment["https_proxy"]; v == nil || *v != "" {
		t.Errorf("attacker https_proxy = %v after reload, want pinned empty", v)
	}
	if got := declaredProxyEnv(rw.Project); len(got) != 1 || got["web"]["HTTP_PROXY"] != "http://squid:3128" {
		t.Errorf("declaredProxyEnv = %v", got)
	}
}

// TestRewriteRejectsHarnessReferences: no container may share the namespace
// or volumes of anything but the target's own services, wherever it is
// declared. compose-go checks service references at service level only, so
// the hook and job cases reach the rewrite as written.
func TestRewriteRejectsHarnessReferences(t *testing.T) {
	type field struct {
		name string
		set  func(c *types.ContainerSpec, ref string)
	}
	fields := []field{
		{"network_mode", func(c *types.ContainerSpec, ref string) { c.NetworkMode = types.ServicePrefix + ref }},
		{"pid", func(c *types.ContainerSpec, ref string) { c.Pid = types.ServicePrefix + ref }},
		{"ipc", func(c *types.ContainerSpec, ref string) { c.Ipc = types.ServicePrefix + ref }},
		{"volumes_from", func(c *types.ContainerSpec, ref string) { c.VolumesFrom = []string{ref + ":ro"} }},
	}
	project := func(position string, f field, ref string) *types.Project {
		web := types.ServiceConfig{Name: "web"}
		web.Image = "nginx"
		web.Ports = []types.ServicePortConfig{{Target: 80, Published: "8080"}}
		db := types.ServiceConfig{Name: "db"}
		db.Image = "postgres"
		p := &types.Project{Name: testProject, Services: types.Services{"web": web, "db": db}}
		switch position {
		case "service":
			f.set(&db.ContainerSpec, ref)
			p.Services["db"] = db
		case "pre_start":
			hook := types.PreStartHook{ContainerSpec: types.ContainerSpec{Image: "busybox"}}
			f.set(&hook.ContainerSpec, ref)
			web.PreStart = []types.PreStartHook{hook}
			p.Services["web"] = web
		case "job":
			job := types.JobConfig{Name: "migrate", ContainerSpec: types.ContainerSpec{Image: "busybox"}}
			f.set(&job.ContainerSpec, ref)
			p.Jobs = types.Jobs{"migrate": job}
		}
		return p
	}
	opts := rewriteOptions{ProjectName: testProject, Limits: defaultTargetLimits, Harness: testHarness()}
	for _, position := range []string{"service", "pre_start", "job"} {
		for _, f := range fields {
			for _, ref := range append(slices.Clone(harnessServices), "nope") {
				_, err := rewrite(project(position, f, ref), opts)
				if err == nil || !strings.Contains(err.Error(), "does not name one of the target's services") {
					t.Errorf("%s %s -> %s: error %v, want a refusal", position, f.name, ref, err)
				}
			}
			if _, err := rewrite(project(position, f, "web"), opts); err != nil {
				t.Errorf("%s %s -> web (a target service) refused: %v", position, f.name, err)
			}
		}
	}

	// links resolve to the injected harness under its own name.
	web := types.ServiceConfig{Name: "web", Links: []string{svcProxy + ":db"}}
	web.Image = "nginx"
	web.Ports = []types.ServicePortConfig{{Target: 80, Published: "8080"}}
	if _, err := rewrite(&types.Project{Name: testProject, Services: types.Services{"web": web}}, opts); err == nil || !strings.Contains(err.Error(), "links") {
		t.Errorf("link to the proxy: error %v, want a refusal", err)
	}
	web.Links = nil
	web.DependsOn = types.DependsOnConfig{svcProxy: {Condition: types.ServiceConditionStarted, Required: false}}
	if _, err := rewrite(&types.Project{Name: testProject, Services: types.Services{"web": web}}, opts); err == nil || !strings.Contains(err.Error(), "depends_on") {
		t.Errorf("depends_on the proxy: error %v, want a refusal", err)
	}

	// The same through the loader: compose-go accepts these in a pre_start
	// hook, so only the rewrite stands in the way.
	for _, f := range []string{`pid: "service:zt-proxy"`, `network_mode: "service:zt-proxy"`, `ipc: "service:zt-attacker"`, `volumes_from: ["zt-proxy"]`} {
		dir := t.TempDir()
		writeFile(t, filepath.Join(dir, "compose.yaml"),
			"services:\n  web:\n    image: nginx\n    ports: [\"80:80\"]\n    pre_start:\n      - image: busybox\n        "+f+"\n")
		if _, err := loadAndRewrite(t, dir, nil); err == nil || !strings.Contains(err.Error(), "does not name one of the target's services") {
			t.Errorf("pre_start %s: error %v, want a refusal", f, err)
		}
	}
}

func TestRewriteRejects(t *testing.T) {
	outside := t.TempDir()
	writeFile(t, filepath.Join(outside, "Dockerfile"), "FROM scratch\n")
	writeFile(t, filepath.Join(outside, "secret.txt"), "s3cret\n")
	writeFile(t, filepath.Join(outside, "outside.env"), "A=1\n")
	writeFile(t, filepath.Join(outside, "llm.env"), "OPENAI_API_KEY=sk-test-not-a-real-key\n")
	writeFile(t, filepath.Join(outside, "compose.yaml"), "services:\n  web:\n    image: nginx\n    ports: [\"80:80\"]\n")
	writeFile(t, filepath.Join(outside, "base.yaml"), "services:\n  base:\n    image: nginx\n    env_file: llm.env\n")

	web := func(extra string) string {
		return "services:\n  web:\n    image: nginx\n    ports: [\"80:80\"]\n" + extra
	}
	cases := []struct {
		name    string
		compose string
		setup   func(t *testing.T, dir string)
		opts    func(*rewriteOptions)
		wantErr string
	}{
		{name: "absolute build context outside", compose: "services:\n  web:\n    build: " + outside + "\n    ports: [\"80:80\"]\n", wantErr: "build: context"},
		{name: "relative build context escape", compose: "services:\n  web:\n    build: ../\n    ports: [\"80:80\"]\n", wantErr: "outside the target source tree"},
		{name: "dockerfile outside", compose: "services:\n  web:\n    build:\n      context: .\n      dockerfile: " + filepath.Join(outside, "Dockerfile") + "\n    ports: [\"80:80\"]\n", wantErr: "dockerfile"},
		{name: "additional context outside", compose: "services:\n  web:\n    build:\n      context: .\n      additional_contexts:\n        stolen: " + outside + "\n    ports: [\"80:80\"]\n", wantErr: "additional_context stolen"},
		{name: "oci-layout context outside", compose: "services:\n  web:\n    build:\n      context: .\n      additional_contexts:\n        layout: oci-layout://" + outside + "\n    ports: [\"80:80\"]\n", wantErr: "additional_context layout"},
		{
			name:    "symlinked context escapes",
			compose: "services:\n  web:\n    build: ./ctx\n    ports: [\"80:80\"]\n",
			setup: func(t *testing.T, dir string) {
				if err := os.Symlink(outside, filepath.Join(dir, "ctx")); err != nil {
					t.Fatal(err)
				}
			},
			wantErr: "outside the target source tree",
		},
		{name: "secret file outside", compose: web("    secrets: [s]\nsecrets:\n  s:\n    file: " + filepath.Join(outside, "secret.txt") + "\n"), wantErr: "secret s"},
		{name: "config file outside", compose: web("    configs: [c]\nconfigs:\n  c:\n    file: " + filepath.Join(outside, "secret.txt") + "\n"), wantErr: "config c"},
		{name: "env_file outside", compose: web("    env_file: " + filepath.Join(outside, "outside.env") + "\n"), wantErr: "env_file"},
		{name: "label_file outside", compose: web("    label_file: " + filepath.Join(outside, "outside.env") + "\n"), wantErr: "label_file"},
		{
			name:    "project .env symlinked outside",
			compose: web("    environment:\n      KEY: ${OPENAI_API_KEY}\n"),
			setup: func(t *testing.T, dir string) {
				symlink(t, filepath.Join(outside, "llm.env"), filepath.Join(dir, ".env"))
			},
			wantErr: "project .env",
		},
		{
			name:    "compose file symlinked outside",
			compose: web(""),
			setup: func(t *testing.T, dir string) {
				if err := os.Remove(filepath.Join(dir, "compose.yaml")); err != nil {
					t.Fatal(err)
				}
				symlink(t, filepath.Join(outside, "compose.yaml"), filepath.Join(dir, "compose.yaml"))
			},
			wantErr: "compose file",
		},
		{name: "include outside", compose: "include:\n  - " + filepath.Join(outside, "compose.yaml") + "\n", wantErr: "include and extends.file are not supported"},
		{
			name:    "include with outside env_file",
			compose: "include:\n  - path: ./inc.yaml\n    env_file: " + filepath.Join(outside, "llm.env") + "\n",
			setup: func(t *testing.T, dir string) {
				writeFile(t, filepath.Join(dir, "inc.yaml"), web("    environment:\n      KEY: ${OPENAI_API_KEY}\n"))
			},
			wantErr: "include and extends.file are not supported",
		},
		{name: "include project_directory outside", compose: "include:\n  - path: ./inc.yaml\n    project_directory: " + outside + "\n", wantErr: "include and extends.file are not supported"},
		{
			name:    "extends.file outside",
			compose: "services:\n  web:\n    extends:\n      file: " + filepath.Join(outside, "base.yaml") + "\n      service: base\n    ports: [\"80:80\"]\n",
			wantErr: "include and extends.file are not supported",
		},
		{
			name:    "extends.file inside the tree",
			compose: "services:\n  web:\n    extends:\n      file: ./base.yaml\n      service: base\n    ports: [\"80:80\"]\n",
			setup: func(t *testing.T, dir string) {
				writeFile(t, filepath.Join(dir, "base.yaml"), "services:\n  base:\n    image: nginx\n")
			},
			wantErr: "include and extends.file are not supported",
		},
		{
			name:    "env_file is a socket",
			compose: web("    env_file: ./app.sock\n"),
			setup:   func(t *testing.T, dir string) { listenUnix(t, filepath.Join(dir, "app.sock")) },
			wantErr: "is a socket",
		},
		{
			name:    "secret file is a socket",
			compose: web("    secrets: [s]\nsecrets:\n  s:\n    file: ./app.sock\n"),
			setup:   func(t *testing.T, dir string) { listenUnix(t, filepath.Join(dir, "app.sock")) },
			wantErr: "is a socket",
		},
		{name: "missing build context", compose: "services:\n  web:\n    build: ./nope\n    ports: [\"80:80\"]\n", wantErr: "does not exist"},
		{name: "provider service", compose: web("  model:\n    provider:\n      type: model\n      options:\n        model: ai/smollm2\n"), wantErr: "provider services run a host-side plugin"},
		{name: "top-level models", compose: web("models:\n  llm:\n    model: ai/smollm2\n"), wantErr: "top-level models run on the host's model runner"},
		{name: "reserved service name", compose: web("  zt-proxy:\n    image: busybox\n"), wantErr: `"zt-proxy" uses the reserved`},
		{name: "reserved name behind a profile", compose: web("  zt-proxy:\n    image: busybox\n    profiles: [never]\n"), wantErr: `"zt-proxy" uses the reserved`},
		{
			name:    "links and optional depends_on to a disabled harness name",
			compose: web("    links: [\"zt-proxy:db\"]\n    depends_on:\n      zt-proxy:\n        condition: service_started\n        required: false\n  zt-proxy:\n    image: busybox\n    profiles: [never]\n"),
			wantErr: `"zt-proxy" uses the reserved`,
		},
		{name: "reserved name in another case", compose: web("  ZT-oob:\n    image: busybox\n"), wantErr: `"ZT-oob" uses the reserved`},
		{name: "reserved hostname", compose: web("    hostname: zt-oob\n"), wantErr: `service web: hostname "zt-oob" uses the reserved "zt-" prefix`},
		{name: "reserved hostname in another case", compose: web("    hostname: Zt-Oob\n"), wantErr: `hostname "Zt-Oob" uses the reserved`},
		{name: "reserved domainname", compose: web("    domainname: zt-oob\n"), wantErr: `service web: domainname "zt-oob" uses the reserved "zt-" prefix`},
		{name: "reserved hostname in a job", compose: web("jobs:\n  migrate:\n    image: busybox\n    hostname: zt-oracle\n    triggers:\n      manual: true\n"), wantErr: `hostname "zt-oracle" uses the reserved`},
		{name: "reserved hostname in a pre_start hook", compose: web("    pre_start:\n      - image: busybox\n        hostname: zt-oob\n"), wantErr: `hostname "zt-oob" uses the reserved`},
		{name: "reserved link alias", compose: web("    links: [\"db:zt-oob\"]\n  db:\n    image: postgres\n"), wantErr: `links "db:zt-oob" uses the reserved`},
		{name: "reserved extra host", compose: web("    extra_hosts: [\"zt-oob=10.0.0.9\"]\n"), wantErr: `extra_hosts entry "zt-oob" uses the reserved`},
		{name: "option-like service name", compose: web("  --remove-orphans:\n    image: busybox\n"), wantErr: `service name "--remove-orphans" must start with a letter or digit`},
		{name: "ambiguous entrypoint", compose: web("  db:\n    image: postgres\n    ports: [\"5432:5432\"]\n"), wantErr: "services db, web all publish ports"},
		{name: "no entrypoint", compose: "services:\n  web:\n    image: nginx\n", wantErr: "no service publishes a port"},
		{name: "unknown entry service", compose: web(""), opts: func(o *rewriteOptions) { o.EntryService = "api" }, wantErr: `entry service "api"`},
		{name: "entry without network", compose: "services:\n  web:\n    image: nginx\n    network_mode: none\n    ports: [\"80:80\"]\n", wantErr: "network_mode: none"},
		{name: "unsafe capability", compose: web(""), opts: func(o *rewriteOptions) { o.AddCaps = map[string][]string{"web": {"SYS_ADMIN"}} }, wantErr: "may not be re-added"},
		// An environment-backed secret's name is joined onto the secrets
		// directory; every secret and config name must be one safe path
		// element.
		{name: "secret named ..", compose: web(namedSecret("secrets", "..", "environment: TOKEN")), wantErr: `secret or config name ".."`},
		{name: "secret named .", compose: web(namedSecret("secrets", ".", "environment: TOKEN")), wantErr: `secret or config name "."`},
		// compose-go's schema refuses this one already; TestRewriteRejectsUnsafeSecretNames
		// checks the rewrite refuses it on its own.
		{name: "secret name with a slash", compose: web(namedSecret("secrets", "x/../../y", "environment: TOKEN")), wantErr: "'x/../../y' not allowed"},
		{name: "hidden file secret name", compose: web(namedSecret("secrets", ".env", "file: ./Dockerfile")), wantErr: `secret or config name ".env"`},
		{name: "config named ..", compose: web(namedSecret("configs", "..", "environment: TOKEN")), wantErr: `secret or config name ".."`},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			dir := shortTempDir(t)
			writeFile(t, filepath.Join(dir, "compose.yaml"), c.compose)
			writeFile(t, filepath.Join(dir, "Dockerfile"), "FROM scratch\n")
			if c.setup != nil {
				c.setup(t, dir)
			}
			_, err := loadAndRewrite(t, dir, c.opts)
			if err == nil {
				t.Fatalf("want an error containing %q, got none", c.wantErr)
			}
			if !strings.Contains(err.Error(), c.wantErr) {
				t.Fatalf("error %q does not contain %q", err, c.wantErr)
			}
		})
	}
}

// namedSecret renders the web service's reference to a top-level secret or
// config called name (kind "secrets" or "configs"), followed by its
// definition.
func namedSecret(kind, name, def string) string {
	q := strconv.Quote(name)
	return "    " + kind + ": [" + q + "]\n" + kind + ":\n  " + q + ":\n    " + def + "\n"
}

// TestRewriteRejectsUnsafeSecretNames builds the project in code, past the
// loader's schema, so the rewrite's own check is what is tested.
func TestRewriteRejectsUnsafeSecretNames(t *testing.T) {
	for _, name := range []string{".", "..", "x/../../y", "/abs", `a\b`, "", ".hidden", "-opt"} {
		for _, kind := range []string{"secret", "config"} {
			web := types.ServiceConfig{Name: "web"}
			web.Image = "nginx"
			web.Ports = []types.ServicePortConfig{{Target: 80, Published: "8080"}}
			p := &types.Project{Name: testProject, Services: types.Services{"web": web}, Environment: types.Mapping{"TOKEN": "x"}}
			if kind == "secret" {
				p.Secrets = types.Secrets{name: {Environment: "TOKEN"}}
			} else {
				p.Configs = types.Configs{name: {Environment: "TOKEN"}}
			}
			secrets := t.TempDir()
			rw, err := rewrite(p, rewriteOptions{ProjectName: testProject, Limits: defaultTargetLimits, SecretsDir: secrets, Harness: testHarness()})
			if err == nil || !strings.Contains(err.Error(), "secret or config name") {
				t.Errorf("%s %q: error %v, want a refusal", kind, name, err)
			}
			if rw != nil {
				t.Errorf("%s %q: secret files %v planned outside a refusal", kind, name, rw.SecretFiles)
			}
		}
	}
}

func TestRewriteAcceptsOrdinarySecretNames(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "compose.yaml"), "services:\n  web:\n    image: nginx\n    ports: [\"80:80\"]\n"+
		namedSecret("secrets", "db.password_v-2", "environment: TOKEN"))
	writeFile(t, filepath.Join(dir, ".env"), "TOKEN=x\n")
	mustRewrite(t, dir, nil)
}

func TestDetectEntryExplicit(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "compose.yaml"), `services:
  api:
    image: python:3
    expose: ["8000/tcp"]
  db:
    image: postgres
    ports: ["5432:5432"]
  front:
    image: nginx
    network_mode: "service:api"
`)
	cases := []struct {
		service string
		port    int
		want    entrypoint
	}{
		{"api", 0, entrypoint{Service: "api", Host: "api", Port: 8000}},
		{"api", 9001, entrypoint{Service: "api", Host: "api", Port: 9001}},
		{"front", 80, entrypoint{Service: "front", Host: "api", Port: 80}},
	}
	for _, c := range cases {
		rw := mustRewrite(t, dir, func(o *rewriteOptions) { o.EntryService, o.EntryPort = c.service, c.port })
		if rw.Entry != c.want {
			t.Errorf("entry(%s, %d) = %+v, want %+v", c.service, c.port, rw.Entry, c.want)
		}
	}
	if _, err := loadAndRewrite(t, dir, func(o *rewriteOptions) { o.EntryService = "front" }); err == nil {
		t.Error("an entry service with no port must be an error")
	}
}

func TestCapValue(t *testing.T) {
	cases := []struct{ limit, v, want int64 }{
		{100, 0, 100}, {100, -1, 100}, {100, 50, 50}, {100, 500, 100}, {0, 50, 50},
	}
	for _, c := range cases {
		if got := capValue(c.limit, c.v); got != c.want {
			t.Errorf("capValue(%d, %d) = %d, want %d", c.limit, c.v, got, c.want)
		}
	}
}

func TestCheckPathResolvesSymlinks(t *testing.T) {
	base := t.TempDir()
	root := filepath.Join(base, "root")
	writeFile(t, filepath.Join(root, "inside", "f"), "x")
	writeFile(t, filepath.Join(base, "secret"), "x")
	symlink(t, root, filepath.Join(base, "alias"))
	symlink(t, filepath.Join(base, "secret"), filepath.Join(root, "escape"))
	symlink(t, filepath.Join(root, "gone"), filepath.Join(root, "dangling"))
	r := &rewriter{paths: newPathPolicy([]string{filepath.Join(base, "alias")})}
	for _, ok := range []string{
		filepath.Join(root, "inside", "f"),
		filepath.Join(base, "alias", "inside", "f"),
		root,
	} {
		if err := r.checkPath("t", "p", ok); err != nil {
			t.Errorf("%s should be allowed: %v", ok, err)
		}
	}
	for bad, want := range map[string]string{
		base:                                   "outside",
		filepath.Join(root, "..", "elsewhere"): "outside",
		"/etc/passwd":                          "outside",
		filepath.Join(base, "rootless"):        "outside",
		filepath.Join(root, "escape"):          "outside",
		filepath.Join(root, "not", "created"):  "does not exist",
		filepath.Join(root, "dangling"):        "does not exist",
	} {
		if err := r.checkPath("t", "p", bad); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: error %v, want it to mention %q", bad, err, want)
		}
	}
}

func TestPathPolicyRejectsSockets(t *testing.T) {
	root := shortTempDir(t)
	listenUnix(t, filepath.Join(root, "s"))
	if err := newPathPolicy([]string{root}).check(filepath.Join(root, "s")); err == nil || !strings.Contains(err.Error(), "is a socket") {
		t.Fatalf("error %v, want a socket to be refused", err)
	}
}

func TestLoadSkipsMissingOptionalEnvFile(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "compose.yaml"),
		"services:\n  web:\n    image: nginx\n    ports: [\"80:80\"]\n    env_file:\n      - path: ./absent.env\n        required: false\n      - path: ./web.env\n")
	writeFile(t, filepath.Join(dir, "web.env"), "FROM_FILE=1\n")
	rw := mustRewrite(t, dir, nil)
	web := rw.Project.Services["web"]
	if v := web.Environment["FROM_FILE"]; v == nil || *v != "1" {
		t.Fatalf("env_file not resolved into environment: %v", web.Environment)
	}
	if len(web.EnvFiles) != 0 {
		t.Fatalf("env_file references kept: %v", web.EnvFiles)
	}
}

func TestReservedName(t *testing.T) {
	for name, want := range map[string]bool{
		"zt-oob": true, "ZT-OOB": true, "Zt-target": true, "zt-": true,
		"zt": false, "ztoob": false, "web": false, "": false, "a-zt-oob": false,
	} {
		if got := reservedName(name); got != want {
			t.Errorf("reservedName(%q) = %v, want %v", name, got, want)
		}
	}
}
