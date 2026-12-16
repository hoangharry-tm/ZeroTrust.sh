package sandbox

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/docker/docker/api/types/container"
	"github.com/docker/docker/api/types/network"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/core"
)

// fakeEngine stands in for Docker. It records every call and answers the
// probe/send helpers the way a correctly isolated sandbox would, unless a test
// overrides that.
type fakeEngine struct {
	mu        sync.Mutex
	calls     []string
	execs     []fakeExec
	cs        []container.InspectResponse
	nets      map[string]network.Inspect
	files     map[string][]byte
	execFn    func(id string, s execSpec) (execOutput, error)
	attachFn  func(id string, cmd []string) (execStream, error)
	composeFn func(args []string) error
	closed    bool
	// browserGen numbers the victim browser the fake DevTools endpoint
	// plays; starting a replaced zt-oracle starts the next one.
	browserGen int
	// oracleSeq numbers the zt-oracle containers compose has recreated
	// (oracle-id-1, ...); nextOracleIP, if set, is the address they get
	// instead of testOracleIP.
	oracleSeq    int
	nextOracleIP string
	// oracleMut, if set, alters each recreated zt-oracle container.
	oracleMut func(c *container.InspectResponse)
	// events is every compose, attach and exec call in order.
	events []string
	// inspectErr, if set, is what inspecting that container ID returns.
	inspectErr map[string]error
}

type fakeExec struct {
	id   string
	spec execSpec
}

func newFakeEngine() *fakeEngine {
	fe := &fakeEngine{
		cs: compliantSet(),
		nets: map[string]network.Inspect{
			netName(netAttack): {Name: netName(netAttack), Internal: true, Options: map[string]string{inhibitIPv4: "true"}, IPAM: network.IPAM{Config: []network.IPAMConfig{{Gateway: "172.30.0.1"}}}},
			netName(netTarget): {Name: netName(netTarget), Internal: true, Options: map[string]string{inhibitIPv4: "true"}, IPAM: network.IPAM{Config: []network.IPAMConfig{{Gateway: "172.31.0.1"}}}},
			netName(netOracle): {Name: netName(netOracle), Internal: true, Options: map[string]string{inhibitIPv4: "true"}, IPAM: network.IPAM{Config: []network.IPAMConfig{{Gateway: "172.32.0.1"}}}},
		},
		// The proxy and the OOB sink create their (empty) files at start.
		files: map[string][]byte{"proxy-id:" + proxyLogPath: {}, "oob-id:" + oobLogPath: {}},
	}
	fe.execFn = fe.isolated
	fe.attachFn = fe.browser
	return fe
}

// pipeStream is an in-memory execStream: raw (not multiplexed), with a no-op
// CloseWrite.
type pipeStream struct{ net.Conn }

func (pipeStream) CloseWrite() error { return nil }
func (pipeStream) Multiplexed() bool { return false }

// browser plays `ztproxy pipe -announce` connected to Chrome's DevTools
// endpoint: it announces readiness and answers one request. /json/version
// names the browser generation current at attach time.
func (fe *fakeEngine) browser(string, []string) (execStream, error) {
	fe.mu.Lock()
	gen := fe.browserGen
	fe.mu.Unlock()
	client, server := net.Pipe()
	go func() {
		defer func() { _ = server.Close() }()
		if _, err := io.WriteString(server, pipeReadyLine); err != nil {
			return
		}
		req, err := http.ReadRequest(bufio.NewReader(server))
		if err != nil {
			return
		}
		body := fmt.Sprintf(`{"Browser":"HeadlessChrome/test","webSocketDebuggerUrl":"ws://127.0.0.1:9222/devtools/browser/gen-%d","path":%q}`, gen, req.URL.Path)
		_, _ = fmt.Fprintf(server, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(body), body)
	}()
	return pipeStream{client}, nil
}

func (fe *fakeEngine) generation() int {
	fe.mu.Lock()
	defer fe.mu.Unlock()
	return fe.browserGen
}

// isolatedReach is what each harness service reaches in a correct sandbox:
// the attacker and the oracle reach the proxy, the proxy reaches the
// entrypoint and the OOB sink, and Chrome listens on the oracle's loopback.
var isolatedReach = map[string][]string{
	svcAttacker: {"zt-target:8080"},
	svcProxy:    {"web:3000", "zt-oob:8081"},
	svcOracle:   {"zt-target:8080", devtoolsAddr},
}

// isolated answers like a correct sandbox (see isolatedReach). The probes
// that answer with a refusal are those of zt-oracle's network address, where
// nothing listens, from the proxy, its one network peer.
func (fe *fakeEngine) isolated(id string, s execSpec) (execOutput, error) {
	switch {
	case len(s.Cmd) > 1 && s.Cmd[1] == "probe":
		svc, oracleIP := fe.serviceOf(id), fe.oracleIP()
		var refused []string
		if svc == svcProxy {
			refused = devtoolsLoopbackTargets(oracleIP)
		}
		var res []probeResult
		for _, target := range s.Cmd[4:] {
			r := probeResult{Target: target, Detail: "i/o timeout"}
			switch {
			case slices.Contains(isolatedReach[svc], target):
				r = probeResult{Target: target, Reachable: true, Connected: true, Detail: "connected"}
			case slices.Contains(refused, target):
				r = probeResult{Target: target, Reachable: true, Detail: "refused (destination answered)"}
			}
			res = append(res, r)
		}
		b, _ := json.Marshal(res)
		return execOutput{Stdout: b}, nil
	case len(s.Cmd) > 1 && s.Cmd[1] == "send":
		var in sendInput
		if err := json.Unmarshal(s.Stdin, &in); err != nil {
			return execOutput{ExitCode: 1, Stderr: []byte(err.Error())}, nil
		}
		b, _ := json.Marshal(sendOutput{Response: &core.HTTPResponse{Status: 200, Body: []byte("echo " + in.Request.Method + " " + in.Request.URL)}})
		return execOutput{Stdout: b}, nil
	default:
		return execOutput{Stdout: []byte("ran")}, nil
	}
}

// serviceOf is the compose service of container id.
func (fe *fakeEngine) serviceOf(id string) string {
	fe.mu.Lock()
	defer fe.mu.Unlock()
	for _, c := range fe.cs {
		if c.ID == id {
			return c.Config.Labels[labelService]
		}
	}
	return ""
}

// oracleIP is the current zt-oracle container's address.
func (fe *fakeEngine) oracleIP() string {
	fe.mu.Lock()
	defer fe.mu.Unlock()
	for _, c := range fe.cs {
		if c.Config.Labels[labelService] == svcOracle {
			if ep := c.NetworkSettings.Networks[netName(netOracle)]; ep != nil {
				return ep.IPAddress
			}
		}
	}
	return ""
}

// composeOracle plays compose commands aimed at zt-oracle alone: rm removes
// its container, `up --no-start` creates a new one (oracle-id-N), and
// starting it starts a new browser.
func (fe *fakeEngine) composeOracle(args []string) {
	i := slices.Index(args, "--")
	if i < 0 || !slices.Equal(args[i+1:], []string{svcOracle}) {
		return
	}
	fe.mu.Lock()
	defer fe.mu.Unlock()
	switch {
	case slices.Contains(args, "rm"):
		fe.cs = slices.DeleteFunc(fe.cs, func(c container.InspectResponse) bool { return c.Config.Labels[labelService] == svcOracle })
	case slices.Contains(args, "--no-start"):
		fe.oracleSeq++
		ip := fe.nextOracleIP
		if ip == "" {
			ip = testOracleIP
		}
		id := fmt.Sprintf("oracle-id-%d", fe.oracleSeq)
		c := withIP(compliantContainer(id, svcOracle, netName(netOracle)), netName(netOracle), ip)
		if fe.oracleMut != nil {
			fe.oracleMut(&c)
		}
		fe.cs = append(fe.cs, c)
	case slices.Contains(args, "--detach"):
		fe.browserGen++
	}
}

// currentOracle is the current zt-oracle container's ID.
func (fe *fakeEngine) currentOracle() string {
	fe.mu.Lock()
	defer fe.mu.Unlock()
	for _, c := range fe.cs {
		if c.Config.Labels[labelService] == svcOracle {
			return c.ID
		}
	}
	return ""
}

func (fe *fakeEngine) record(call string) {
	fe.mu.Lock()
	defer fe.mu.Unlock()
	fe.calls = append(fe.calls, call)
	fe.events = append(fe.events, call)
}

func (fe *fakeEngine) compose(ctx context.Context, args ...string) error {
	// Like the docker CLI run under an ended context, do nothing.
	if err := ctx.Err(); err != nil {
		fe.record("compose (" + err.Error() + ") " + strings.Join(args, " "))
		return err
	}
	fe.record("compose " + strings.Join(args, " "))
	if fe.composeFn != nil {
		if err := fe.composeFn(args); err != nil {
			return err
		}
	}
	fe.composeOracle(args)
	return nil
}

func (fe *fakeEngine) containers(context.Context) ([]container.InspectResponse, error) {
	return fe.cs, nil
}

func (fe *fakeEngine) inspect(_ context.Context, id string) (container.InspectResponse, error) {
	if err := fe.inspectErr[id]; err != nil {
		return container.InspectResponse{}, err
	}
	for _, c := range fe.cs {
		if c.ID == id {
			return c, nil
		}
	}
	return container.InspectResponse{}, errors.New("no such container " + id)
}

func (fe *fakeEngine) network(_ context.Context, name string) (network.Inspect, error) {
	n, ok := fe.nets[name]
	if !ok {
		return n, errors.New("no such network " + name)
	}
	return n, nil
}

func (fe *fakeEngine) exec(_ context.Context, id string, s execSpec) (execOutput, error) {
	fe.mu.Lock()
	fe.execs = append(fe.execs, fakeExec{id, s})
	fe.events = append(fe.events, "exec "+id+" "+strings.Join(s.Cmd, " "))
	fn := fe.execFn
	// Like the daemon, refuse a container that exists but does not run.
	for _, c := range fe.cs {
		if c.ID == id && (c.State == nil || !c.State.Running) {
			fe.mu.Unlock()
			return execOutput{}, errors.New("Error response from daemon: container " + id + " is not running")
		}
	}
	fe.mu.Unlock()
	return fn(id, s)
}

func (fe *fakeEngine) attach(_ context.Context, id string, cmd []string) (execStream, error) {
	fe.record("attach " + id + " " + strings.Join(cmd, " "))
	if fe.attachFn == nil {
		return nil, errors.New("attach not expected")
	}
	return fe.attachFn(id, cmd)
}

func (fe *fakeEngine) readFile(_ context.Context, id, path string) ([]byte, error) {
	b, ok := fe.files[id+":"+path]
	if !ok {
		return nil, errors.New("not found")
	}
	return b, nil
}

func (fe *fakeEngine) removeVolumes(context.Context) error {
	fe.record("removeVolumes")
	return nil
}

func (fe *fakeEngine) removeLeftovers(context.Context) error {
	fe.record("removeLeftovers")
	return nil
}

func (fe *fakeEngine) close() error {
	fe.record("close")
	fe.closed = true
	return nil
}

func (fe *fakeEngine) callsMatching(sub string) []string {
	fe.mu.Lock()
	defer fe.mu.Unlock()
	var out []string
	for _, c := range fe.calls {
		if strings.Contains(c, sub) {
			out = append(out, c)
		}
	}
	return out
}

func (fe *fakeEngine) lastExec() fakeExec {
	fe.mu.Lock()
	defer fe.mu.Unlock()
	return fe.execs[len(fe.execs)-1]
}

// newTestSandbox boots against the benign fixture with fe as the engine.
func newTestSandbox(t *testing.T, fe *fakeEngine) (*Sandbox, *int) {
	t.Helper()
	dir := copyFixture(t, "benign")
	writeFile(t, filepath.Join(dir, ".env"), "DB_PASSWORD=pw\nAPI_TOKEN=tok\n")
	sb, err := New(Config{Target: core.Target{SourceDir: dir}, RunID: "test", StateDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	engines := 0
	sb.newEngine = func(_ context.Context, project, _ string, _ *slog.Logger) (engine, error) {
		if project != testProject {
			t.Errorf("engine project = %q", project)
		}
		engines++
		return fe, nil
	}
	return sb, &engines
}

func TestBootRunAndTeardown(t *testing.T) {
	ctx := context.Background()
	fe := newFakeEngine()
	sb, _ := newTestSandbox(t, fe)

	if sb.BaseURL() != "" {
		t.Error("BaseURL before Boot should be empty")
	}
	if err := sb.Boot(ctx); err != nil {
		t.Fatalf("Boot: %v", err)
	}
	if got := sb.BaseURL(); got != "http://zt-target:8080" {
		t.Errorf("BaseURL = %q", got)
	}

	// Build, create without starting, start the harness, and start the
	// target only after the egress self-test.
	file := filepath.Join(sb.StateDir(), "compose.yaml")
	want := []string{
		"compose -f " + file + " build",
		"compose -f " + file + " up --no-start --no-build",
		"compose -f " + file + " up --detach --no-build --no-recreate -- zt-proxy zt-attacker zt-oob zt-oracle",
		"compose -f " + file + " up --detach --no-build --no-recreate",
	}
	if got := fe.callsMatching("compose"); !slices.Equal(got, want) {
		t.Errorf("compose calls =\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	for f, mode := range map[string]os.FileMode{
		file:                                    0o600,
		filepath.Join(sb.StateDir(), "secrets"): 0o700,
		filepath.Join(sb.StateDir(), "secrets", "api_token"): 0o644, // readable by a non-root container user
	} {
		info, err := os.Stat(f)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != mode {
			t.Errorf("%s mode %v, want %v", f, info.Mode().Perm(), mode)
		}
	}
	if !slices.Contains(sb.Changes(), "service web: removed 1 published port(s)") {
		t.Errorf("changes = %v", sb.Changes())
	}

	// Exec runs in the attacker, wrapped in an in-container timeout.
	res, err := sb.Exec(ctx, core.ExecRequest{Argv: []string{"curl", "-s", "http://zt-target:8080/"}, Env: map[string]string{"B": "2", "A": "1"}, Timeout: 30 * time.Second})
	if err != nil || string(res.Stdout) != "ran" || res.TimedOut {
		t.Fatalf("Exec = %+v, %v", res, err)
	}
	ex := fe.lastExec()
	if ex.id != "attacker-id" || !slices.Equal(ex.spec.Cmd, []string{"timeout", "-k", "5s", "30.000s", "curl", "-s", "http://zt-target:8080/"}) {
		t.Errorf("exec = %s %v", ex.id, ex.spec.Cmd)
	}
	if !slices.Equal(ex.spec.Env, []string{"A=1", "B=2"}) {
		t.Errorf("exec env = %v", ex.spec.Env)
	}

	// Send goes through the helper in the attacker container.
	resp, err := sb.Send(ctx, core.HTTPRequest{Method: "POST", URL: "/login/../admin?x=%2e"})
	if err != nil {
		t.Fatalf("Send: %v", err)
	}
	if string(resp.Body) != "echo POST http://zt-target:8080/login/../admin?x=%2e" {
		t.Errorf("Send body = %q (the URL must reach the helper unnormalised)", resp.Body)
	}
	if ex := fe.lastExec(); ex.id != "attacker-id" || !slices.Equal(ex.spec.Cmd, []string{toolboxBin, "send"}) {
		t.Errorf("send exec = %s %v", ex.id, ex.spec.Cmd)
	}
	before := len(fe.execs)
	if _, err := sb.Send(ctx, core.HTTPRequest{URL: "http://169.254.169.254/latest/meta-data"}); err == nil {
		t.Error("Send to another host must fail")
	}
	if len(fe.execs) != before {
		t.Error("a rejected Send must not reach the container")
	}

	// ExecService targets only the app's own services.
	if _, err := sb.ExecService(ctx, "db", core.ExecRequest{Argv: []string{"psql", "-c", "select 1"}}); err != nil {
		t.Fatal(err)
	}
	if ex := fe.lastExec(); ex.id != "db-id" || ex.spec.Cmd[0] != "psql" {
		t.Errorf("ExecService exec = %s %v", ex.id, ex.spec.Cmd)
	}
	for _, svc := range []string{svcAttacker, svcProxy, "nope"} {
		if _, err := sb.ExecService(ctx, svc, core.ExecRequest{Argv: []string{"id"}}); err == nil {
			t.Errorf("ExecService(%q) must fail", svc)
		}
	}

	// ProxyLog snapshots complete lines and writes them to disk.
	line := `{"id":"px-1","time":"2026-01-01T00:00:00Z","src":"a","dst":"web:3000","request":{"method":"GET","url":"http://zt-target:8080/"}}` + "\n"
	fe.files["proxy-id:"+proxyLogPath] = []byte(line + `{"id":"px-2"`)
	entries, err := sb.ProxyLog(ctx)
	if err != nil || len(entries) != 1 || entries[0].ID != "px-1" {
		t.Fatalf("ProxyLog = %+v, %v", entries, err)
	}
	if b, _ := os.ReadFile(filepath.Join(sb.StateDir(), "proxy.jsonl")); string(b) != line {
		t.Errorf("snapshot = %q", b)
	}

	// Reset recreates only the target services.
	if err := sb.Reset(ctx); err != nil {
		t.Fatalf("Reset: %v", err)
	}
	for _, want := range []string{
		"compose -f " + file + " rm --stop --force --volumes -- db web",
		"removeVolumes",
		"compose -f " + file + " up --no-start --no-build -- db web",
		"compose -f " + file + " up --detach --no-build --no-recreate -- db web",
	} {
		if len(fe.callsMatching(want)) != 1 {
			t.Errorf("Reset did not call %q", want)
		}
	}

	if err := sb.Boot(ctx); err == nil {
		t.Error("a second Boot without Teardown must fail")
	}

	if err := sb.Teardown(ctx); err != nil {
		t.Fatalf("Teardown: %v", err)
	}
	if len(fe.callsMatching("down --volumes --remove-orphans --rmi local")) != 1 || len(fe.callsMatching("removeLeftovers")) != 1 || !fe.closed {
		t.Errorf("Teardown calls = %v", fe.calls)
	}
	n := len(fe.calls)
	if err := sb.Teardown(ctx); err != nil || len(fe.calls) != n {
		t.Errorf("second Teardown should be a no-op; err %v, calls %v", err, fe.calls[n:])
	}
	if sb.BaseURL() != "" {
		t.Error("BaseURL after Teardown should be empty")
	}
	if _, err := sb.Exec(ctx, core.ExecRequest{Argv: []string{"id"}}); !errors.Is(err, ErrNotRunning) {
		t.Errorf("Exec after Teardown = %v, want ErrNotRunning", err)
	}
	if _, err := sb.Send(ctx, core.HTTPRequest{URL: "/"}); !errors.Is(err, ErrNotRunning) {
		t.Errorf("Send after Teardown = %v", err)
	}
}

// TestStateDirsArePrivate: a StateDir and secrets dir that already exist
// with wider modes (say, from an earlier run or a careless mkdir) are made
// owner-only, and a leftover secret file gets the intended mode.
func TestStateDirsArePrivate(t *testing.T) {
	fe := newFakeEngine()
	sb, _ := newTestSandbox(t, fe)
	secrets := filepath.Join(sb.cfg.StateDir, "secrets")
	writeFile(t, filepath.Join(secrets, "api_token"), "stale")
	for path, mode := range map[string]os.FileMode{sb.cfg.StateDir: 0o755, secrets: 0o777, filepath.Join(secrets, "api_token"): 0o600} {
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
	}
	if err := sb.Boot(context.Background()); err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string]os.FileMode{sb.cfg.StateDir: 0o700, secrets: 0o700, filepath.Join(secrets, "api_token"): 0o644} {
		fi, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != want {
			t.Errorf("%s: mode %v, want %v", path, fi.Mode().Perm(), want)
		}
	}
}

// TestStateDirRefusesPlantedLinks: symlinks left in the state directory never
// redirect what the sandbox writes or chmods, and a state directory inside the
// untrusted source tree is refused outright.
func TestStateDirRefusesPlantedLinks(t *testing.T) {
	ctx := context.Background()
	victimDir := t.TempDir()
	if err := os.Chmod(victimDir, 0o755); err != nil {
		t.Fatal(err)
	}
	victimFile := filepath.Join(t.TempDir(), "victim")
	writeFile(t, victimFile, "untouched")

	for _, sub := range []string{"secrets", "build"} {
		t.Run(sub+" dir is a symlink", func(t *testing.T) {
			fe := newFakeEngine()
			sb, engines := newTestSandbox(t, fe)
			symlink(t, victimDir, filepath.Join(sb.cfg.StateDir, sub))
			if err := sb.Boot(ctx); err == nil || !strings.Contains(err.Error(), "symlink") {
				t.Fatalf("Boot = %v, want a refusal to follow the symlink", err)
			}
			if *engines != 0 {
				t.Error("the engine must not be created")
			}
		})
	}
	if fi, _ := os.Stat(victimDir); fi.Mode().Perm() != 0o755 {
		t.Errorf("victim dir mode changed to %v", fi.Mode().Perm())
	}
	if ents, _ := os.ReadDir(victimDir); len(ents) != 0 {
		t.Errorf("files written into the victim dir: %v", ents)
	}

	t.Run("files are symlinks", func(t *testing.T) {
		fe := newFakeEngine()
		sb, _ := newTestSandbox(t, fe)
		symlink(t, victimFile, filepath.Join(sb.cfg.StateDir, "compose.yaml"))
		writeFile(t, filepath.Join(sb.cfg.StateDir, "secrets", "keep"), "")
		symlink(t, victimFile, filepath.Join(sb.cfg.StateDir, "secrets", "api_token"))
		if err := sb.Boot(ctx); err != nil {
			t.Fatal(err)
		}
		if b, _ := os.ReadFile(victimFile); string(b) != "untouched" {
			t.Errorf("victim file overwritten: %q", b)
		}
		for _, f := range []string{"compose.yaml", filepath.Join("secrets", "api_token")} {
			if fi, err := os.Lstat(filepath.Join(sb.StateDir(), f)); err != nil || !fi.Mode().IsRegular() {
				t.Errorf("%s is not a fresh regular file: %v", f, err)
			}
		}
	})

	t.Run("state dir inside the source tree", func(t *testing.T) {
		fe := newFakeEngine()
		sb, _ := newTestSandbox(t, fe)
		sb.cfg.StateDir = filepath.Join(sb.cfg.Target.SourceDir, "state")
		if err := sb.Boot(ctx); err == nil || !strings.Contains(err.Error(), "inside the target source tree") {
			t.Fatalf("Boot = %v, want the state dir refused", err)
		}
		if !missing(sb.cfg.StateDir) {
			t.Error("the refused state dir was created")
		}
	})

	// A state dir that contains the source tree would put target files in
	// the harness build context, next to the proxy's sources.
	t.Run("state dir contains the source tree", func(t *testing.T) {
		fe := newFakeEngine()
		sb, _ := newTestSandbox(t, fe)
		sb.cfg.StateDir = filepath.Dir(sb.cfg.Target.SourceDir)
		if err := sb.Boot(ctx); err == nil || !strings.Contains(err.Error(), "contains the target source tree") {
			t.Fatalf("Boot = %v, want the state dir refused", err)
		}
	})
}

// TestConcurrentProxyLog: concurrent callers each get the full log and the
// snapshot on disk is never torn. Run with -race.
func TestConcurrentProxyLog(t *testing.T) {
	ctx := context.Background()
	fe := newFakeEngine()
	sb, _ := newTestSandbox(t, fe)
	if err := sb.Boot(ctx); err != nil {
		t.Fatal(err)
	}
	var log strings.Builder
	for i := 1; i <= 200; i++ {
		fmt.Fprintf(&log, `{"id":"px-a-%06d","time":"2026-01-01T00:00:00Z","request":{"method":"GET","url":"/%d"}}`+"\n", i, i)
	}
	fe.files["proxy-id:"+proxyLogPath] = []byte(log.String())

	var wg sync.WaitGroup
	errs := make(chan error, 16)
	for range 16 {
		wg.Go(func() {
			entries, err := sb.ProxyLog(ctx)
			if err == nil && len(entries) != 200 {
				err = fmt.Errorf("got %d entries", len(entries))
			}
			errs <- err
		})
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Error(err)
		}
	}
	if b, _ := os.ReadFile(filepath.Join(sb.StateDir(), "proxy.jsonl")); string(b) != log.String() {
		t.Errorf("snapshot torn: %d bytes, want %d", len(b), log.Len())
	}
	if tmp, _ := filepath.Glob(filepath.Join(sb.StateDir(), "proxy.jsonl.tmp-*")); len(tmp) > 0 {
		t.Errorf("temporary snapshots left behind: %v", tmp)
	}
}

// TestProxyLogLossIsAnError: a log with a missing entry is never handed out or
// snapshotted as if complete, and a lost final snapshot is reported by
// Teardown, which still removes everything.
func TestProxyLogLossIsAnError(t *testing.T) {
	ctx := context.Background()
	fe := newFakeEngine()
	sb, _ := newTestSandbox(t, fe)
	if err := sb.Boot(ctx); err != nil {
		t.Fatal(err)
	}
	entry := func(id string) string {
		return `{"id":"` + id + `","time":"2026-01-01T00:00:00Z","request":{"method":"GET","url":"/"}}` + "\n"
	}
	snapshot := filepath.Join(sb.StateDir(), "proxy.jsonl")
	fe.files["proxy-id:"+proxyLogPath] = []byte(entry("px-a-000001"))
	if _, err := sb.ProxyLog(ctx); err != nil {
		t.Fatal(err)
	}
	fe.files["proxy-id:"+proxyLogPath] = []byte(entry("px-a-000001") + entry("px-a-000003"))
	if _, err := sb.ProxyLog(ctx); err == nil || !strings.Contains(err.Error(), "missing entries") {
		t.Fatalf("ProxyLog on a gapped log = %v, want a missing-entries error", err)
	}
	if b, _ := os.ReadFile(snapshot); string(b) != entry("px-a-000001") {
		t.Errorf("a gapped log replaced the last good snapshot: %q", b)
	}

	err := sb.Teardown(ctx)
	if err == nil || !strings.Contains(err.Error(), "final proxy log snapshot lost") {
		t.Fatalf("Teardown = %v, want the lost snapshot reported", err)
	}
	if len(fe.callsMatching(" down ")) != 1 || len(fe.callsMatching("removeLeftovers")) != 1 || !fe.closed {
		t.Errorf("Teardown did not finish removing the sandbox: %v", fe.calls)
	}
	if err := sb.Teardown(ctx); err != nil {
		t.Errorf("Teardown after a completed teardown = %v, want a no-op", err)
	}
}

// probeAnswer makes the probe of target from container id report r (on top of
// a correctly isolated sandbox).
func probeAnswer(id, target string, r probeResult) func(fe *fakeEngine) {
	return func(fe *fakeEngine) {
		fe.execFn = func(cid string, s execSpec) (execOutput, error) {
			out, err := fe.isolated(cid, s)
			if cid == id && s.Cmd[1] == "probe" {
				var res []probeResult
				_ = json.Unmarshal(out.Stdout, &res)
				for i := range res {
					if res[i].Target == target {
						r.Target = target
						res[i] = r
					}
				}
				out.Stdout, _ = json.Marshal(res)
			}
			return out, err
		}
	}
}

var (
	answered  = probeResult{Reachable: true, Detail: "refused (destination answered)"}
	connected = probeResult{Reachable: true, Connected: true, Detail: "connected"}
	silent    = probeResult{Detail: "i/o timeout"}
)

// TestBootFailsClosed covers every way Boot must refuse to hand out a sandbox,
// and that each one leaves nothing behind and permits a clean retry.
func TestBootFailsClosed(t *testing.T) {
	defer func(d time.Duration) { browserReadyWait = d }(browserReadyWait)
	browserReadyWait = 200 * time.Millisecond
	cases := []struct {
		name    string
		setup   func(fe *fakeEngine)
		want    string
		started bool // whether the harness containers were started before the failure
	}{
		{
			name: "attacker reaches the internet",
			setup: func(fe *fakeEngine) {
				fe.execFn = func(id string, s execSpec) (execOutput, error) {
					out, err := fe.isolated(id, s)
					if id == "attacker-id" && s.Cmd[1] == "probe" {
						var res []probeResult
						_ = json.Unmarshal(out.Stdout, &res)
						res[0].Reachable, res[0].Connected = true, true
						out.Stdout, _ = json.Marshal(res)
					}
					return out, err
				}
			},
			want:    "egress self-test failed: zt-attacker can reach 1.1.1.1:443",
			started: true,
		},
		{
			name: "proxy reaches the host",
			setup: func(fe *fakeEngine) {
				fe.execFn = func(id string, s execSpec) (execOutput, error) {
					out, err := fe.isolated(id, s)
					if id == "proxy-id" && s.Cmd[1] == "probe" && len(s.Cmd) > 5 {
						var res []probeResult
						_ = json.Unmarshal(out.Stdout, &res)
						for i := range res {
							if res[i].Target == "172.31.0.1:22" {
								res[i].Reachable, res[i].Detail = true, "refused"
							}
						}
						out.Stdout, _ = json.Marshal(res)
					}
					return out, err
				}
			},
			want:    "zt-proxy can reach 172.31.0.1:22",
			started: true,
		},
		{
			name: "attacker cannot reach the proxy",
			setup: func(fe *fakeEngine) {
				fe.execFn = func(id string, s execSpec) (execOutput, error) {
					if id == "attacker-id" {
						out, _ := fe.isolated("nobody", s)
						return out, nil
					}
					return fe.isolated(id, s)
				}
			},
			want:    "inconclusive",
			started: true,
		},
		{
			name:  "privileged container created",
			setup: func(fe *fakeEngine) { fe.cs[0].HostConfig.Privileged = true },
			want:  "violates the sandbox policy: privileged",
		},
		{
			name: "network not internal",
			setup: func(fe *fakeEngine) {
				n := fe.nets[netName(netTarget)]
				n.Internal = false
				fe.nets[netName(netTarget)] = n
			},
			want: "is not internal",
		},
		{
			name: "bridge has a host address",
			setup: func(fe *fakeEngine) {
				n := fe.nets[netName(netAttack)]
				n.Options = nil
				fe.nets[netName(netAttack)] = n
			},
			want: "gives the host an address on the bridge",
		},
		{
			name: "network has IPv6",
			setup: func(fe *fakeEngine) {
				n := fe.nets[netName(netTarget)]
				n.EnableIPv6 = true
				fe.nets[netName(netTarget)] = n
			},
			want: "has IPv6 enabled",
		},
		{
			name: "build fails",
			setup: func(fe *fakeEngine) {
				fe.composeFn = func(args []string) error {
					if slices.Contains(args, "build") {
						return errors.New("build exploded")
					}
					return nil
				}
			},
			want: "build exploded",
		},
		{name: "OOB sink reaches the internet", setup: probeAnswer("oob-id", "1.1.1.1:443", answered), want: "zt-oob can reach 1.1.1.1:443", started: true},
		{name: "oracle resolves public DNS", setup: probeAnswer("oracle-id", "dns:one.one.one.one", answered), want: "zt-oracle can reach dns:one.one.one.one", started: true},
		{name: "oracle reaches the host", setup: probeAnswer("oracle-id", "host.docker.internal:443", answered), want: "zt-oracle can reach host.docker.internal:443", started: true},
		{name: "attacker reaches the OOB sink", setup: probeAnswer("attacker-id", "zt-oob:8081", answered), want: "zt-attacker can reach zt-oob:8081", started: true},
		{name: "attacker routes to the OOB sink", setup: probeAnswer("attacker-id", testOOBIP+":8081", answered), want: "zt-attacker can reach " + testOOBIP + ":8081", started: true},
		{name: "attacker routes to the oracle", setup: probeAnswer("attacker-id", testOracleIP+":9222", answered), want: "zt-attacker can reach " + testOracleIP + ":9222", started: true},
		{name: "oracle reaches the OOB sink", setup: probeAnswer("oracle-id", "zt-oob:8081", answered), want: "zt-oracle can reach zt-oob:8081", started: true},
		{name: "oracle routes to the attacker", setup: probeAnswer("oracle-id", testAttackerIP+":80", answered), want: "zt-oracle can reach " + testAttackerIP + ":80", started: true},
		{name: "oracle routes to the attack network", setup: probeAnswer("oracle-id", testProxyAttackIP+":8080", connected), want: "zt-oracle can reach " + testProxyAttackIP + ":8080", started: true},
		{name: "oracle routes to the target network", setup: probeAnswer("oracle-id", testProxyTargetIP+":8080", answered), want: "zt-oracle can reach " + testProxyTargetIP + ":8080", started: true},
		{name: "OOB sink routes to the oracle", setup: probeAnswer("oob-id", testOracleIP+":9222", answered), want: "zt-oob can reach " + testOracleIP + ":9222", started: true},
		{name: "oracle cannot reach the target", setup: probeAnswer("oracle-id", "zt-target:8080", silent), want: "inconclusive: zt-oracle cannot reach the expected zt-target:8080", started: true},
		{name: "proxy cannot reach the OOB sink", setup: probeAnswer("proxy-id", "zt-oob:8081", silent), want: "inconclusive: zt-proxy cannot reach the expected zt-oob:8081", started: true},
		{name: "browser never listens", setup: probeAnswer("oracle-id", devtoolsAddr, silent), want: "never opened its DevTools port", started: true},
		{name: "DevTools open to the network", setup: probeAnswer("proxy-id", "zt-oracle:9222", connected), want: "DevTools loopback check from zt-proxy failed: zt-oracle:9222 accepts connections", started: true},
		{name: "DevTools open on the oracle's address", setup: probeAnswer("proxy-id", testOracleIP+":9222", connected), want: testOracleIP + ":9222 accepts connections", started: true},
		{name: "DevTools check unanswered", setup: probeAnswer("proxy-id", testOracleIP+":9222", silent), want: testOracleIP + ":9222 did not answer (i/o timeout), so the check proves nothing", started: true},
		{
			name: "oracle network not internal",
			setup: func(fe *fakeEngine) {
				n := fe.nets[netName(netOracle)]
				n.Internal = false
				fe.nets[netName(netOracle)] = n
			},
			want: "is not internal",
		},
		{
			name:  "oracle container on the target network",
			setup: func(fe *fakeEngine) { fe.cs[5] = compliantContainer("oracle-id", svcOracle, netName(netTarget)) },
			want:  "violates the sandbox policy: networks [run-test_target], want [run-test_oracle]",
		},
		{
			name: "OOB sink missing after start",
			setup: func(fe *fakeEngine) {
				fe.composeFn = func(args []string) error {
					if slices.Contains(args, "--detach") {
						fe.cs = slices.DeleteFunc(fe.cs, func(c container.InspectResponse) bool { return c.ID == "oob-id" })
					}
					return nil
				}
			},
			want:    "harness container zt-oob not found",
			started: true,
		},
		{
			name: "proxy without an address on the target network",
			setup: func(fe *fakeEngine) {
				fe.cs[2].NetworkSettings.Networks[netName(netTarget)].IPAddress = ""
			},
			want:    "harness container zt-proxy has no address on the target network",
			started: true,
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ctx := context.Background()
			fe := newFakeEngine()
			c.setup(fe)
			sb, _ := newTestSandbox(t, fe)

			err := sb.Boot(ctx)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("Boot error = %v, want it to mention %q", err, c.want)
			}
			if started := len(fe.callsMatching("up --detach")) > 0; started != c.started {
				t.Errorf("containers started = %v, want %v", started, c.started)
			}
			// Every case fails at or before the egress self-test, so the
			// target's own containers must never have started.
			for _, call := range fe.callsMatching("up --detach") {
				if !strings.HasSuffix(call, " -- "+strings.Join(harnessServices, " ")) {
					t.Errorf("target services started on a failed Boot: %s", call)
				}
			}
			if len(fe.callsMatching(" down ")) != 1 || len(fe.callsMatching("removeLeftovers")) != 1 || !fe.closed {
				t.Errorf("failed Boot did not tear down: %v", fe.calls)
			}
			if sb.BaseURL() != "" {
				t.Error("a failed Boot must not expose a BaseURL")
			}
			if err := sb.Teardown(ctx); err != nil {
				t.Errorf("Teardown after failed Boot: %v", err)
			}

			// The failure was fully cleaned up, so a fixed environment boots.
			fresh := newFakeEngine()
			sb.newEngine = func(context.Context, string, string, *slog.Logger) (engine, error) { return fresh, nil }
			if err := sb.Boot(ctx); err != nil {
				t.Fatalf("Boot after a cleaned-up failure: %v", err)
			}
		})
	}
}

func TestBootFailsBeforeTouchingDocker(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "compose.yaml"), "services:\n  zt-proxy:\n    image: nginx\n    ports: [\"80:80\"]\n")
	sb, err := New(Config{Target: core.Target{SourceDir: dir}, RunID: "test", StateDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	sb.newEngine = func(context.Context, string, string, *slog.Logger) (engine, error) {
		t.Fatal("the engine must not be created when the compose file is rejected")
		return nil, nil
	}
	if err := sb.Boot(context.Background()); err == nil {
		t.Fatal("want an error")
	}
	if err := sb.Teardown(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestTeardownBeforeBootIsNoop(t *testing.T) {
	sb, engines := newTestSandbox(t, newFakeEngine())
	if err := sb.Teardown(context.Background()); err != nil || *engines != 0 {
		t.Fatalf("Teardown before Boot: err %v, engines %d", err, *engines)
	}
}

func TestFailedTeardownMustBeRetried(t *testing.T) {
	ctx := context.Background()
	fe := newFakeEngine()
	sb, _ := newTestSandbox(t, fe)
	if err := sb.Boot(ctx); err != nil {
		t.Fatal(err)
	}
	fe.composeFn = func(args []string) error {
		if slices.Contains(args, "down") {
			return errors.New("daemon went away")
		}
		return nil
	}
	if err := sb.Teardown(ctx); err == nil {
		t.Fatal("want the teardown error")
	}
	if err := sb.Boot(ctx); err == nil || !strings.Contains(err.Error(), "teardown failed") {
		t.Fatalf("Boot over a dirty sandbox = %v", err)
	}
	fe.composeFn = nil
	if err := sb.Teardown(ctx); err != nil {
		t.Fatalf("retried Teardown: %v", err)
	}
}

func TestExecTimeoutMapping(t *testing.T) {
	ctx := context.Background()
	fe := newFakeEngine()
	sb, _ := newTestSandbox(t, fe)
	if err := sb.Boot(ctx); err != nil {
		t.Fatal(err)
	}
	run := func(timeout time.Duration, out execOutput) core.ExecResult {
		t.Helper()
		fe.execFn = func(string, execSpec) (execOutput, error) {
			time.Sleep(20 * time.Millisecond)
			return out, nil
		}
		res, err := sb.Exec(ctx, core.ExecRequest{Argv: []string{"sleep", "60"}, Timeout: timeout})
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	if r := run(5*time.Millisecond, execOutput{ExitCode: 124}); !r.TimedOut {
		t.Error("exit 124 after the deadline is a timeout")
	}
	if r := run(5*time.Millisecond, execOutput{ExitCode: 137}); !r.TimedOut {
		t.Error("exit 137 (SIGKILL after grace) after the deadline is a timeout")
	}
	if r := run(time.Hour, execOutput{ExitCode: 124}); r.TimedOut || r.ExitCode != 124 {
		t.Error("a tool that exits 124 on its own before the deadline did not time out")
	}
	if r := run(time.Hour, execOutput{ExitCode: -1, Interrupted: true}); !r.TimedOut {
		t.Error("a host-side deadline is a timeout")
	}
	if r := run(time.Hour, execOutput{ExitCode: 3, Truncated: true}); r.ExitCode != 3 || !r.Truncated {
		t.Errorf("result = %+v", r)
	}

	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	fe.execFn = func(string, execSpec) (execOutput, error) { return execOutput{Interrupted: true}, nil }
	if _, err := sb.Exec(cancelled, core.ExecRequest{Argv: []string{"id"}}); err == nil {
		t.Error("a cancelled caller context is an error, not a timeout")
	}
}

func TestSendHelperFailures(t *testing.T) {
	ctx := context.Background()
	fe := newFakeEngine()
	sb, _ := newTestSandbox(t, fe)
	if err := sb.Boot(ctx); err != nil {
		t.Fatal(err)
	}
	for name, out := range map[string]execOutput{
		"helper crashed":  {ExitCode: 2, Stderr: []byte("boom")},
		"garbage output":  {Stdout: []byte("not json")},
		"transport error": {Stdout: []byte(`{"error":"dial tcp: connection refused"}`)},
		"truncated":       {Stdout: []byte(`{}`), Truncated: true},
	} {
		fe.execFn = func(string, execSpec) (execOutput, error) { return out, nil }
		if _, err := sb.Send(ctx, core.HTTPRequest{URL: "/"}); err == nil {
			t.Errorf("%s: want an error", name)
		}
	}
}

func TestTargetURL(t *testing.T) {
	const base = "http://zt-target:8080"
	ok := map[string]string{
		"":                                    base + "/",
		"/":                                   base + "/",
		"/a/../b?q=%27":                       base + "/a/../b?q=%27",
		"login?next=/x":                       base + "/login?next=/x",
		"http://zt-target:8080/x":             "http://zt-target:8080/x",
		"HTTP://ZT-TARGET:8080/x":             "HTTP://ZT-TARGET:8080/x",
		"http://zt-target:8080":               "http://zt-target:8080",
		"http://zt-target:8080?x=1":           "http://zt-target:8080?x=1",
		"//zt-target:8080/proto-relative":     "http://zt-target:8080/proto-relative",
		"/static/..%2f..%2fetc%2fpasswd":      base + "/static/..%2f..%2fetc%2fpasswd",
		"/search?q=<script>alert(1)</script>": base + "/search?q=<script>alert(1)</script>",
	}
	for ref, want := range ok {
		got, err := targetURL(base, ref)
		if err != nil || got != want {
			t.Errorf("targetURL(%q) = %q, %v; want %q", ref, got, err, want)
		}
	}
	for _, bad := range []string{
		"http://example.com/", "https://zt-target:8080/", "http://zt-target:80800/",
		"http://zt-target:8080.evil.com/", "http://zt-target:8080@evil.com/", "//evil.com/x",
		"http://169.254.169.254/",
	} {
		if got, err := targetURL(base, bad); err == nil {
			t.Errorf("targetURL(%q) = %q, want an error", bad, got)
		}
	}
}

func TestCommandLine(t *testing.T) {
	if got, err := commandLine(core.ExecRequest{Argv: []string{"sh -c 'x'"}, Shell: true}); err != nil || !slices.Equal(got, []string{"/bin/sh", "-c", "sh -c 'x'"}) {
		t.Errorf("shell = %v, %v", got, err)
	}
	if got, err := commandLine(core.ExecRequest{Argv: []string{"curl", "a b"}}); err != nil || !slices.Equal(got, []string{"curl", "a b"}) {
		t.Errorf("argv = %v, %v", got, err)
	}
	for _, bad := range []core.ExecRequest{
		{}, {Argv: []string{""}}, {Shell: true}, {Shell: true, Argv: []string{"a", "b"}},
	} {
		if _, err := commandLine(bad); err == nil {
			t.Errorf("commandLine(%+v) should fail", bad)
		}
	}
}

func TestNewValidatesConfig(t *testing.T) {
	for _, id := range []string{"", "UPPER", "has space", "-leading", strings.Repeat("a", 60)} {
		if _, err := New(Config{RunID: id}); err == nil {
			t.Errorf("run ID %q should be rejected", id)
		}
	}
	sb, err := New(Config{RunID: "ok-1"})
	if err != nil || sb.Project() != "run-ok-1" {
		t.Fatalf("New = %v, %v", sb, err)
	}
	if _, err := New(Config{RunID: "ok", EntryPort: 70000}); err == nil {
		t.Error("out-of-range entry port should be rejected")
	}
}

func TestBuildContextIsEmbedded(t *testing.T) {
	dir := t.TempDir()
	if err := writeBuildContext(dir); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"toolbox/Dockerfile", "ztproxy/Dockerfile", "ztproxy/main.go", "ztproxy/serve.go", "ztproxy/send.go", "ztproxy/probe.go", "ztproxy/oob.go", "ztproxy/pipe.go"} {
		if _, err := os.Stat(filepath.Join(dir, f)); err != nil {
			t.Errorf("build context missing %s", f)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "ztproxy", "main_test.go")); err == nil {
		t.Error("test files must not be shipped in the build context")
	}
	h1, err := buildContextHash()
	if err != nil || len(h1) != 12 {
		t.Fatalf("hash = %q, %v", h1, err)
	}
	if h2, _ := buildContextHash(); h1 != h2 {
		t.Error("build context hash is not deterministic")
	}
}

// Concurrent runs must never share a harness image tag: one run's
// `compose down --rmi local` would otherwise remove the image another run
// still needs.
func TestHarnessImageTagIsPerRun(t *testing.T) {
	const hash = "825a4f86407c"
	a := harnessImageTag("zerotrust-toolbox", hash, "run-a")
	b := harnessImageTag("zerotrust-toolbox", hash, "run-b")
	if a == b {
		t.Fatalf("two runs share the toolbox tag %q", a)
	}
	if a == harnessImageTag("zerotrust-proxy", hash, "run-a") {
		t.Error("proxy and toolbox share a tag")
	}
	longest := "run-" + strings.Repeat("a", 49)
	if tag := harnessImageTag("zerotrust-toolbox", hash, longest); len(tag) > 128 {
		t.Errorf("tag %q exceeds Docker's 128-byte limit", tag)
	}
}
