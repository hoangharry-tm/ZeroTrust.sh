package sandbox

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/compose-spec/compose-go/v2/types"
	"github.com/docker/docker/api/types/container"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/core"
)

// Paths of the ztproxy helper inside the two harness images. zt-oob runs the
// proxy image and zt-oracle the toolbox image.
const (
	proxyBin   = "/ztproxy"
	toolboxBin = "/usr/local/bin/ztproxy"
)

const (
	teardownTimeout = 2 * time.Minute
	probeTimeout    = 3 * time.Second
	defaultSendWait = 30 * time.Second
	// maxSendOutput caps the helper's stdout: a 16 MiB body, base64-encoded,
	// plus headers.
	maxSendOutput = 24 << 20
	// timeoutKillGrace is how long the in-container `timeout` waits after
	// SIGTERM before SIGKILL; the host waits a little longer still.
	timeoutKillGrace = 5 * time.Second
)

// ErrNotRunning is returned by operations that need a booted sandbox.
var ErrNotRunning = errors.New("sandbox: not running (call Boot first)")

// ErrAttackerStopped is returned by Exec and Send once StopAttacker has been
// called: the agent's container is gone for the rest of the run.
var ErrAttackerStopped = errors.New("sandbox: the attacker container has been stopped; the agent can no longer act")

type state int

const (
	stateIdle    state = iota // nothing exists in Docker
	stateRunning              // booted
	stateDirty                // a Boot or Teardown failed part-way; Teardown must be retried
)

// Sandbox runs a target app from its compose file inside an isolated Docker
// environment. It implements core.Harness (the agent sees it as core.Sandbox),
// core.OOBSink and core.BrowserHost.
//
// Topology: three `internal: true` networks, attack, target and oracle.
// Target services join only target; the attacker toolbox joins only attack;
// the out-of-band sink (zt-oob) joins only target, so only target services
// can reach it; the oracle container (zt-oracle: victim Chrome and the
// oracle's request path) joins only oracle. The logging proxy is the single
// container on more than one network and forwards to the one target
// entrypoint. The proxy is a container (not a host process) because on Docker
// Desktop the host cannot route into an internal network at all, and any
// network path that let it would also be an egress path out of the sandbox.
// Host-side callers reach the target by exec'ing the ztproxy helper inside
// the attacker container (Send) or the oracle container (OracleHarness), so
// that traffic too crosses the proxy and is logged. The proxy log and the OOB
// records are read through the Docker archive API, and the browser's
// DevTools port through an exec'd pipe: no published ports, no bind mounts,
// and nothing gets the Docker socket.
type Sandbox struct {
	cfg       Config
	project   string
	newEngine func(ctx context.Context, project, workDir string, log *slog.Logger) (engine, error)

	mu          sync.RWMutex
	snapMu      sync.Mutex // serialises proxy log snapshots (ProxyLog holds mu only for reading)
	state       state
	eng         engine
	stateDir    string
	composeFile string
	rw          *rewriteResult
	roots       []string
	attackerID  string
	proxyID     string
	oobID       string
	oracleID    string
	// harnessIPs maps the attacker, OOB sink and oracle container to their
	// address on their one network, and proxyOn(netAttack) and
	// proxyOn(netTarget) to the proxy's address on those two networks, for
	// the cross-network egress probes.
	harnessIPs map[string]string
	baseURL    string
	// agentClosed is set by the first StopAttacker call: from then on Exec
	// and Send refuse, whether or not the rest of StopAttacker succeeded.
	// attackerStopped and oobRotated record the steps StopAttacker has
	// completed, so a retry does not repeat them; influenceEnded records that
	// all of them have, or that the rotation was skipped because the sink is
	// dead, in which case oobDown holds the error StopAttacker returns.
	agentClosed     bool
	attackerStopped bool
	oobRotated      bool
	influenceEnded  bool
	oobDown         error
	// oracleReady is set when Boot succeeds and when a StopAttacker or
	// Reset call that replaces zt-oracle succeeds, and cleared when such a
	// call starts. (A StopAttacker after one has succeeded does nothing and
	// leaves it as it is.) While it is clear, zt-oracle may be the previous
	// phase's container or a new one that failed its checks, so the
	// oracle's Send and DialBrowser refuse with ErrOracleNotReady.
	oracleReady bool
	// browserConns are the connections DialBrowser handed out that are
	// still open (see revokeBrowserConns); connMu guards it, since
	// DialBrowser runs under a shared mu.
	connMu       sync.Mutex
	browserConns map[*execConn]struct{}
}

var (
	_ core.Harness     = (*Sandbox)(nil)
	_ core.OOBSink     = (*Sandbox)(nil)
	_ core.BrowserHost = (*Sandbox)(nil)
)

// New validates cfg and returns an idle Sandbox. It does not contact Docker.
func New(cfg Config) (*Sandbox, error) {
	cfg, err := cfg.withDefaults()
	if err != nil {
		return nil, err
	}
	return &Sandbox{cfg: cfg, project: "run-" + cfg.RunID, newEngine: newDockerEngine}, nil
}

// Project is the docker compose project name ("run-<RunID>").
func (s *Sandbox) Project() string { return s.project }

// StateDir is the directory holding the rewritten compose file and the proxy
// log snapshot. Empty before the first Boot.
func (s *Sandbox) StateDir() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.stateDir
}

// Entry returns the target entrypoint the proxy forwards to: the compose
// service and its container port, as set in Config or detected from the
// compose file. Zero values before the first Boot; still valid after
// Teardown, for the run record.
func (s *Sandbox) Entry() (service string, port int) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.rw == nil {
		return "", 0
	}
	return s.rw.Entry.Service, s.rw.Entry.Port
}

// Changes lists every setting the safety rewrite removed from the target's
// compose file, for the run record. Empty before Boot.
func (s *Sandbox) Changes() []string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.rw == nil {
		return nil
	}
	return slices.Clone(s.rw.Changes)
}

// CapGrants lists every per-service capability opt-in the safety rewrite
// applied (which service, which allowlisted caps, and that no-new-privileges
// was relaxed for it), for the run record. Empty before Boot and when no
// service opted in.
func (s *Sandbox) CapGrants() []string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.rw == nil {
		return nil
	}
	return slices.Clone(s.rw.CapGrants)
}

// Boot loads and safety-rewrites the target's compose file, builds images
// (with network access), creates every container without starting it, checks
// the created containers and networks against the sandbox policy, starts the
// harness containers, runs the egress self-test from each of them, waits for
// the victim browser and checks that its DevTools port is loopback-only,
// starts the target's services and waits for the target entrypoint to accept
// connections. Any failure tears down everything created
// so far and is returned.
func (s *Sandbox) Boot(ctx context.Context) (err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch s.state {
	case stateRunning:
		return errors.New("sandbox: Boot called twice without Teardown")
	case stateDirty:
		return errors.New("sandbox: a previous teardown failed; call Teardown before Boot")
	}
	ctx, cancel := context.WithTimeout(ctx, s.cfg.BootTimeout)
	defer cancel()
	defer func() {
		if err == nil {
			s.state, s.oracleReady = stateRunning, true
			return
		}
		s.state = stateDirty
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), teardownTimeout)
		defer cancel()
		if terr := s.teardownLocked(cleanup); terr != nil {
			err = errors.Join(err, fmt.Errorf("sandbox: teardown after failed boot: %w", terr))
		}
	}()
	return s.boot(ctx)
}

// harnessImageTag names a harness image (proxy or toolbox) for one run. The tag
// carries the compose project name ("run-<RunID>") as well as the build-context
// hash. A tag shared by every run would let one run's teardown
// (`compose down --rmi local`) remove the image a concurrent run still needs,
// to boot or to recreate zt-oracle/zt-oob in Reset and StopAttacker, and would
// let concurrent `compose build`s retag one another's image. With a per-run tag
// each teardown removes only its own images, so none accumulate; layers stay
// shared through the build cache, so a run's own build is still cheap.
// The result fits Docker's tag grammar: the run ID is [a-z0-9_-]{1,49}.
func harnessImageTag(repo, hash, project string) string {
	return repo + ":" + hash + "-" + project
}

func (s *Sandbox) boot(ctx context.Context) error {
	log := s.cfg.Logger.With("project", s.project)
	target, err := s.cfg.Target.Resolve()
	if err != nil {
		return err
	}
	roots := []string{target.SourceDir, filepath.Dir(target.ComposeFile)}
	if err := s.prepareStateDir(roots); err != nil {
		return err
	}
	buildDir := filepath.Join(s.stateDir, "build")
	if err := writeBuildContext(buildDir); err != nil {
		return fmt.Errorf("sandbox: write build context: %w", err)
	}
	hash, err := buildContextHash()
	if err != nil {
		return err
	}

	proj, err := loadProject(ctx, target, s.project, roots)
	if err != nil {
		return err
	}
	secretsDir := filepath.Join(s.stateDir, "secrets")
	rw, err := rewrite(proj, rewriteOptions{
		ProjectName:  s.project,
		Roots:        roots,
		Limits:       s.cfg.TargetLimits,
		AddCaps:      s.cfg.AddCaps,
		EntryService: s.cfg.EntryService,
		EntryPort:    s.cfg.EntryPort,
		SecretsDir:   secretsDir,
		Harness: harnessSpec{
			BuildDir:       buildDir,
			ProxyImage:     harnessImageTag("zerotrust-proxy", hash, s.project),
			ToolboxImage:   harnessImageTag("zerotrust-toolbox", hash, s.project),
			ProxyLimits:    proxyLimits,
			AttackerLimits: s.cfg.AttackerLimits,
			OracleLimits:   oracleLimits,
		},
	})
	if err != nil {
		return err
	}
	s.rw = rw
	// Compose bind-mounts file secrets read-only; the runtime check accepts
	// such mounts only from the source tree and our own secrets directory.
	s.roots = append(roots, secretsDir)
	for _, c := range rw.Changes {
		log.Info("sandbox: removed unsafe compose setting", "change", c)
	}
	for _, g := range rw.CapGrants {
		log.Warn("sandbox: per-service capability opt-in applied", "grant", g)
	}
	if err := writeSecretFiles(secretsDir, rw.SecretFiles); err != nil {
		return err
	}
	s.composeFile = filepath.Join(s.stateDir, "compose.yaml")
	if err := writeProject(s.composeFile, rw.Project); err != nil {
		return err
	}

	eng, err := s.newEngine(ctx, s.project, s.stateDir, s.cfg.Logger)
	if err != nil {
		return err
	}
	s.eng = eng

	log.Info("sandbox: building images")
	if err := eng.compose(ctx, "-f", s.composeFile, "build"); err != nil {
		return err
	}
	if err := s.createAndVerify(ctx); err != nil {
		return err
	}
	// Only the harness runs until the egress self-test passes: target code
	// never executes before the networks are shown to be closed.
	if err := s.start(ctx, harnessServices...); err != nil {
		return err
	}
	if err := s.findHarness(ctx); err != nil {
		return err
	}
	s.baseURL = "http://" + proxyAlias + ":" + strconv.Itoa(proxyPort)

	log.Info("sandbox: running egress self-test")
	if err := s.egressSelfTest(ctx); err != nil {
		return err
	}
	if err := s.waitBrowser(ctx); err != nil {
		return err
	}
	if err := s.checkDevtoolsLoopback(ctx); err != nil {
		return err
	}
	log.Info("sandbox: starting target services")
	if err := s.start(ctx); err != nil {
		return err
	}
	if err := s.waitReady(ctx); err != nil {
		return err
	}
	log.Info("sandbox: ready", "entry", rw.Entry.upstreamURL(), "base_url", s.baseURL)
	return nil
}

func writeSecretFiles(dir string, files map[string][]byte) error {
	if len(files) == 0 {
		return nil
	}
	if err := privateDir(dir); err != nil {
		return fmt.Errorf("sandbox: secrets dir: %w", err)
	}
	// 0644 so a non-root container user can read the bind-mounted file; the
	// 0700 secrets and state directories keep other host users out.
	for _, path := range sortedKeys(files) {
		if err := writeNew(path, files[path], 0o644); err != nil {
			return fmt.Errorf("sandbox: write secret: %w", err)
		}
	}
	return nil
}

// prepareStateDir creates (or adopts) the state directory. It may not overlap
// the target's source tree in either direction: inside the tree, the untrusted
// tree could plant symlinks where the sandbox writes secrets and the compose
// file; containing the tree, target files could sit in the harness build
// context and be compiled into the proxy or attacker images.
func (s *Sandbox) prepareStateDir(roots []string) error {
	if s.stateDir != "" {
		return nil
	}
	if s.cfg.StateDir == "" {
		dir, err := os.MkdirTemp("", "zerotrust-"+s.project+"-")
		if err != nil {
			return fmt.Errorf("sandbox: create state dir: %w", err)
		}
		s.stateDir = dir
		return nil
	}
	dir, err := filepath.Abs(s.cfg.StateDir)
	if err != nil {
		return fmt.Errorf("sandbox: state dir: %w", err)
	}
	realDir := realPath(dir)
	if newPathPolicy(roots).inside(realDir) {
		return fmt.Errorf("sandbox: state dir %s is inside the target source tree", dir)
	}
	if contains := newPathPolicy([]string{realDir}); slices.ContainsFunc(roots, func(r string) bool { return contains.inside(realPath(r)) }) {
		return fmt.Errorf("sandbox: state dir %s contains the target source tree", dir)
	}
	if err := privateDir(dir); err != nil {
		return fmt.Errorf("sandbox: state dir: %w", err)
	}
	s.stateDir = dir
	return nil
}

// createAndVerify creates containers (and networks) for services without
// starting them, then checks everything in the project against the runtime
// policy. No services means all of them.
func (s *Sandbox) createAndVerify(ctx context.Context, services ...string) error {
	if err := s.eng.compose(ctx, s.composeArgs([]string{"up", "--no-start", "--no-build"}, services)...); err != nil {
		return err
	}
	return s.verify(ctx)
}

// start starts already created and checked containers; --no-recreate keeps
// compose from replacing them with unchecked ones. No services means all.
func (s *Sandbox) start(ctx context.Context, services ...string) error {
	return s.eng.compose(ctx, s.composeArgs([]string{"up", "--detach", "--no-build", "--no-recreate"}, services)...)
}

// composeArgs builds a compose command line against the rewritten file.
// Service names come from the untrusted compose file; the rewrite only lets
// through names starting with a letter or digit, and "--" ends option parsing
// regardless.
func (s *Sandbox) composeArgs(cmd, services []string) []string {
	args := append([]string{"-f", s.composeFile}, cmd...)
	if len(services) > 0 {
		args = append(append(args, "--"), services...)
	}
	return args
}

func (s *Sandbox) verify(ctx context.Context) error {
	p := runtimePolicy{project: s.project, internal: map[string]bool{}, addCaps: normalizeAddCaps(s.cfg.AddCaps), roots: s.roots, proxyEnv: declaredProxyEnv(s.rw.Project)}
	for _, key := range sandboxNetworks {
		n, err := s.eng.network(ctx, p.net(key))
		if err != nil {
			return err
		}
		if !n.Internal {
			return fmt.Errorf("sandbox: network %s is not internal", n.Name)
		}
		if n.Options[inhibitIPv4] != "true" {
			return fmt.Errorf("sandbox: network %s gives the host an address on the bridge", n.Name)
		}
		if n.EnableIPv6 {
			return fmt.Errorf("sandbox: network %s has IPv6 enabled", n.Name)
		}
		p.internal[n.Name] = true
	}
	cs, err := s.eng.containers(ctx)
	if err != nil {
		return err
	}
	return verifyContainers(cs, p)
}

// declaredProxyEnv collects the non-empty proxy variables each service and
// job of the rewritten project declares (see runtimePolicy.proxyEnv).
func declaredProxyEnv(p *types.Project) map[string]map[string]string {
	out := map[string]map[string]string{}
	add := func(name string, env types.MappingWithEquals) {
		for _, k := range proxyEnvKeys {
			if v := env[k]; v != nil && *v != "" {
				if out[name] == nil {
					out[name] = map[string]string{}
				}
				out[name][k] = *v
			}
		}
	}
	for name, svc := range p.Services {
		add(name, svc.Environment)
	}
	for name, job := range p.Jobs {
		add(name, job.Environment)
	}
	return out
}

// proxyOn is the harnessIPs key of the proxy's address on network key.
func proxyOn(key string) string { return svcProxy + "@" + key }

// harnessAddr is one address the egress self-test probes a harness
// container on.
type harnessAddr struct{ svc, network string }

// harnessAddrs are the addresses findHarness records, by harnessIPs key:
// each one-network harness container on its network, and the proxy on the
// attack and target networks (zt-oracle must reach it on the oracle network
// only).
var harnessAddrs = map[string]harnessAddr{
	svcAttacker:        {svcAttacker, netAttack},
	svcOOB:             {svcOOB, netTarget},
	svcOracle:          {svcOracle, netOracle},
	proxyOn(netAttack): {svcProxy, netAttack},
	proxyOn(netTarget): {svcProxy, netTarget},
}

// findHarness records the harness containers' IDs and the addresses the
// egress self-test probes them on (at Boot, when all of them run).
func (s *Sandbox) findHarness(ctx context.Context) error {
	cs, err := s.eng.containers(ctx)
	if err != nil {
		return err
	}
	ids := map[string]string{}
	s.harnessIPs = map[string]string{}
	for _, c := range cs {
		svc := c.Config.Labels[labelService]
		if !isHarnessService(svc) {
			continue
		}
		ids[svc] = c.ID
		for key, a := range harnessAddrs {
			if a.svc != svc || c.NetworkSettings == nil {
				continue
			}
			if ep := c.NetworkSettings.Networks[s.project+"_"+a.network]; ep != nil {
				s.harnessIPs[key] = ep.IPAddress
			}
		}
	}
	for _, svc := range harnessServices {
		if ids[svc] == "" {
			return fmt.Errorf("sandbox: harness container %s not found after start", svc)
		}
	}
	for _, key := range slices.Sorted(maps.Keys(harnessAddrs)) {
		if a := harnessAddrs[key]; s.harnessIPs[key] == "" {
			return fmt.Errorf("sandbox: harness container %s has no address on the %s network", a.svc, a.network)
		}
	}
	s.proxyID, s.attackerID, s.oobID, s.oracleID = ids[svcProxy], ids[svcAttacker], ids[svcOOB], ids[svcOracle]
	return nil
}

// findOracle records the replaced zt-oracle's ID and address, and reports
// which harness containers run. A reset replaces no other harness
// container, so nothing else is refreshed; a stopped attacker or a dead OOB
// sink has no address any more (a stopped container releases it).
func (s *Sandbox) findOracle(ctx context.Context) (running map[string]bool, err error) {
	cs, err := s.eng.containers(ctx)
	if err != nil {
		return nil, err
	}
	running = map[string]bool{}
	var id, ip string
	for _, c := range cs {
		svc := c.Config.Labels[labelService]
		if !isHarnessService(svc) {
			continue
		}
		running[svc] = c.State != nil && c.State.Running
		if svc != svcOracle {
			continue
		}
		id = c.ID
		if c.NetworkSettings != nil {
			if ep := c.NetworkSettings.Networks[s.project+"_"+netOracle]; ep != nil {
				ip = ep.IPAddress
			}
		}
	}
	switch {
	case id == "":
		return nil, fmt.Errorf("sandbox: harness container %s not found after start", svcOracle)
	case ip == "":
		return nil, fmt.Errorf("sandbox: harness container %s has no address on its network", svcOracle)
	}
	s.oracleID, s.harnessIPs[svcOracle] = id, ip
	return running, nil
}

func hostPort(host string, port int) string { return host + ":" + strconv.Itoa(port) }

func (s *Sandbox) probe(ctx context.Context, id, bin string, targets []string) ([]probeResult, error) {
	cmd := append([]string{bin, "probe", "-timeout", probeTimeout.String()}, targets...)
	ctx, cancel := context.WithTimeout(ctx, probeTimeout+30*time.Second)
	defer cancel()
	out, err := s.eng.exec(ctx, id, execSpec{Cmd: cmd, Limit: 1 << 20})
	if err != nil {
		return nil, err
	}
	if out.Interrupted || out.ExitCode != 0 {
		return nil, fmt.Errorf("sandbox: probe helper failed (exit %d): %s", out.ExitCode, out.Stderr)
	}
	return parseProbe(out.Stdout, targets)
}

// waitReady polls from the proxy until the entrypoint completes a TCP
// handshake.
func (s *Sandbox) waitReady(ctx context.Context) error {
	upstream := hostPort(s.rw.Entry.Host, s.rw.Entry.Port)
	ctx, cancel := context.WithTimeout(ctx, defaultReadyWait)
	defer cancel()
	last := "no probe ran"
	for {
		res, err := s.probe(ctx, s.proxyID, proxyBin, []string{upstream})
		if err == nil && res[0].Connected {
			return nil
		}
		if err != nil {
			last = err.Error()
		} else {
			last = res[0].Detail
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("sandbox: target entrypoint %s never accepted connections (last: %s; service %s: %s)",
				upstream, last, s.rw.Entry.Service, s.entryState(context.WithoutCancel(ctx)))
		case <-time.After(time.Second):
		}
	}
}

// browserReadyWait bounds Boot's wait for Chrome's DevTools port (a variable
// so tests can shorten it).
var browserReadyWait = time.Minute

// waitBrowser polls from inside zt-oracle until Chrome's DevTools port
// accepts connections, so DialBrowser works as soon as Boot returns.
func (s *Sandbox) waitBrowser(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, browserReadyWait)
	defer cancel()
	last := "no probe ran"
	for {
		res, err := s.probe(ctx, s.oracleID, toolboxBin, []string{devtoolsAddr})
		if err == nil && res[0].Connected {
			return nil
		}
		if err != nil {
			last = err.Error()
		} else {
			last = res[0].Detail
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("sandbox: the victim browser in %s never opened its DevTools port (last: %s)", svcOracle, last)
		case <-time.After(500 * time.Millisecond):
		}
	}
}

// entryState describes the entry service's container(s) for error messages.
func (s *Sandbox) entryState(ctx context.Context) string {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	cs, err := s.eng.containers(ctx)
	if err != nil {
		return "unknown"
	}
	var states []string
	for _, c := range cs {
		if c.Config.Labels[labelService] == s.rw.Entry.Service {
			states = append(states, containerState(c))
		}
	}
	if len(states) == 0 {
		return "no container"
	}
	return strings.Join(states, ", ")
}

// BaseURL returns the target entrypoint as seen from the attack network: the
// proxy's address there. Empty unless running.
func (s *Sandbox) BaseURL() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.state != stateRunning {
		return ""
	}
	return s.baseURL
}

// sendInput/sendOutput are the JSON contract with `ztproxy send`.
type sendInput struct {
	Request   core.HTTPRequest `json:"request"`
	TimeoutMS int64            `json:"timeout_ms,omitempty"`
}

type sendOutput struct {
	Response *core.HTTPResponse `json:"response,omitempty"`
	Error    string             `json:"error,omitempty"`
}

// Send carries one request from the attacker container through the logging
// proxy to the target. req.URL may be relative to BaseURL or absolute on
// BaseURL's host; it is passed on byte-for-byte (no path normalisation), so it
// must still parse as a URL for Go's HTTP client. Raw, unparseable request
// lines are a job for Exec (curl, etc.). After StopAttacker it returns
// ErrAttackerStopped.
func (s *Sandbox) Send(ctx context.Context, req core.HTTPRequest) (core.HTTPResponse, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if err := s.agentUsable(); err != nil {
		return core.HTTPResponse{}, err
	}
	return s.sendFrom(ctx, s.attackerID, req)
}

// agentUsable reports whether the agent-facing Exec/Send may run. Callers
// hold mu.
func (s *Sandbox) agentUsable() error {
	switch {
	case s.state != stateRunning:
		return ErrNotRunning
	case s.agentClosed:
		return ErrAttackerStopped
	}
	return nil
}

// sendFrom runs `ztproxy send` in a toolbox-image container (the attacker or
// zt-oracle), which reaches the target as zt-target:8080 through the proxy.
// Callers hold mu and have checked the state.
func (s *Sandbox) sendFrom(ctx context.Context, containerID string, req core.HTTPRequest) (core.HTTPResponse, error) {
	u, err := targetURL(s.baseURL, req.URL)
	if err != nil {
		return core.HTTPResponse{}, err
	}
	wait := defaultSendWait
	if dl, ok := ctx.Deadline(); ok {
		wait = time.Until(dl)
	}
	req.URL = u
	stdin, err := json.Marshal(sendInput{Request: req, TimeoutMS: wait.Milliseconds()})
	if err != nil {
		return core.HTTPResponse{}, fmt.Errorf("sandbox: encode request: %w", err)
	}
	out, err := s.eng.exec(ctx, containerID, execSpec{Cmd: []string{toolboxBin, "send"}, Stdin: stdin, Limit: maxSendOutput})
	if err != nil {
		return core.HTTPResponse{}, err
	}
	switch {
	case out.Interrupted:
		return core.HTTPResponse{}, fmt.Errorf("sandbox: send interrupted: %w", context.Cause(ctx))
	case out.ExitCode != 0:
		return core.HTTPResponse{}, fmt.Errorf("sandbox: send helper failed (exit %d): %s", out.ExitCode, out.Stderr)
	case out.Truncated:
		return core.HTTPResponse{}, errors.New("sandbox: send helper output exceeded its limit")
	}
	var so sendOutput
	if err := json.Unmarshal(out.Stdout, &so); err != nil {
		return core.HTTPResponse{}, fmt.Errorf("sandbox: decode send output: %w", err)
	}
	if so.Error != "" || so.Response == nil {
		return core.HTTPResponse{}, fmt.Errorf("sandbox: send: no response from the target: %s", so.Error)
	}
	return *so.Response, nil
}

// targetURL resolves ref against base without normalising it: an exploit's
// "/../" or "%2e%2e" must reach the target unchanged. An absolute ref must be
// on base's scheme and host, since the proxy is the only thing reachable.
func targetURL(base, ref string) (string, error) {
	lower := strings.ToLower(ref)
	switch {
	case ref == "":
		return base + "/", nil
	case strings.HasPrefix(lower, "http://"), strings.HasPrefix(lower, "https://"), strings.HasPrefix(ref, "//"):
		full := ref
		if strings.HasPrefix(ref, "//") {
			full = base[:strings.Index(base, "//")] + ref
		}
		if !strings.HasPrefix(strings.ToLower(full), strings.ToLower(base)) {
			return "", fmt.Errorf("sandbox: URL %q is not on the sandboxed target %s", ref, base)
		}
		if rest := full[len(base):]; rest != "" && !strings.ContainsAny(rest[:1], "/?#") {
			return "", fmt.Errorf("sandbox: URL %q is not on the sandboxed target %s", ref, base)
		}
		return full, nil
	case strings.HasPrefix(ref, "/"):
		return base + ref, nil
	default:
		return base + "/" + ref, nil
	}
}

// Exec runs a command in the attacker container. The command is wrapped in
// coreutils `timeout` inside the container so a runaway tool is actually
// killed, not just abandoned. After StopAttacker it returns
// ErrAttackerStopped.
func (s *Sandbox) Exec(ctx context.Context, req core.ExecRequest) (core.ExecResult, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if err := s.agentUsable(); err != nil {
		return core.ExecResult{}, err
	}
	cmd, err := commandLine(req)
	if err != nil {
		return core.ExecResult{}, err
	}
	timeout := s.timeout(req)
	wrapped := append([]string{"timeout", "-k", timeoutKillGrace.String(), strconv.FormatFloat(timeout.Seconds(), 'f', 3, 64) + "s"}, cmd...)
	return s.run(ctx, s.attackerID, wrapped, req, timeout, true)
}

// ExecService runs a command in a target service container (for oracle
// seeding and server-side checks). Target images may lack `timeout`, so the
// deadline is enforced only on the host side: on timeout the result is
// returned with TimedOut set, but the process may keep running in the
// container until the next Reset or Teardown.
func (s *Sandbox) ExecService(ctx context.Context, service string, req core.ExecRequest) (core.ExecResult, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.state != stateRunning {
		return core.ExecResult{}, ErrNotRunning
	}
	if !slices.Contains(s.rw.TargetServices, service) {
		return core.ExecResult{}, fmt.Errorf("sandbox: %q is not a target service (have %s)", service, strings.Join(s.rw.TargetServices, ", "))
	}
	cmd, err := commandLine(req)
	if err != nil {
		return core.ExecResult{}, err
	}
	id, err := s.serviceContainer(ctx, service)
	if err != nil {
		return core.ExecResult{}, err
	}
	return s.run(ctx, id, cmd, req, s.timeout(req), false)
}

func (s *Sandbox) timeout(req core.ExecRequest) time.Duration {
	if req.Timeout > 0 {
		return req.Timeout
	}
	return s.cfg.ExecTimeout
}

func (s *Sandbox) serviceContainer(ctx context.Context, service string) (string, error) {
	cs, err := s.eng.containers(ctx)
	if err != nil {
		return "", err
	}
	var ids []string
	for _, c := range cs {
		if c.Config.Labels[labelService] == service && c.State != nil && c.State.Running {
			ids = append(ids, c.ID)
		}
	}
	if len(ids) == 0 {
		return "", fmt.Errorf("sandbox: service %q has no running container", service)
	}
	slices.Sort(ids)
	return ids[0], nil
}

// run executes cmd and maps the outcome to core.ExecResult. inContainerTimeout
// says cmd is wrapped in `timeout`, whose 124/137 exit codes then mean "timed
// out" if the deadline had actually passed.
func (s *Sandbox) run(ctx context.Context, id string, cmd []string, req core.ExecRequest, timeout time.Duration, inContainerTimeout bool) (core.ExecResult, error) {
	hostDeadline := timeout
	if inContainerTimeout {
		// Give the in-container timeout room to fire and report first.
		hostDeadline += timeoutKillGrace + 5*time.Second
	}
	runCtx, cancel := context.WithTimeout(ctx, hostDeadline)
	defer cancel()
	start := time.Now()
	out, err := s.eng.exec(runCtx, id, execSpec{
		Cmd: cmd, Env: envList(req.Env), Stdin: req.Stdin, WorkDir: req.WorkDir, Limit: s.cfg.OutputLimit,
	})
	if err != nil {
		return core.ExecResult{}, err
	}
	if out.Interrupted && ctx.Err() != nil {
		return core.ExecResult{}, fmt.Errorf("sandbox: exec cancelled: %w", context.Cause(ctx))
	}
	res := core.ExecResult{
		ExitCode: out.ExitCode, Stdout: out.Stdout, Stderr: out.Stderr, Truncated: out.Truncated,
		TimedOut: out.Interrupted,
	}
	if inContainerTimeout && (out.ExitCode == 124 || out.ExitCode == 137) && time.Since(start) >= timeout {
		res.TimedOut = true
	}
	return res, nil
}

// commandLine validates an ExecRequest and returns the argv to run.
func commandLine(req core.ExecRequest) ([]string, error) {
	if req.Shell {
		if len(req.Argv) != 1 {
			return nil, fmt.Errorf("sandbox: shell exec needs exactly one argv element, got %d", len(req.Argv))
		}
		return []string{"/bin/sh", "-c", req.Argv[0]}, nil
	}
	if len(req.Argv) == 0 || req.Argv[0] == "" {
		return nil, errors.New("sandbox: exec needs a program")
	}
	return slices.Clone(req.Argv), nil
}

// envList renders env as sorted KEY=VALUE pairs (sorted for deterministic
// tests and logs).
func envList(env map[string]string) []string {
	out := make([]string, 0, len(env))
	for _, k := range sortedKeys(env) {
		out = append(out, k+"="+env[k])
	}
	return out
}

// normalizeAddCaps normalises the per-service capability opt-in the way the
// runtime policy compares against what the daemon reports: capability names
// upper-cased with any CAP_ prefix dropped. It is independent of the rewrite,
// so the check still holds even if the rewrite applied the wrong caps.
func normalizeAddCaps(m map[string][]string) map[string][]string {
	if len(m) == 0 {
		return nil
	}
	out := make(map[string][]string, len(m))
	for svc, caps := range m {
		norm := make([]string, len(caps))
		for i, c := range caps {
			norm[i] = normalizeCap(c)
		}
		out[svc] = norm
	}
	return out
}

// Reset recreates every target service container and its volumes from the
// already-built images, leaving the networks, the proxy, the attacker and the
// OOB sink in place (a stopped attacker stays stopped; the sink keeps its
// records and its epoch). The recreated containers go through the same
// create, check and start sequence as Boot. Then zt-oracle is replaced as
// well (see replaceOracle), so every replay against the clean target also
// starts on a new victim browser in a new container, whose address may
// differ from the old one's. When the call starts, it closes every
// connection DialBrowser returned, and from then until a StopAttacker or
// Reset that replaces zt-oracle succeeds, the oracle harness's Send and
// DialBrowser return ErrOracleNotReady: after a failure, zt-oracle may not
// have been replaced.
func (s *Sandbox) Reset(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.state != stateRunning {
		return ErrNotRunning
	}
	s.oracleReady = false
	s.revokeBrowserConns()
	svcs := s.rw.TargetServices
	if err := s.eng.compose(ctx, s.composeArgs([]string{"rm", "--stop", "--force", "--volumes"}, svcs)...); err != nil {
		return err
	}
	// Named volumes outlive `rm --volumes`; the harness containers have none,
	// so every project volume belongs to the target.
	if err := s.eng.removeVolumes(ctx); err != nil {
		return err
	}
	if err := s.createAndVerify(ctx, svcs...); err != nil {
		return err
	}
	if err := s.start(ctx, svcs...); err != nil {
		return err
	}
	if err := s.waitReady(ctx); err != nil {
		return err
	}
	if err := s.replaceOracle(ctx); err != nil {
		return err
	}
	s.oracleReady = true
	return nil
}

// Teardown removes every container, network, volume and locally built image of
// the project. It is idempotent and safe after a failed Boot. The rewritten
// compose file and the final proxy log snapshot stay in StateDir.
func (s *Sandbox) Teardown(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.teardownLocked(ctx)
}

func (s *Sandbox) teardownLocked(ctx context.Context) error {
	s.revokeBrowserConns()
	if s.eng == nil {
		// Nothing was ever created in Docker (or a previous Teardown
		// finished).
		s.state = stateIdle
		return nil
	}
	// Take the final snapshot of a running sandbox's proxy log. Losing it is
	// reported, not swallowed, but never stops the teardown itself. After a
	// failed Boot there is no evidence worth reporting on.
	var snapErr error
	if s.proxyID != "" && s.state == stateRunning {
		if _, err := s.snapshotLocked(ctx); err != nil {
			snapErr = fmt.Errorf("sandbox: final proxy log snapshot lost: %w", err)
		}
	}
	args := []string{"down", "--volumes", "--remove-orphans", "--rmi", "local", "--timeout", "5"}
	if _, err := os.Stat(s.composeFile); s.composeFile != "" && err == nil {
		args = append([]string{"-f", s.composeFile}, args...)
	}
	var errs []error
	if err := s.eng.compose(ctx, args...); err != nil {
		errs = append(errs, err)
	}
	// Belt and braces: whatever compose missed, remove by project label.
	if err := s.eng.removeLeftovers(ctx); err != nil {
		errs = append(errs, err)
	}
	if len(errs) > 0 {
		s.state = stateDirty
		return errors.Join(append(errs, snapErr)...)
	}
	_ = s.eng.close()
	s.eng = nil
	s.attackerID, s.proxyID, s.oobID, s.oracleID, s.baseURL = "", "", "", "", ""
	s.harnessIPs = nil
	s.agentClosed, s.attackerStopped, s.oobRotated, s.influenceEnded = false, false, false, false
	s.oobDown, s.oracleReady = nil, false
	s.state = stateIdle
	return snapErr
}

// ProxyLog returns a snapshot of every exchange the proxy has recorded and
// writes the same snapshot to StateDir/proxy.jsonl.
func (s *Sandbox) ProxyLog(ctx context.Context) ([]core.ProxyLogEntry, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.state != stateRunning {
		return nil, ErrNotRunning
	}
	return s.snapshotLocked(ctx)
}

// snapshotLocked reads and checks the proxy log and, only if it is intact,
// writes it to StateDir. Snapshots are serialised, reading included, so a
// later call never leaves an older log on disk.
func (s *Sandbox) snapshotLocked(ctx context.Context) ([]core.ProxyLogEntry, error) {
	s.snapMu.Lock()
	defer s.snapMu.Unlock()
	raw, err := s.eng.readFile(ctx, s.proxyID, proxyLogPath)
	if err != nil {
		return nil, err
	}
	entries, n, err := parseProxyLog(raw)
	if err != nil {
		return nil, err
	}
	if err := s.writeSnapshot(raw[:n]); err != nil {
		return nil, err
	}
	return entries, nil
}

// writeSnapshot replaces proxy.jsonl atomically: a reader never sees a
// partly written snapshot.
func (s *Sandbox) writeSnapshot(b []byte) error {
	f, err := os.CreateTemp(s.stateDir, "proxy.jsonl.tmp-*") // mode 0600
	if err != nil {
		return fmt.Errorf("sandbox: write proxy log snapshot: %w", err)
	}
	_, werr := f.Write(b)
	if cerr := f.Close(); werr == nil {
		werr = cerr
	}
	if werr == nil {
		werr = os.Rename(f.Name(), filepath.Join(s.stateDir, "proxy.jsonl"))
	}
	if werr != nil {
		_ = os.Remove(f.Name())
		return fmt.Errorf("sandbox: write proxy log snapshot: %w", werr)
	}
	return nil
}

// containerState is a short description for error messages.
func containerState(c container.InspectResponse) string {
	if c.State == nil {
		return "unknown"
	}
	return fmt.Sprintf("%s (exit %d)", c.State.Status, c.State.ExitCode)
}
