package sandbox

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/compose-spec/compose-go/v2/cli"
	"github.com/compose-spec/compose-go/v2/types"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/core"
)

// Names the sandbox injects into every rewritten project. Every harness name
// starts with reservedPrefix, and no target may claim a name with that prefix
// in any letter case (DNS names are case-insensitive): the rewrite refuses it
// as a service or job name, depends_on entry, network alias, hostname, domain
// name, link alias or extra_hosts entry, and the runtime check refuses a
// target container that ends up with such a DNS name anyway. So a target can
// never answer for zt-oob on the target network (the only network targets
// join) or change where its own lookups of a harness name lead.
const (
	reservedPrefix = "zt-"
	netAttack      = "attack"
	netTarget      = "target"
	netOracle      = "oracle"
	svcProxy       = "zt-proxy"
	svcAttacker    = "zt-attacker"
	svcOOB         = "zt-oob"
	svcOracle      = "zt-oracle"
	proxyAlias     = "zt-target" // the proxy's name on the attack and oracle networks
	proxyPort      = 8080
	proxyLogPath   = "/var/log/ztproxy/proxy.jsonl"
	oobAlias       = "zt-oob" // the OOB sink's name on the target network
	oobPort        = 8081
	oobLogPath     = "/var/log/ztproxy/oob.jsonl"
	oobControlPath = "/var/log/ztproxy/oob.sock"
	// The OOB sink's bounds (see ztproxy/oob.go), which cap what a target
	// can make it write or hold: per epoch at most oobMaxRecords records,
	// each string field at most oobMaxField bytes once JSON-encoded (so a
	// line is at most oobMaxLine bytes), oobMaxRotations new epochs over the
	// sandbox's life, and oobMaxConns connections served at once.
	oobMaxRecords   = 4096
	oobMaxField     = 1024
	oobLineOverhead = 256 // ztproxy's oobLineOverhead; a test pins the two
	oobMaxLine      = 4*oobMaxField + oobLineOverhead
	oobMaxRotations = 1
	oobMaxConns     = 64
	// devtoolsAddr is the victim browser's DevTools endpoint. It listens on
	// zt-oracle's own loopback only, so no network peer can reach it.
	devtoolsAddr = "127.0.0.1:9222"
)

// sandboxNetworks are the project's networks, all internal (sandboxNetwork).
var sandboxNetworks = []string{netAttack, netTarget, netOracle}

// harnessServices are the containers the sandbox adds to every project, in the
// order Boot starts them.
var harnessServices = []string{svcProxy, svcAttacker, svcOOB, svcOracle}

func isHarnessService(svc string) bool { return slices.Contains(harnessServices, svc) }

// reservedName reports whether name is in the harness's namespace (see
// reservedPrefix).
func reservedName(name string) bool { return strings.HasPrefix(strings.ToLower(name), reservedPrefix) }

// inhibitIPv4 stops Docker from giving the bridge (the Docker host's side of
// the network) an address. `internal: true` alone removes the route out but
// still configures the gateway address on the host, and the host's TCP stack
// answers there: observed on Docker Desktop 29.10 as RSTs from the gateway, and
// on a Linux host it exposes every service listening on the host. Containers on
// the same network still reach each other over the bridge.
const inhibitIPv4 = "com.docker.network.bridge.inhibit_ipv4"

// sandboxNetwork is an internal network with no host address on the bridge.
// IPv6 is pinned off: inhibit_ipv4 covers only the IPv4 side, and a daemon
// configured to enable IPv6 by default would give the host a v6 address on
// the bridge.
func sandboxNetwork() types.NetworkConfig {
	ipv6 := false
	return types.NetworkConfig{Internal: true, EnableIPv6: &ipv6, DriverOpts: types.Options{inhibitIPv4: "true"}}
}

var serviceNamePattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]*$`)

// safeAddCaps is the closed allowlist of capabilities a per-service opt-in may
// re-grant after cap_drop: ALL (names are matched without the CAP_ prefix,
// case-insensitively). These are the ones stock images need to start as root
// and drop to an app user, and none of them crosses the container boundary:
//
//   - SETGID, SETUID, CHOWN: the core a privilege-dropping entrypoint needs
//     (a setuid helper such as gosu/su-exec, plus chown of the data dir).
//   - DAC_OVERRIDE, FOWNER, FSETID: let that same entrypoint read, traverse
//     and fix ownership/modes on a mode-0750 data dir that a capless uid-0
//     process cannot otherwise touch. The measured corpus's mysql:5.7 db
//     service needs exactly SETGID/SETUID/CHOWN + DAC_OVERRIDE/FOWNER: without
//     DAC_OVERRIDE its entrypoint aborts on "find: '/var/lib/mysql-files/':
//     Permission denied".
//   - NET_BIND_SERVICE: bind a port below 1024 before dropping (apache/nginx).
//   - KILL: signal the dropped-to process from the root supervisor.
//
// Everything outside this set is refused, including every capability that can
// reach past the container — NET_ADMIN, NET_RAW, SYS_ADMIN, SYS_PTRACE,
// SYS_MODULE and the rest — so an opt-in can never open a network or host
// escape, whatever a harness spec asks for.
var safeAddCaps = map[string]bool{
	"CHOWN": true, "DAC_OVERRIDE": true, "FOWNER": true, "FSETID": true,
	"SETUID": true, "SETGID": true, "NET_BIND_SERVICE": true, "KILL": true,
}

// normalizeCap upper-cases a capability name and drops a leading CAP_, so
// "cap_setgid", "CAP_SETGID" and "SETGID" all match the safeAddCaps keys and
// what the daemon reports.
func normalizeCap(c string) string {
	return strings.TrimPrefix(strings.ToUpper(strings.TrimSpace(c)), "CAP_")
}

// loadProject loads the target's compose file with compose-go. Interpolation
// sees only the project's own .env file, never the host process environment:
// a compose file must not be able to pull the operator's LLM keys or cloud
// credentials into a container through ${VAR} or a bare `environment: [VAR]`.
//
// Every file the load reads is confined to roots before it is read: the
// compose file and .env up front, env_file and label_file entries before they
// are resolved into environment and labels (the loader is told to leave them
// for us), and include/extends.file are refused outright (see
// singleFileLoader).
func loadProject(ctx context.Context, t core.Target, projectName string, roots []string) (*types.Project, error) {
	pp := newPathPolicy(roots)
	if err := pp.check(t.ComposeFile); err != nil {
		return nil, fmt.Errorf("sandbox: compose file %q %w", t.ComposeFile, err)
	}
	workDir := filepath.Dir(t.ComposeFile)
	if dotEnv := filepath.Join(workDir, ".env"); !missing(dotEnv) {
		if err := pp.check(dotEnv); err != nil {
			return nil, fmt.Errorf("sandbox: project .env %q %w", dotEnv, err)
		}
	}
	opts, err := cli.NewProjectOptions([]string{t.ComposeFile},
		cli.WithName(projectName),
		cli.WithWorkingDirectory(workDir),
		cli.WithEnvFiles(), // the project's .env next to the compose file, if any
		cli.WithDotEnv,
		cli.WithInterpolation(true),
		cli.WithNormalization(true),
		cli.WithResolvedPaths(true),
		cli.WithConsistency(true),
		cli.WithResourceLoader(singleFileLoader{main: t.ComposeFile}),
		cli.WithoutEnvironmentResolution,
		cli.WithoutLabelsResolution,
	)
	if err != nil {
		return nil, fmt.Errorf("sandbox: compose options: %w", err)
	}
	p, err := opts.LoadProject(ctx)
	if err != nil {
		return nil, fmt.Errorf("sandbox: load compose file %s: %w", t.ComposeFile, err)
	}

	for _, name := range sortedKeys(p.Services) {
		svc := p.Services[name]
		specs := []*types.ContainerSpec{&svc.ContainerSpec}
		for i := range svc.PreStart {
			specs = append(specs, &svc.PreStart[i].ContainerSpec)
		}
		for _, c := range specs {
			if err := pp.envFiles("service "+name, c.EnvFiles); err != nil {
				return nil, err
			}
			if err := pp.labelFiles("service "+name, c.LabelFiles); err != nil {
				return nil, err
			}
		}
	}
	if p, err = p.WithServicesEnvironmentResolved(true); err != nil {
		return nil, fmt.Errorf("sandbox: resolve env_file: %w", err)
	}
	if p, err = p.WithServicesLabelsResolved(true); err != nil {
		return nil, fmt.Errorf("sandbox: resolve label_file: %w", err)
	}
	return p, nil
}

// harnessSpec describes the containers the sandbox adds to every project.
type harnessSpec struct {
	BuildDir       string // build context holding toolbox/ and ztproxy/
	ProxyImage     string // also runs the OOB sink
	ToolboxImage   string // also runs the victim browser
	ProxyLimits    Limits // the proxy and the OOB sink
	AttackerLimits Limits
	OracleLimits   Limits
}

// rewriteOptions controls rewrite.
type rewriteOptions struct {
	ProjectName string
	Roots       []string // local build/secret/env paths must stay inside one of these
	Limits      Limits   // per-container cap for target services
	// AddCaps opts individual target services/jobs into re-granted
	// capabilities and a relaxed no-new-privileges, keyed by name. Every
	// capability must be in safeAddCaps; see Config.AddCaps.
	AddCaps      map[string][]string
	EntryService string // optional; detected from published ports if empty
	EntryPort    int    // optional; detected if zero
	SecretsDir   string // where environment-backed secrets are materialised
	Harness      harnessSpec
}

// entrypoint is the target service the proxy forwards to.
type entrypoint struct {
	Service string // compose service that serves HTTP
	Host    string // DNS name on the target network (differs for network_mode: service:X)
	Port    int
}

func (e entrypoint) upstreamURL() string {
	return "http://" + e.Host + ":" + strconv.Itoa(e.Port)
}

// rewriteResult is the safety-rewritten project plus what was learned on the
// way.
type rewriteResult struct {
	Project        *types.Project
	Entry          entrypoint
	TargetServices []string // the target's own services, sorted (excludes the harness)
	Changes        []string // human-readable record of every dangerous setting removed
	// CapGrants records every per-service capability opt-in the rewrite
	// applied (which service, which allowlisted caps, and that
	// no-new-privileges was relaxed for it), so a reviewer can see exactly
	// where the default hardening was weakened. Empty when no service opted in.
	CapGrants []string
	// SecretFiles maps a path under SecretsDir to the value of an
	// environment-backed secret; the caller writes them before compose
	// runs.
	SecretFiles map[string][]byte
}

// rewrite strips everything from p that could reach the host or the internet
// or escalate privilege, puts every target container on the internal target
// network, applies resource limits, and injects the harness containers (see
// injectHarness). It mutates p.
//
// The rule is allowlist-shaped where it can be: volumes keep only volume,
// tmpfs and image mounts; namespaces keep only private/service-scoped modes;
// every container gets cap_drop ALL and no-new-privileges. Settings that cannot
// be made safe by stripping (a host-side provider plugin, model runner, build
// contexts or secret files outside the source tree) are an error rather than a
// silent change, because dropping them would boot something other than the
// app the operator pointed at.
func rewrite(p *types.Project, o rewriteOptions) (*rewriteResult, error) {
	// Validate the per-service capability opt-in before anything else: every
	// named target must exist (a typo in the harness spec fails loudly rather
	// than silently granting nothing), and every capability must be in the
	// safeAddCaps allowlist (a dangerous cap is refused even if named). The
	// normalised, sorted result is what the rewrite and the record use.
	addCaps := map[string][]string{}
	for _, name := range sortedKeys(o.AddCaps) {
		if _, okS := p.Services[name]; !okS {
			if _, okJ := p.Jobs[name]; !okJ {
				return nil, fmt.Errorf("sandbox: capability opt-in names %q, which is not a target service or job", name)
			}
		}
		caps := make([]string, 0, len(o.AddCaps[name]))
		for _, c := range o.AddCaps[name] {
			n := normalizeCap(c)
			if !safeAddCaps[n] {
				return nil, fmt.Errorf("sandbox: capability %q may not be re-added to service %q (allowed: %s)", c, name, strings.Join(sortedKeys(safeAddCaps), ", "))
			}
			if !slices.Contains(caps, n) {
				caps = append(caps, n)
			}
		}
		slices.Sort(caps)
		if len(caps) > 0 {
			addCaps[name] = caps
		}
	}
	o.AddCaps = addCaps
	if len(p.Models) > 0 {
		return nil, errors.New("sandbox: top-level models run on the host's model runner and cannot be sandboxed")
	}
	// Disabled (profile-gated) services and jobs are not written out, so a
	// reference to one would resolve to whatever the rewritten file defines
	// under that name: the reservation covers them too.
	names := slices.Concat(sortedKeys(p.Services), sortedKeys(p.Jobs), sortedKeys(p.DisabledServices), sortedKeys(p.DisabledJobs))
	for _, name := range names {
		if reservedName(name) {
			return nil, fmt.Errorf("sandbox: %q uses the reserved %q prefix", name, reservedPrefix)
		}
		// Service names reach the docker compose command line (Reset);
		// compose-go accepts names such as "--remove-orphans".
		if !serviceNamePattern.MatchString(name) {
			return nil, fmt.Errorf("sandbox: service name %q must start with a letter or digit", name)
		}
	}

	entry, err := detectEntry(p, o.EntryService, o.EntryPort)
	if err != nil {
		return nil, err
	}

	r := &rewriter{o: o, paths: newPathPolicy(o.Roots), workDir: p.WorkingDir, images: builtImageRenames(p, o.ProjectName), services: map[string]bool{}}
	for name := range p.Services {
		r.services[name] = true
	}

	targets := sortedKeys(p.Services)
	for _, name := range targets {
		svc := p.Services[name]
		if err := r.service(&svc); err != nil {
			return nil, err
		}
		p.Services[name] = svc
	}
	for _, name := range sortedKeys(p.Jobs) {
		job := p.Jobs[name]
		caps, optedIn := r.capsFor(name)
		if optedIn {
			r.grant("job", name, caps)
		}
		if err := r.workload("job "+name, &job.ContainerSpec, &job.WorkloadSpec, caps, optedIn); err != nil {
			return nil, err
		}
		p.Jobs[name] = job
	}
	r.volumes(p)
	secretFiles, err := r.fileObjects(p)
	if err != nil {
		return nil, err
	}

	p.Name = o.ProjectName
	p.Networks = types.Networks{}
	for _, key := range sandboxNetworks {
		p.Networks[key] = sandboxNetwork()
	}
	injectHarness(p, o.Harness, entry)

	return &rewriteResult{Project: p, Entry: entry, TargetServices: targets, Changes: r.changes, CapGrants: r.grants, SecretFiles: secretFiles}, nil
}

type rewriter struct {
	o        rewriteOptions
	paths    pathPolicy
	services map[string]bool // the target's own services (the harness is added later)
	workDir  string
	images   map[string]string // built image name -> project-scoped name
	changes  []string
	grants   []string // per-service capability opt-ins applied (see rewriteResult.CapGrants)
}

func (r *rewriter) changef(where, format string, args ...any) {
	r.changes = append(r.changes, where+": "+fmt.Sprintf(format, args...))
}

// capsFor returns the normalised, sorted capabilities opted in for a service
// or job name, and whether that name opted in at all. An opted-in workload
// gets those caps re-added and no-new-privileges relaxed; every other workload
// keeps cap_drop: ALL and no-new-privileges.
func (r *rewriter) capsFor(name string) (caps []string, optedIn bool) {
	caps, optedIn = r.o.AddCaps[name]
	return caps, optedIn && len(caps) > 0
}

// grant records one applied opt-in for the run record. kind is "service" or
// "job".
func (r *rewriter) grant(kind, name string, caps []string) {
	r.grants = append(r.grants, fmt.Sprintf(
		"%s %s: granted cap_add %v and relaxed no-new-privileges via the harness-spec opt-in "+
			"(network, port, mount and resource isolation unchanged)", kind, name, caps))
}

func (r *rewriter) service(svc *types.ServiceConfig) error {
	where := "service " + svc.Name
	if svc.Provider != nil {
		return fmt.Errorf("sandbox: %s: provider services run a host-side plugin and cannot be sandboxed", where)
	}
	if svc.ContainerName != "" {
		// Fixed names collide across runs and escape the project namespace
		// that Teardown and Reset rely on.
		r.changef(where, "removed container_name %q", svc.ContainerName)
		svc.ContainerName = ""
	}
	if len(svc.ExternalLinks) > 0 {
		r.changef(where, "removed external_links %v", svc.ExternalLinks)
		svc.ExternalLinks = nil
	}
	for _, l := range svc.Links {
		name, alias, _ := strings.Cut(l, ":")
		if !r.services[name] {
			return fmt.Errorf("sandbox: %s: links %q does not name one of the target's services", where, l)
		}
		if reservedName(alias) {
			return fmt.Errorf("sandbox: %s: links %q uses the reserved %q prefix", where, l, reservedPrefix)
		}
	}
	if svc.Net != "" {
		r.changef(where, "removed legacy net %q", svc.Net)
		svc.Net = ""
	}
	if svc.Develop != nil {
		r.changef(where, "removed develop (host file sync)")
		svc.Develop = nil
	}
	for i := range svc.PostStart {
		r.hook(where+" post_start", &svc.PostStart[i])
	}
	for i := range svc.PreStop {
		r.hook(where+" pre_stop", &svc.PreStop[i])
	}
	caps, optedIn := r.capsFor(svc.Name)
	if optedIn {
		r.grant("service", svc.Name, caps)
	}
	for i := range svc.PreStart {
		hw := where + " pre_start"
		if err := r.container(hw, &svc.PreStart[i].ContainerSpec, r.o.Limits, caps, optedIn); err != nil {
			return err
		}
		attachTarget(&svc.PreStart[i].ContainerSpec, r, hw)
	}
	r.deploy(where, svc)
	return r.workload(where, &svc.ContainerSpec, &svc.WorkloadSpec, caps, optedIn)
}

func (r *rewriter) hook(where string, h *types.ServiceHook) {
	if h.Privileged {
		r.changef(where, "removed privileged")
		h.Privileged = false
	}
	h.Environment = r.environment(where, h.Environment)
}

// workload hardens the parts shared by services and jobs. addCaps and relaxNNP
// carry the workload's per-service opt-in (empty/false for a workload that did
// not opt in).
func (r *rewriter) workload(where string, c *types.ContainerSpec, w *types.WorkloadSpec, addCaps []string, relaxNNP bool) error {
	for _, dep := range sortedKeys(w.DependsOn) {
		if reservedName(dep) {
			return fmt.Errorf("sandbox: %s: depends_on %q names a sandbox harness service", where, dep)
		}
	}
	if len(w.Ports) > 0 {
		r.changef(where, "removed %d published port(s)", len(w.Ports))
		w.Ports = nil
	}
	if w.Build != nil {
		if err := r.build(where, w.Build); err != nil {
			return err
		}
		if c.Image != "" {
			// Let compose name the image <project>-<service> so the build
			// cannot overwrite an arbitrary local tag (such as a base image
			// the sandbox's own images build FROM).
			r.changef(where, "built image renamed from %q to the project-scoped default", c.Image)
			c.Image = ""
		}
	} else if renamed, ok := r.images[c.Image]; ok {
		c.Image = renamed
	}
	if err := r.container(where, c, r.o.Limits, addCaps, relaxNNP); err != nil {
		return err
	}
	attachTarget(c, r, where)
	return nil
}

// container applies the per-container rules. It is shared by services, jobs,
// pre_start hooks and the injected harness containers. addCaps are the
// allowlisted capabilities re-granted after cap_drop: ALL (nil for a
// non-opted-in workload and for every harness container); relaxNNP drops
// no-new-privileges for an opted-in service only.
func (r *rewriter) container(where string, c *types.ContainerSpec, lim Limits, addCaps []string, relaxNNP bool) error {
	if len(c.Models) > 0 {
		return fmt.Errorf("sandbox: %s: models run on the host's model runner and cannot be sandboxed", where)
	}
	// Names the container answers to or resolves locally stay out of the
	// harness's namespace (see reservedPrefix).
	for _, f := range [][2]string{{"hostname", c.Hostname}, {"domainname", c.DomainName}} {
		if reservedName(f[1]) {
			return fmt.Errorf("sandbox: %s: %s %q uses the reserved %q prefix", where, f[0], f[1], reservedPrefix)
		}
	}
	for _, name := range sortedKeys(c.ExtraHosts) {
		if reservedName(name) {
			return fmt.Errorf("sandbox: %s: extra_hosts entry %q uses the reserved %q prefix", where, name, reservedPrefix)
		}
	}
	if c.UseAPISocket {
		r.changef(where, "removed use_api_socket (would mount the Docker API socket)")
		c.UseAPISocket = false
	}
	if c.Privileged {
		r.changef(where, "removed privileged")
		c.Privileged = false
	}
	// cap_drop: ALL always holds; an opted-in service then gets back exactly
	// the allowlisted caps (already normalised and validated in rewrite). Any
	// cap the compose file itself asked for is discarded first, so the only
	// caps a container can hold are the ones the opt-in re-grants.
	if len(c.CapAdd) > 0 {
		r.changef(where, "removed cap_add %v", c.CapAdd)
	}
	c.CapAdd = slices.Clone(addCaps)
	c.CapDrop = []string{"ALL"}

	// security_opt is rebuilt from scratch, so a target can never keep
	// seccomp=unconfined, apparmor=unconfined or a custom label. A non-opted-in
	// workload gets no-new-privileges; an opted-in service gets no security_opt
	// at all, which drops no-new-privileges (so a setuid-helper entrypoint can
	// run) while the daemon's default seccomp and AppArmor profiles still apply.
	if len(c.SecurityOpt) > 0 && !slices.Equal(c.SecurityOpt, []string{"no-new-privileges:true"}) {
		r.changef(where, "replaced security_opt %v", c.SecurityOpt)
	}
	if relaxNNP {
		c.SecurityOpt = nil
	} else {
		c.SecurityOpt = []string{"no-new-privileges:true"}
	}

	// A service-scoped mode or volumes_from shares another container's
	// namespace or volumes. It may only name one of the target's own
	// services: a pre_start hook joining the proxy's pid namespace could
	// forge evidence, and one joining its network would sit on the attack
	// network. (compose-go checks service references at service level
	// only, not inside hooks.) container:<name> modes are stripped below.
	for _, m := range [][2]string{
		{"network_mode", c.NetworkMode}, {"pid", c.Pid}, {"ipc", c.Ipc},
		{"uts", c.Uts}, {"userns_mode", c.UserNSMode}, {"cgroup", c.Cgroup},
	} {
		if ref, ok := strings.CutPrefix(m[1], types.ServicePrefix); ok && !r.services[ref] {
			return fmt.Errorf("sandbox: %s: %s %q does not name one of the target's services", where, m[0], m[1])
		}
	}
	c.NetworkMode = r.keepMode(where, "network_mode", c.NetworkMode, "none")
	c.Pid = r.keepMode(where, "pid", c.Pid)
	c.Ipc = r.keepMode(where, "ipc", c.Ipc, "private", "shareable", "none")
	c.Uts = r.keepMode(where, "uts", c.Uts)
	c.UserNSMode = r.keepMode(where, "userns_mode", c.UserNSMode)
	c.Cgroup = r.keepMode(where, "cgroup", c.Cgroup, "private")
	if c.CgroupParent != "" {
		r.changef(where, "removed cgroup_parent %q", c.CgroupParent)
		c.CgroupParent = ""
	}

	if len(c.Devices) > 0 || len(c.DeviceCgroupRules) > 0 || len(c.Gpus) > 0 {
		r.changef(where, "removed device access (devices/device_cgroup_rules/gpus)")
		c.Devices, c.DeviceCgroupRules, c.Gpus = nil, nil, nil
	}

	var vols []types.ServiceVolumeConfig
	for _, v := range c.Volumes {
		switch v.Type {
		case types.VolumeTypeVolume, types.VolumeTypeTmpfs, types.VolumeTypeImage:
			vols = append(vols, v)
		default:
			r.changef(where, "removed %s mount %s -> %s", v.Type, v.Source, v.Target)
		}
	}
	c.Volumes = vols
	if c.VolumeDriver != "" {
		r.changef(where, "removed volume_driver %q", c.VolumeDriver)
		c.VolumeDriver = ""
	}
	var from []string
	for _, f := range c.VolumesFrom {
		if strings.HasPrefix(f, "container:") {
			r.changef(where, "removed volumes_from %q", f)
			continue
		}
		if svc, _, _ := strings.Cut(f, ":"); !r.services[svc] {
			return fmt.Errorf("sandbox: %s: volumes_from %q does not name one of the target's services", where, f)
		}
		from = append(from, f)
	}
	c.VolumesFrom = from

	// Logging drivers run in the daemon, on the host network: a syslog/gelf/
	// fluentd endpoint would be an egress channel for container output.
	if c.Logging != nil || c.LogDriver != "" || len(c.LogOpt) > 0 {
		r.changef(where, "removed logging driver configuration")
		c.Logging, c.LogDriver, c.LogOpt = nil, "", nil
	}
	c.ExtraHosts = r.stripHostGateway(where, c.ExtraHosts)

	if c.OomKillDisable {
		r.changef(where, "removed oom_kill_disable")
		c.OomKillDisable = false
	}
	if c.OomScoreAdj < 0 {
		r.changef(where, "removed negative oom_score_adj %d", c.OomScoreAdj)
		c.OomScoreAdj = 0
	}
	mem := capValue(lim.MemoryBytes, int64(c.MemLimit))
	c.MemLimit = types.UnitBytes(mem)
	c.MemSwapLimit = types.UnitBytes(mem) // no swap beyond the memory cap
	if int64(c.MemReservation) > mem {
		c.MemReservation = types.UnitBytes(mem)
	}
	c.PidsLimit = capValue(lim.Pids, c.PidsLimit)

	c.Environment = r.environment(where, c.Environment)

	// loadProject already checked and resolved services' env_file and
	// label_file into environment/labels. Anything left (jobs) is checked
	// again here, then dropped so compose does not read it at `up` time.
	if err := r.paths.envFiles(where, c.EnvFiles); err != nil {
		return err
	}
	if err := r.paths.labelFiles(where, c.LabelFiles); err != nil {
		return err
	}
	c.EnvFiles, c.LabelFiles = nil, nil
	return nil
}

// proxyEnvKeys are the variables the docker CLI injects into every container
// it creates from the operator's ~/.docker/config.json `proxies` setting
// (values can embed proxy credentials). Service environment wins over that
// setting, so pinning them here keeps the operator's values out.
var proxyEnvKeys = []string{
	"HTTP_PROXY", "HTTPS_PROXY", "FTP_PROXY", "NO_PROXY", "ALL_PROXY",
	"http_proxy", "https_proxy", "ftp_proxy", "no_proxy", "all_proxy",
}

// environment drops variables with no value (`environment: [FOO]`), which
// docker compose would fill from its own process environment at `up` time,
// i.e. the host, and pins every proxy variable the compose file does not set
// itself to the empty string.
func (r *rewriter) environment(where string, env types.MappingWithEquals) types.MappingWithEquals {
	for _, k := range sortedKeys(env) {
		if env[k] == nil {
			r.changef(where, "removed unset environment variable %s (would be read from the host environment)", k)
			delete(env, k)
		}
	}
	if env == nil {
		env = types.MappingWithEquals{}
	}
	for _, k := range proxyEnvKeys {
		if _, ok := env[k]; !ok {
			empty := ""
			env[k] = &empty
		}
	}
	return env
}

// keepMode returns mode if it is empty, service-scoped ("service:x", already
// checked to name a target service) or in allowed; anything else (host,
// container:x, ...) is stripped to the default.
func (r *rewriter) keepMode(where, field, mode string, allowed ...string) string {
	if mode == "" || strings.HasPrefix(mode, "service:") || slices.Contains(allowed, mode) {
		return mode
	}
	r.changef(where, "removed %s %q", field, mode)
	return ""
}

func (r *rewriter) stripHostGateway(where string, hosts types.HostsList) types.HostsList {
	if len(hosts) == 0 {
		return hosts
	}
	out := types.HostsList{}
	for name, ips := range hosts {
		if slices.Contains(ips, "host-gateway") {
			r.changef(where, "removed extra_hosts entry %s:host-gateway", name)
			continue
		}
		out[name] = ips
	}
	return out
}

// deploy clamps resource limits to the same values set on the container spec
// (compose rejects differing mem_limit/deploy limits) and drops device
// reservations.
func (r *rewriter) deploy(where string, svc *types.ServiceConfig) {
	d := svc.Deploy
	if d == nil {
		return
	}
	mem := capValue(r.o.Limits.MemoryBytes, int64(svc.MemLimit))
	pids := capValue(r.o.Limits.Pids, svc.PidsLimit)
	if l := d.Resources.Limits; l != nil {
		mem = capValue(mem, int64(l.MemoryBytes))
		pids = capValue(pids, l.Pids)
		l.MemoryBytes, l.Pids = types.UnitBytes(mem), pids
		if len(l.Devices) > 0 || len(l.GenericResources) > 0 {
			r.changef(where, "removed deploy limit devices")
			l.Devices, l.GenericResources = nil, nil
		}
	}
	if rs := d.Resources.Reservations; rs != nil {
		if len(rs.Devices) > 0 || len(rs.GenericResources) > 0 {
			r.changef(where, "removed deploy device reservations")
			rs.Devices, rs.GenericResources = nil, nil
		}
		if int64(rs.MemoryBytes) > mem {
			rs.MemoryBytes = types.UnitBytes(mem)
		}
	}
	// Feed the tighter deploy values back so container() sets matching ones.
	svc.MemLimit, svc.PidsLimit = types.UnitBytes(mem), pids
}

func (r *rewriter) build(where string, b *types.BuildConfig) error {
	where += " build"
	local := false
	if p, ok := r.localContext(b.Context); ok {
		local = true
		if err := r.checkPath(where, "context", p); err != nil {
			return err
		}
	}
	if b.Dockerfile != "" && local {
		df := b.Dockerfile
		if !filepath.IsAbs(df) {
			df = filepath.Join(b.Context, df)
		}
		if err := r.checkPath(where, "dockerfile", df); err != nil {
			return err
		}
	}
	for _, name := range sortedKeys(b.AdditionalContexts) {
		if p, ok := r.localContext(b.AdditionalContexts[name]); ok {
			if err := r.checkPath(where, "additional_context "+name, p); err != nil {
				return err
			}
		}
	}
	// Image builds keep network access (the default build network) so
	// dependencies install; only host networking is removed.
	if b.Network == "host" {
		r.changef(where, "removed network: host")
		b.Network = ""
	}
	if b.Privileged {
		r.changef(where, "removed privileged")
		b.Privileged = false
	}
	if len(b.Entitlements) > 0 {
		r.changef(where, "removed entitlements %v", b.Entitlements)
		b.Entitlements = nil
	}
	if len(b.SSH) > 0 {
		r.changef(where, "removed ssh (would forward the host's SSH agent/keys)")
		b.SSH = nil
	}
	if len(b.CacheFrom) > 0 || len(b.CacheTo) > 0 {
		r.changef(where, "removed cache_from/cache_to (may read or write host paths)")
		b.CacheFrom, b.CacheTo = nil, nil
	}
	if len(b.Tags) > 0 {
		r.changef(where, "removed extra image tags %v", b.Tags)
		b.Tags = nil
	}
	b.ExtraHosts = r.stripHostGateway(where, b.ExtraHosts)
	for _, k := range sortedKeys(b.Args) {
		if b.Args[k] == nil {
			r.changef(where, "removed unset build arg %s (would be read from the host environment)", k)
			delete(b.Args, k)
		}
	}
	// The docker CLI also passes the operator's config.json `proxies` as
	// build args, where the target's RUN steps could read them (with any
	// credentials) while the build has network access. An explicit arg
	// wins, so pin the ones the compose file does not set.
	if b.Args == nil {
		b.Args = types.MappingWithEquals{}
	}
	for _, k := range proxyEnvKeys {
		if _, ok := b.Args[k]; !ok {
			empty := ""
			b.Args[k] = &empty
		}
	}
	return nil
}

// localContext reports whether a build context value names a local path, and
// returns that path. Remote contexts (git/http URLs), docker-image:// and
// service: references are not local. oci-layout:// carries a local path.
func (r *rewriter) localContext(v string) (string, bool) {
	if v == "" {
		return "", false
	}
	if p, ok := strings.CutPrefix(v, "oci-layout://"); ok {
		// oci-layout://<path>[:<tag>][@<digest>]
		if i := strings.LastIndexByte(p, '@'); i >= 0 {
			p = p[:i]
		}
		if i := strings.LastIndexByte(p, ':'); i > strings.LastIndexByte(p, '/') {
			p = p[:i]
		}
		v = p
	} else {
		if strings.Contains(v, "://") || strings.HasPrefix(v, types.ServicePrefix) {
			return "", false
		}
		for _, remote := range []string{"github.com/", "git@"} {
			if strings.HasPrefix(v, remote) {
				return "", false
			}
		}
	}
	if !filepath.IsAbs(v) {
		v = filepath.Join(r.workDir, v)
	}
	return v, true
}

// volumes turns every top-level volume into a plain, project-scoped local
// volume: no driver or driver_opts (a local-driver bind or NFS mount reaches
// the host or the network), not external, no global name.
func (r *rewriter) volumes(p *types.Project) {
	for _, name := range sortedKeys(p.Volumes) {
		v := p.Volumes[name]
		where := "volume " + name
		if v.Driver != "" && v.Driver != "local" {
			r.changef(where, "removed driver %q", v.Driver)
		}
		if len(v.DriverOpts) > 0 {
			r.changef(where, "removed driver_opts")
		}
		if v.External {
			r.changef(where, "made project-local (was external)")
		}
		if v.Name != "" && v.Name != r.o.ProjectName+"_"+name {
			r.changef(where, "removed global name %q", v.Name)
		}
		p.Volumes[name] = types.VolumeConfig{Labels: v.Labels}
	}
}

// fileObjects checks that file-backed secrets and configs come from inside the
// source tree (anything else would copy a host file into the sandbox), and
// pins environment-backed ones to their value in the project environment. Left
// as an `environment:` reference, docker compose would read the value from its
// own process environment, i.e. the host. Configs take the value inline; the
// compose schema does not allow inline secret content, so a secret's value is
// returned for the caller to write under SecretsDir and referenced by file.
//
// Every secret and config name must be a single safe path element: an
// environment-backed secret's name is joined onto SecretsDir, and compose
// uses the names as default mount targets inside containers.
func (r *rewriter) fileObjects(p *types.Project) (map[string][]byte, error) {
	for _, name := range slices.Concat(sortedKeys(p.Secrets), sortedKeys(p.Configs)) {
		if !serviceNamePattern.MatchString(name) {
			return nil, fmt.Errorf("sandbox: secret or config name %q must be a single path element of letters, digits, '.', '_' or '-', starting with a letter or digit", name)
		}
	}
	files := map[string][]byte{}
	for _, name := range sortedKeys(p.Secrets) {
		s := p.Secrets[name]
		switch {
		case s.File != "":
			if err := r.checkPath("secret "+name, "file", s.File); err != nil {
				return nil, err
			}
		case s.Environment != "":
			if r.o.SecretsDir == "" {
				return nil, fmt.Errorf("sandbox: secret %s: environment-backed secrets need a secrets directory", name)
			}
			path := filepath.Join(r.o.SecretsDir, name)
			files[path] = []byte(p.Environment[s.Environment])
			s.File, s.Environment, s.Content = path, "", ""
		}
		p.Secrets[name] = s
	}
	for _, name := range sortedKeys(p.Configs) {
		c := p.Configs[name]
		switch {
		case c.File != "":
			if err := r.checkPath("config "+name, "file", c.File); err != nil {
				return nil, err
			}
		case c.Environment != "":
			c.Content, c.Environment = p.Environment[c.Environment], ""
		}
		p.Configs[name] = c
	}
	return files, nil
}

// checkPath fails unless path is a regular file or directory inside the
// source tree (see pathPolicy.check).
func (r *rewriter) checkPath(where, what, path string) error {
	if err := r.paths.check(path); err != nil {
		return fmt.Errorf("sandbox: %s: %s %q %w", where, what, path, err)
	}
	return nil
}

// attachTarget puts a container on the internal target network only, keeping
// any aliases it declared on its original networks so service discovery inside
// the app still works. Containers sharing another service's namespace or with
// networking disabled get no networks of their own.
func attachTarget(c *types.ContainerSpec, r *rewriter, where string) {
	if c.NetworkMode == "none" || strings.HasPrefix(c.NetworkMode, "service:") {
		c.Networks = nil
		return
	}
	var aliases []string
	for _, name := range sortedKeys(c.Networks) {
		n := c.Networks[name]
		if n == nil {
			continue
		}
		for _, a := range n.Aliases {
			if reservedName(a) {
				r.changef(where, "removed reserved alias %q", a)
				continue
			}
			if !slices.Contains(aliases, a) {
				aliases = append(aliases, a)
			}
		}
	}
	c.Networks = map[string]*types.ServiceNetworkConfig{netTarget: {Aliases: aliases}}
}

// injectHarness adds the harness containers:
//
//   - zt-proxy, the logging proxy, on all three networks, aliased zt-target on
//     the attack and oracle sides;
//   - zt-attacker, the agent's toolbox, on the attack network only;
//   - zt-oob, the out-of-band sink, on the target network only, so only
//     target services can reach it;
//   - zt-oracle, the victim browser and the oracle's request path, on the
//     oracle network only, so it reaches nothing but the proxy.
//
// All get the same container hardening as the target and pull_policy: never,
// so they are only ever the images built from the embedded Dockerfiles. zt-oob
// and zt-oracle reuse the proxy and toolbox images by tag rather than building
// them a second time; `compose build` has built both before anything is
// created.
func injectHarness(p *types.Project, h harnessSpec, entry entrypoint) {
	r := &rewriter{} // the harness has nothing to strip; reuse the rules
	initTrue := true

	proxy := types.ServiceConfig{Name: svcProxy}
	proxy.Image = h.ProxyImage
	proxy.PullPolicy = types.PullPolicyNever
	proxy.Build = &types.BuildConfig{Context: h.BuildDir, Dockerfile: "ztproxy/Dockerfile"}
	proxy.Command = types.ShellCommand{
		"serve", "-listen", ":" + strconv.Itoa(proxyPort),
		"-upstream", entry.upstreamURL(), "-log", proxyLogPath,
	}
	_ = r.container("service "+svcProxy, &proxy.ContainerSpec, h.ProxyLimits, nil, false)
	proxy.Networks = map[string]*types.ServiceNetworkConfig{
		netAttack: {Aliases: []string{proxyAlias}},
		netTarget: {},
		netOracle: {Aliases: []string{proxyAlias}},
	}

	attacker := types.ServiceConfig{Name: svcAttacker}
	attacker.Image = h.ToolboxImage
	attacker.PullPolicy = types.PullPolicyNever
	attacker.Build = &types.BuildConfig{Context: h.BuildDir, Dockerfile: "toolbox/Dockerfile"}
	attacker.Command = types.ShellCommand{"sleep", "infinity"}
	attacker.Init = &initTrue // reap exec'd tool processes, forward SIGTERM
	_ = r.container("service "+svcAttacker, &attacker.ContainerSpec, h.AttackerLimits, nil, false)
	attacker.Networks = map[string]*types.ServiceNetworkConfig{netAttack: {}}

	oob := types.ServiceConfig{Name: svcOOB}
	oob.Image = h.ProxyImage
	oob.PullPolicy = types.PullPolicyNever
	oob.Command = types.ShellCommand{
		"oob", "-listen", ":" + strconv.Itoa(oobPort), "-log", oobLogPath, "-control", oobControlPath,
		"-max-records", strconv.Itoa(oobMaxRecords), "-max-field", strconv.Itoa(oobMaxField),
		"-max-rotations", strconv.Itoa(oobMaxRotations), "-max-conns", strconv.Itoa(oobMaxConns),
	}
	_ = r.container("service "+svcOOB, &oob.ContainerSpec, h.ProxyLimits, nil, false)
	oob.Networks = map[string]*types.ServiceNetworkConfig{netTarget: {Aliases: []string{oobAlias}}}

	oracle := types.ServiceConfig{Name: svcOracle}
	oracle.Image = h.ToolboxImage
	oracle.PullPolicy = types.PullPolicyNever
	oracle.Command = chromeCommand()
	oracle.Init = &initTrue // reap Chrome's children and exec'd pipes
	_ = r.container("service "+svcOracle, &oracle.ContainerSpec, h.OracleLimits, nil, false)
	oracle.Networks = map[string]*types.ServiceNetworkConfig{netOracle: {}}

	for _, svc := range []types.ServiceConfig{proxy, attacker, oob, oracle} {
		p.Services[svc.Name] = svc
	}
}

// chromeFlags start the victim browser in zt-oracle.
//
// --no-sandbox: the container leaves Chrome no way to build its own sandbox.
// cap_drop: ALL and Docker's default seccomp profile deny the user and PID
// namespaces its namespace sandbox needs, and no-new-privileges disables the
// setuid helper. The container is the sandbox instead: no capabilities,
// no-new-privileges, memory and pids limits, and a network on which the only
// peer is the logging proxy, which forwards only to the target entrypoint.
//
// DevTools listens on the container's loopback only; the host reaches it with
// `ztproxy pipe` over docker exec (see DialBrowser).
var chromeFlags = []string{
	"--headless",
	"--disable-gpu",
	"--disable-dev-shm-usage", // the container's /dev/shm is Docker's small default
	"--no-sandbox",
	"--remote-debugging-address=127.0.0.1",
	"--remote-debugging-port=9222",
	"--no-first-run",
	"--no-default-browser-check",
	"--disable-background-networking",
	"--disable-component-update",
	"--disable-sync",
	"--disable-extensions",
}

// chromeCommand runs Chrome under a minimal supervisor loop: whenever the
// browser exits or crashes, it is started again a second later on a fresh,
// empty profile directory (also its HOME), so a page that crashes Chrome in
// the middle of a phase costs that one visit, not the browser for the rest
// of the phase. init: true (tini) reaps Chrome's helper processes. Chrome
// runs in a session of its own (setsid), so a signal it sends to its own
// process group cannot reach the loop. The profile directory is removed only
// when mktemp created it.
//
// The loop is a convenience, not a security boundary: it runs as the same
// user as Chrome (the image's only user), so a page that compromised Chrome
// could kill it or tamper with it. Isolation between phases comes from
// replacing the whole container at every browser reset (replaceOracle),
// which nothing inside it can survive.
func chromeCommand() types.ShellCommand {
	const loop = `while :; do if d=$(mktemp -d /tmp/zt-chrome.XXXXXX); then ` +
		`HOME="$d" setsid -w chromium-headless-shell "$@" --user-data-dir="$d" about:blank; rm -rf -- "$d"; fi; sleep 1; done`
	return append(types.ShellCommand{"/bin/sh", "-c", loop, "zt-chrome"}, chromeFlags...)
}

// detectEntry picks the service and port the proxy forwards to. An explicit
// service/port wins; otherwise the single service that publishes ports is the
// entrypoint. Several candidates is an error, not a guess: forwarding to the
// database instead of the web app would silently invalidate the whole run.
func detectEntry(p *types.Project, service string, port int) (entrypoint, error) {
	if service == "" {
		var candidates []string
		for _, name := range sortedKeys(p.Services) {
			if len(p.Services[name].Ports) > 0 {
				candidates = append(candidates, name)
			}
		}
		switch len(candidates) {
		case 1:
			service = candidates[0]
		case 0:
			return entrypoint{}, errors.New("sandbox: cannot find the target entrypoint: no service publishes a port; set Config.EntryService and Config.EntryPort")
		default:
			return entrypoint{}, fmt.Errorf("sandbox: cannot pick the target entrypoint: services %s all publish ports; set Config.EntryService", strings.Join(candidates, ", "))
		}
	}
	svc, ok := p.Services[service]
	if !ok {
		return entrypoint{}, fmt.Errorf("sandbox: entry service %q is not in the compose file", service)
	}
	if port == 0 {
		port = firstPort(svc)
	}
	if port <= 0 || port > 65535 {
		return entrypoint{}, fmt.Errorf("sandbox: cannot determine the port of entry service %q; set Config.EntryPort", service)
	}
	host := service
	switch mode := svc.NetworkMode; {
	case mode == "none":
		return entrypoint{}, fmt.Errorf("sandbox: entry service %q has network_mode: none", service)
	case strings.HasPrefix(mode, "service:"):
		host = strings.TrimPrefix(mode, "service:")
	}
	return entrypoint{Service: service, Host: host, Port: port}, nil
}

// firstPort returns the container-side port of the first published port, or
// failing that the first exposed port.
func firstPort(svc types.ServiceConfig) int {
	if len(svc.Ports) > 0 {
		return int(svc.Ports[0].Target)
	}
	for _, e := range svc.Expose {
		num, _, _ := strings.Cut(e, "/")
		num, _, _ = strings.Cut(num, "-")
		if n, err := strconv.Atoi(num); err == nil {
			return n
		}
	}
	return 0
}

// builtImageRenames maps each image name a built service would have tagged to
// compose's project-scoped default (<project>-<service>), so a non-built
// service that reuses a sibling's image keeps working after the rename.
func builtImageRenames(p *types.Project, project string) map[string]string {
	m := map[string]string{}
	for _, name := range sortedKeys(p.Services) {
		if s := p.Services[name]; s.Build != nil && s.Image != "" {
			m[s.Image] = project + "-" + name
		}
	}
	return m
}

// capValue returns the smallest positive value among limit and v; a zero or
// negative v means "unset" and yields limit.
func capValue(limit, v int64) int64 {
	if v > 0 && (limit <= 0 || v < limit) {
		return v
	}
	return limit
}

// marshalProject renders the rewritten project as compose YAML. Values are
// already interpolated, so every remaining "$" is literal; docker compose would
// interpolate the file again, so each is escaped as "$$" (the same thing
// `docker compose config` does).
func marshalProject(p *types.Project) ([]byte, error) {
	out := *p
	if len(p.Jobs) > 0 {
		// compose-go writes each job's name under its key, and docker
		// compose's schema refuses jobs.<name>.name; the key is the name.
		out.Jobs = types.Jobs{}
		for name, j := range p.Jobs {
			j.Name = ""
			out.Jobs[name] = j
		}
	}
	b, err := out.MarshalYAML()
	if err != nil {
		return nil, fmt.Errorf("sandbox: marshal rewritten compose: %w", err)
	}
	return bytes.ReplaceAll(b, []byte("$"), []byte("$$")), nil
}

// writeProject writes the rewritten compose file with owner-only permissions.
func writeProject(path string, p *types.Project) error {
	b, err := marshalProject(p)
	if err != nil {
		return err
	}
	if err := writeNew(path, b, 0o600); err != nil {
		return fmt.Errorf("sandbox: write rewritten compose: %w", err)
	}
	return nil
}

func sortedKeys[M ~map[string]V, V any](m M) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}
