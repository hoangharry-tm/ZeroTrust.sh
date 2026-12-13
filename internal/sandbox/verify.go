package sandbox

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/docker/docker/api/types/container"
	"github.com/docker/docker/api/types/mount"
)

// runtimePolicy is what verifyContainers checks the daemon's actual state
// against. It is deliberately independent of the rewrite: the rewrite decides
// what to ask compose for, and this checks what Docker actually created, so a
// rewrite bug or a compose behaviour change fails closed instead of booting an
// unsafe sandbox.
type runtimePolicy struct {
	project  string
	internal map[string]bool     // network name -> Internal flag, as inspected
	addCaps  map[string][]string // service name -> capabilities that service may hold (opted-in services only)
	roots    []string            // read-only bind sources (compose file secrets) must be inside these
	// proxyEnv holds, per compose service, the non-empty proxy variables
	// (proxyEnvKeys) the rewritten compose file declares. Any other
	// non-empty value was injected by the docker CLI from the operator's
	// config.
	proxyEnv map[string]map[string]string
}

func (p runtimePolicy) net(key string) string { return p.project + "_" + key }

// localLogDrivers write container output on the Docker host only. Anything
// else (syslog, gelf, fluentd, awslogs, ...) sends it from the daemon over the
// host network, which would be an egress channel.
var localLogDrivers = map[string]bool{"": true, "json-file": true, "local": true, "journald": true, "none": true}

// verifyContainers checks every project container. It runs on created, not yet
// started, containers so that nothing the target ships executes before the
// check passes.
func verifyContainers(cs []container.InspectResponse, p runtimePolicy) error {
	if len(cs) == 0 {
		return errors.New("sandbox: no containers were created")
	}
	// Every project container by ID and name, and whether it is part of the
	// harness.
	ids := map[string]bool{}
	for _, c := range cs {
		harness := false
		if c.Config != nil {
			harness = isHarnessService(c.Config.Labels[labelService])
		}
		ids[c.ID] = harness
		ids[strings.TrimPrefix(c.Name, "/")] = harness
	}
	var errs []error
	for _, c := range cs {
		if err := verifyContainer(c, ids, p); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// verifyContainer checks one container. projectIDs maps every project
// container's ID and name to whether it belongs to the harness.
func verifyContainer(c container.InspectResponse, projectIDs map[string]bool, p runtimePolicy) error {
	if c.ContainerJSONBase == nil || c.HostConfig == nil || c.Config == nil {
		return fmt.Errorf("sandbox: container %s: incomplete inspect data", c.ID)
	}
	svc := c.Config.Labels[labelService]
	name := fmt.Sprintf("container %s (service %s)", strings.TrimPrefix(c.Name, "/"), svc)
	if c.Config.Labels[labelProject] != p.project {
		return fmt.Errorf("sandbox: %s: not in project %s", name, p.project)
	}
	h := c.HostConfig
	var bad []string
	fail := func(format string, args ...any) { bad = append(bad, fmt.Sprintf(format, args...)) }

	if h.Privileged {
		fail("privileged")
	}
	if len(h.PortBindings) > 0 || h.PublishAllPorts {
		fail("publishes ports")
	}
	isHarness := isHarnessService(svc)
	// joins checks a reference to another container's namespace or volumes:
	// it must be a project container, and target containers may not reach
	// into the harness (the proxy's pid namespace holds the evidence log; its
	// network namespace is on the attack network; the OOB sink's file is the
	// callback evidence; the oracle container drives the victim browser).
	joins := func(what, ref string) {
		harness, ok := projectIDs[ref]
		switch {
		case !ok:
			fail("%s joins container %s outside the project", what, ref)
		case harness && !isHarness:
			fail("%s joins harness container %s", what, ref)
		}
	}
	for field, mode := range map[string]string{
		"network mode": string(h.NetworkMode), "pid mode": string(h.PidMode), "ipc mode": string(h.IpcMode),
	} {
		if mode == "host" {
			fail("%s host", field)
		}
		if ref, ok := strings.CutPrefix(mode, "container:"); ok {
			joins(field, ref)
		}
	}
	for _, f := range h.VolumesFrom {
		ref, _, _ := strings.Cut(f, ":")
		joins("volumes_from", ref)
	}
	for _, kv := range c.Config.Env {
		k, v, _ := strings.Cut(kv, "=")
		if v != "" && slices.Contains(proxyEnvKeys, k) && p.proxyEnv[svc][k] != v {
			// The value is not printed: it may carry proxy credentials.
			fail("environment sets %s to a value the compose file does not declare", k)
		}
	}
	if h.UTSMode == "host" || h.UsernsMode == "host" || h.CgroupnsMode == "host" {
		fail("host uts/userns/cgroup namespace")
	}
	if h.CgroupParent != "" {
		fail("custom cgroup parent %q", h.CgroupParent)
	}
	if len(h.Devices) > 0 || len(h.DeviceRequests) > 0 || len(h.DeviceCgroupRules) > 0 {
		fail("has device access")
	}
	if !slices.ContainsFunc(h.CapDrop, func(s string) bool { return strings.EqualFold(s, "ALL") }) {
		fail("does not drop all capabilities")
	}
	// Only a target service named in the per-service opt-in may hold caps, and
	// only the ones it opted into; harness containers never may. A missing or
	// empty entry means the service did not opt in. The grant is intersected
	// with the safeAddCaps allowlist here, independently of rewrite.go, so the
	// allowlist is enforced a second time: even if a dangerous capability
	// reached cfg.AddCaps and slipped past the rewrite's gate, this post-boot
	// check still rejects any cap outside the allowlist.
	var allowedCaps []string
	for _, c := range p.addCaps[svc] {
		if n := normalizeCap(c); safeAddCaps[n] {
			allowedCaps = append(allowedCaps, n)
		}
	}
	optedIn := len(allowedCaps) > 0
	if isHarness {
		allowedCaps, optedIn = nil, false
	}
	for _, cp := range h.CapAdd {
		if !slices.Contains(allowedCaps, normalizeCap(cp)) {
			fail("adds capability %s", cp)
		}
	}
	// no-new-privileges is required for every container except an opted-in
	// target service, which relaxes it on purpose. Dropping it never weakens
	// anything else: seccomp, the dropped caps and the network/mount isolation
	// are all enforced independently and checked above.
	if !optedIn && !slices.ContainsFunc(h.SecurityOpt, func(s string) bool { return strings.HasPrefix(s, "no-new-privileges") }) {
		fail("missing no-new-privileges")
	}
	if h.Memory <= 0 || h.PidsLimit == nil || *h.PidsLimit <= 0 {
		fail("missing memory or pids limit")
	}
	// The daemon fills in its default driver; what matters is that container
	// output is written locally, not shipped over the host network.
	if !localLogDrivers[h.LogConfig.Type] {
		fail("network logging driver %q", h.LogConfig.Type)
	}
	for _, eh := range h.ExtraHosts {
		if strings.HasSuffix(eh, "host-gateway") {
			fail("extra host %q", eh)
		}
	}
	// The harness mounts nothing at all: no host path, socket or volume.
	// Target containers may hold only the read-only secret binds checked
	// below.
	if isHarness && (len(h.Binds) > 0 || len(h.Mounts) > 0 || len(c.Mounts) > 0) {
		fail("harness container has mounts")
	}
	// compose passes named volumes through Binds too ("project_data:/data:rw");
	// only an absolute-path source is a host bind.
	for _, b := range h.Binds {
		src, rest, _ := strings.Cut(b, ":")
		_, opts, _ := strings.Cut(rest, ":")
		if strings.HasPrefix(src, "/") && !p.allowedBind(mount.TypeBind, src, slices.Contains(strings.Split(opts, ","), "ro")) {
			fail("binds host path %s", src)
		}
	}
	for _, m := range h.Mounts {
		if m.Type != mount.TypeVolume && m.Type != mount.TypeTmpfs && m.Type != mount.TypeImage && !p.allowedBind(m.Type, m.Source, m.ReadOnly) {
			fail("mounts %s %s", m.Type, m.Source)
		}
	}
	for _, m := range c.Mounts {
		if m.Type != mount.TypeVolume && m.Type != mount.TypeTmpfs && m.Type != mount.TypeImage && !p.allowedBind(m.Type, m.Source, !m.RW) {
			fail("mounts %s %s", m.Type, m.Source)
		}
	}
	if !isHarness {
		for _, n := range claimedNames(c) {
			if reservedName(n) {
				fail("claims the name %q, which uses the reserved %q prefix", n, reservedPrefix)
			}
		}
	}
	bad = append(bad, p.checkNetworks(c, svc)...)

	if len(bad) > 0 {
		slices.Sort(bad)
		return fmt.Errorf("sandbox: %s violates the sandbox policy: %s", name, strings.Join(bad, "; "))
	}
	return nil
}

// claimedNames lists every name a container answers to on its networks or
// resolves for itself: its hostname and domain name, its network aliases and
// DNS names, link aliases and extra hosts entries.
func claimedNames(c container.InspectResponse) []string {
	var names []string
	if c.Config != nil {
		names = append(names, c.Config.Hostname, c.Config.Domainname)
	}
	linkAlias := func(l string) string {
		// "container:alias", or "/container:/linker/alias" in HostConfig.
		_, alias, _ := strings.Cut(l, ":")
		return alias[strings.LastIndexByte(alias, '/')+1:]
	}
	if c.HostConfig != nil {
		for _, l := range c.HostConfig.Links {
			names = append(names, linkAlias(l))
		}
		for _, eh := range c.HostConfig.ExtraHosts {
			// "name:ip" or "name=ip"; a hostname contains neither.
			if i := strings.IndexAny(eh, ":="); i >= 0 {
				eh = eh[:i]
			}
			names = append(names, eh)
		}
	}
	if c.NetworkSettings != nil {
		for _, key := range slices.Sorted(maps.Keys(c.NetworkSettings.Networks)) {
			ep := c.NetworkSettings.Networks[key]
			if ep == nil {
				continue
			}
			names = append(names, ep.Aliases...)
			names = append(names, ep.DNSNames...)
			for _, l := range ep.Links {
				names = append(names, linkAlias(l))
			}
		}
	}
	return names
}

// allowedBind permits only the read-only bind mounts compose uses for
// file-backed secrets and configs, and only of a regular file or directory
// inside the source tree (the rewrite already rejected anything else).
func (p runtimePolicy) allowedBind(t mount.Type, source string, readOnly bool) bool {
	if t != mount.TypeBind || !readOnly || source == "" {
		return false
	}
	return newPathPolicy(p.roots).check(source) == nil
}

// checkNetworks enforces the topology: the proxy on attack, target and
// oracle; the attacker only on attack; the OOB sink only on target; the
// oracle container only on oracle; target containers only on target (or
// sharing a project container's namespace, or with networking disabled).
// Every network must be internal.
func (p runtimePolicy) checkNetworks(c container.InspectResponse, svc string) []string {
	var bad []string
	var got []string
	if c.NetworkSettings != nil {
		for n := range c.NetworkSettings.Networks {
			got = append(got, n)
		}
	}
	slices.Sort(got)
	for _, n := range got {
		if internal, known := p.internal[n]; !known || !internal {
			bad = append(bad, fmt.Sprintf("attached to non-sandbox or non-internal network %s", n))
		}
	}
	mode := string(c.HostConfig.NetworkMode)
	var want []string
	switch {
	case svc == svcProxy:
		want = []string{p.net(netAttack), p.net(netTarget), p.net(netOracle)}
	case svc == svcAttacker:
		want = []string{p.net(netAttack)}
	case svc == svcOOB:
		want = []string{p.net(netTarget)}
	case svc == svcOracle:
		want = []string{p.net(netOracle)}
	case mode == "none" || strings.HasPrefix(mode, "container:"):
		want = nil
	default:
		want = []string{p.net(netTarget)}
	}
	slices.Sort(want)
	if !slices.Equal(got, want) {
		bad = append(bad, fmt.Sprintf("networks %v, want %v", got, want))
	}
	return bad
}
