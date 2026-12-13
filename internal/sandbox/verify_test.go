package sandbox

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/docker/docker/api/types/container"
	"github.com/docker/docker/api/types/mount"
	"github.com/docker/docker/api/types/network"
	"github.com/docker/go-connections/nat"
)

func netName(key string) string { return testProject + "_" + key }

// compliantContainer is what a correctly rewritten service looks like to the
// daemon.
func compliantContainer(id, svc string, nets ...string) container.InspectResponse {
	pids := int64(512)
	mode := container.NetworkMode("none")
	endpoints := map[string]*network.EndpointSettings{}
	for i, n := range nets {
		if i == 0 {
			mode = container.NetworkMode(n)
		}
		endpoints[n] = &network.EndpointSettings{}
	}
	return container.InspectResponse{
		ContainerJSONBase: &container.ContainerJSONBase{
			ID:   id,
			Name: "/" + testProject + "-" + svc + "-1",
			HostConfig: &container.HostConfig{
				CapDrop:     []string{"ALL"},
				SecurityOpt: []string{"no-new-privileges:true"},
				NetworkMode: mode,
				Resources:   container.Resources{Memory: 1 << 30, PidsLimit: &pids},
			},
			State: &container.State{Running: true, Status: "running"},
		},
		Config:          &container.Config{Labels: map[string]string{labelProject: testProject, labelService: svc}},
		NetworkSettings: &container.NetworkSettings{Networks: endpoints},
	}
}

func testPolicy(roots ...string) runtimePolicy {
	return runtimePolicy{
		project:  testProject,
		internal: map[string]bool{netName(netAttack): true, netName(netTarget): true, netName(netOracle): true},
		// No service opts in by default; TestVerifyOptInCaps covers the opt-in.
		addCaps: map[string][]string{},
		roots:   roots,
	}
}

// Addresses of the harness containers in compliantSet.
const (
	testAttackerIP    = "172.30.0.3"
	testOOBIP         = "172.31.0.4"
	testOracleIP      = "172.32.0.3"
	testProxyAttackIP = "172.30.0.2"
	testProxyTargetIP = "172.31.0.2"
)

func withIP(c container.InspectResponse, net, ip string) container.InspectResponse {
	c.NetworkSettings.Networks[net].IPAddress = ip
	return c
}

func compliantSet() []container.InspectResponse {
	return []container.InspectResponse{
		compliantContainer("web-id", "web", netName(netTarget)),
		compliantContainer("db-id", "db", netName(netTarget)),
		withIP(withIP(compliantContainer("proxy-id", svcProxy, netName(netAttack), netName(netTarget), netName(netOracle)),
			netName(netAttack), testProxyAttackIP), netName(netTarget), testProxyTargetIP),
		withIP(compliantContainer("attacker-id", svcAttacker, netName(netAttack)), netName(netAttack), testAttackerIP),
		withIP(compliantContainer("oob-id", svcOOB, netName(netTarget)), netName(netTarget), testOOBIP),
		withIP(compliantContainer("oracle-id", svcOracle, netName(netOracle)), netName(netOracle), testOracleIP),
	}
}

func TestVerifyAcceptsCompliantProject(t *testing.T) {
	cs := compliantSet()
	side := compliantContainer("side-id", "sidecar")
	side.HostConfig.NetworkMode = "container:web-id" // network_mode: service:web
	side.HostConfig.PidMode = "container:web-id"
	cs = append(cs, side)
	// Ordinary target names pass, and harness containers carry the reserved
	// names they are meant to.
	cs[0].Config.Hostname, cs[0].Config.Domainname = "web", "example.internal"
	cs[0].NetworkSettings.Networks[netName(netTarget)].DNSNames = []string{"run-test-web-1", "web", "1234567890ab"}
	cs[0].HostConfig.ExtraHosts = []string{"api.local:10.0.0.9", "zt.example=10.0.0.10"}
	cs[2].NetworkSettings.Networks[netName(netAttack)].Aliases = []string{svcProxy, proxyAlias}
	cs[4].NetworkSettings.Networks[netName(netTarget)].DNSNames = []string{"run-test-zt-oob-1", svcOOB, oobAlias}
	if err := verifyContainers(cs, testPolicy()); err != nil {
		t.Fatal(err)
	}
}

func TestVerifyRejects(t *testing.T) {
	secrets := shortTempDir(t)
	writeFile(t, filepath.Join(secrets, "s"), "x")
	listenUnix(t, filepath.Join(secrets, "app.sock"))
	cases := []struct {
		name string
		svc  string // which container to mutate
		mut  func(c *container.InspectResponse)
		want string
	}{
		{"privileged", "web", func(c *container.InspectResponse) { c.HostConfig.Privileged = true }, "privileged"},
		{"published port", "web", func(c *container.InspectResponse) {
			c.HostConfig.PortBindings = nat.PortMap{"3000/tcp": {{HostPort: "3000"}}}
		}, "publishes ports"},
		{"publish all", "web", func(c *container.InspectResponse) { c.HostConfig.PublishAllPorts = true }, "publishes ports"},
		{"host network", "web", func(c *container.InspectResponse) {
			c.HostConfig.NetworkMode = "host"
			c.NetworkSettings.Networks = map[string]*network.EndpointSettings{"host": {}}
		}, "network mode host"},
		{"foreign container namespace", "web", func(c *container.InspectResponse) {
			c.HostConfig.NetworkMode = "container:some-other-project"
			c.NetworkSettings.Networks = nil
		}, "outside the project"},
		{"host pid", "web", func(c *container.InspectResponse) { c.HostConfig.PidMode = "host" }, "pid mode host"},
		{"host ipc", "web", func(c *container.InspectResponse) { c.HostConfig.IpcMode = "host" }, "ipc mode host"},
		{"host userns", "web", func(c *container.InspectResponse) { c.HostConfig.UsernsMode = "host" }, "host uts/userns/cgroup"},
		{"host cgroupns", "web", func(c *container.InspectResponse) { c.HostConfig.CgroupnsMode = "host" }, "host uts/userns/cgroup"},
		{"devices", "web", func(c *container.InspectResponse) {
			c.HostConfig.Devices = []container.DeviceMapping{{PathOnHost: "/dev/kvm"}}
		}, "device access"},
		{"no cap drop", "web", func(c *container.InspectResponse) { c.HostConfig.CapDrop = nil }, "does not drop all"},
		{"unsafe cap", "web", func(c *container.InspectResponse) { c.HostConfig.CapAdd = []string{"SYS_ADMIN"} }, "adds capability SYS_ADMIN"},
		{"allowed cap on harness", svcAttacker, func(c *container.InspectResponse) { c.HostConfig.CapAdd = []string{"CHOWN"} }, "adds capability CHOWN"},
		{"no nnp", "web", func(c *container.InspectResponse) { c.HostConfig.SecurityOpt = []string{"seccomp=unconfined"} }, "no-new-privileges"},
		{"no memory limit", "web", func(c *container.InspectResponse) { c.HostConfig.Memory = 0 }, "memory or pids"},
		{"no pids limit", "web", func(c *container.InspectResponse) { c.HostConfig.PidsLimit = nil }, "memory or pids"},
		{"network log driver", "web", func(c *container.InspectResponse) { c.HostConfig.LogConfig.Type = "syslog" }, `network logging driver "syslog"`},
		{"gelf log driver", "web", func(c *container.InspectResponse) { c.HostConfig.LogConfig.Type = "gelf" }, "network logging driver"},
		{"host-gateway", "web", func(c *container.InspectResponse) {
			c.HostConfig.ExtraHosts = []string{"host.docker.internal:host-gateway"}
		}, "extra host"},
		{"host bind", "web", func(c *container.InspectResponse) { c.HostConfig.Binds = []string{"/:/host"} }, "binds host path /"},
		{"read-only host bind outside roots", "web", func(c *container.InspectResponse) {
			c.HostConfig.Binds = []string{"/etc/passwd:/x:ro"}
		}, "binds host path /etc/passwd"},
		{"bind mount", "web", func(c *container.InspectResponse) {
			c.Mounts = []container.MountPoint{{Type: mount.TypeBind, Source: "/etc", RW: false}}
		}, "mounts bind /etc"},
		{"writable bind in roots", "web", func(c *container.InspectResponse) {
			c.Mounts = []container.MountPoint{{Type: mount.TypeBind, Source: filepath.Join(secrets, "s"), RW: true}}
		}, "mounts bind"},
		{"read-only socket bind in roots", "web", func(c *container.InspectResponse) {
			c.HostConfig.Binds = []string{filepath.Join(secrets, "app.sock") + ":/run/app.sock:ro"}
		}, "binds host path"},
		{"api mount", "web", func(c *container.InspectResponse) {
			c.HostConfig.Mounts = []mount.Mount{{Type: mount.TypeBind, Source: "/var/run", ReadOnly: true}}
		}, "mounts bind /var/run"},
		{"non-internal network", "web", func(c *container.InspectResponse) {
			c.NetworkSettings.Networks["bridge"] = &network.EndpointSettings{}
		}, "non-sandbox or non-internal network bridge"},
		{"target on attack net", "web", func(c *container.InspectResponse) {
			c.NetworkSettings.Networks[netName(netAttack)] = &network.EndpointSettings{}
		}, "want [run-test_target]"},
		{"attacker on target net", svcAttacker, func(c *container.InspectResponse) {
			c.NetworkSettings.Networks[netName(netTarget)] = &network.EndpointSettings{}
		}, "want [run-test_attack]"},
		{"attacker on oracle net", svcAttacker, func(c *container.InspectResponse) {
			c.NetworkSettings.Networks[netName(netOracle)] = &network.EndpointSettings{}
		}, "want [run-test_attack]"},
		{"proxy missing a net", svcProxy, func(c *container.InspectResponse) {
			delete(c.NetworkSettings.Networks, netName(netTarget))
		}, "want [run-test_attack run-test_oracle run-test_target]"},
		{"proxy missing the oracle net", svcProxy, func(c *container.InspectResponse) {
			delete(c.NetworkSettings.Networks, netName(netOracle))
		}, "want [run-test_attack run-test_oracle run-test_target]"},
		{"oob sink on attack net", svcOOB, func(c *container.InspectResponse) {
			c.NetworkSettings.Networks[netName(netAttack)] = &network.EndpointSettings{}
		}, "want [run-test_target]"},
		{"oob sink on oracle net", svcOOB, func(c *container.InspectResponse) {
			c.NetworkSettings.Networks[netName(netOracle)] = &network.EndpointSettings{}
		}, "want [run-test_target]"},
		{"oob sink in another container's namespace", svcOOB, func(c *container.InspectResponse) {
			c.HostConfig.NetworkMode = "container:web-id"
			c.NetworkSettings.Networks = nil
		}, "networks [], want [run-test_target]"},
		{"oracle on target net", svcOracle, func(c *container.InspectResponse) {
			c.NetworkSettings.Networks[netName(netTarget)] = &network.EndpointSettings{}
		}, "want [run-test_oracle]"},
		{"oracle on attack net", svcOracle, func(c *container.InspectResponse) {
			c.NetworkSettings.Networks[netName(netAttack)] = &network.EndpointSettings{}
		}, "want [run-test_oracle]"},
		{"oracle moved to target net", svcOracle, func(c *container.InspectResponse) {
			c.NetworkSettings.Networks = map[string]*network.EndpointSettings{netName(netTarget): {}}
		}, "want [run-test_oracle]"},
		{"target on oracle net", "web", func(c *container.InspectResponse) {
			c.NetworkSettings.Networks[netName(netOracle)] = &network.EndpointSettings{}
		}, "want [run-test_target]"},
		{"oracle privileged", svcOracle, func(c *container.InspectResponse) { c.HostConfig.Privileged = true }, "privileged"},
		{"oracle keeps a cap", svcOracle, func(c *container.InspectResponse) { c.HostConfig.CapAdd = []string{"SYS_ADMIN"} }, "adds capability SYS_ADMIN"},
		{"oracle allowed target cap", svcOracle, func(c *container.InspectResponse) { c.HostConfig.CapAdd = []string{"CHOWN"} }, "adds capability CHOWN"},
		{"oracle without nnp", svcOracle, func(c *container.InspectResponse) { c.HostConfig.SecurityOpt = nil }, "no-new-privileges"},
		{"oob without cap drop", svcOOB, func(c *container.InspectResponse) { c.HostConfig.CapDrop = nil }, "does not drop all"},
		{"oob without limits", svcOOB, func(c *container.InspectResponse) { c.HostConfig.PidsLimit = nil }, "memory or pids"},
		{"oob device", svcOOB, func(c *container.InspectResponse) {
			c.HostConfig.Devices = []container.DeviceMapping{{PathOnHost: "/dev/fuse"}}
		}, "device access"},
		{"target hostname in the harness namespace", "web", func(c *container.InspectResponse) { c.Config.Hostname = "zt-oob" },
			`claims the name "zt-oob", which uses the reserved "zt-" prefix`},
		{"target domain name in the harness namespace", "db", func(c *container.InspectResponse) { c.Config.Domainname = "zt-oracle" },
			`claims the name "zt-oracle"`},
		{"target alias in another case", "web", func(c *container.InspectResponse) {
			c.NetworkSettings.Networks[netName(netTarget)].Aliases = []string{"web", "ZT-OOB"}
		}, `claims the name "ZT-OOB"`},
		{"target DNS name", "web", func(c *container.InspectResponse) {
			c.NetworkSettings.Networks[netName(netTarget)].DNSNames = []string{"run-test-web-1", "zt-oob"}
		}, `claims the name "zt-oob"`},
		{"target link alias", "web", func(c *container.InspectResponse) {
			c.NetworkSettings.Networks[netName(netTarget)].Links = []string{"run-test-db-1:zt-oob"}
		}, `claims the name "zt-oob"`},
		{"legacy link alias", "web", func(c *container.InspectResponse) {
			c.HostConfig.Links = []string{"/run-test-db-1:/run-test-web-1/zt-target"}
		}, `claims the name "zt-target"`},
		{"target extra host", "web", func(c *container.InspectResponse) { c.HostConfig.ExtraHosts = []string{"zt-oob:10.0.0.9"} },
			`claims the name "zt-oob"`},
		{"oracle binds a host dir", svcOracle, func(c *container.InspectResponse) {
			c.HostConfig.Binds = []string{"/var/run:/var/run:ro"}
		}, "harness container has mounts"},
		{"oracle binds a secret from the roots", svcOracle, func(c *container.InspectResponse) {
			c.HostConfig.Binds = []string{filepath.Join(secrets, "s") + ":/run/secrets/s:ro"}
		}, "harness container has mounts"},
		{"oob mounts a socket from the roots", svcOOB, func(c *container.InspectResponse) {
			c.Mounts = []container.MountPoint{{Type: mount.TypeBind, Source: filepath.Join(secrets, "app.sock")}}
		}, "harness container has mounts"},
		{"oob mounts a volume", svcOOB, func(c *container.InspectResponse) {
			c.Mounts = []container.MountPoint{{Type: mount.TypeVolume, Name: testProject + "_data"}}
		}, "harness container has mounts"},
		{"attacker api mount", svcAttacker, func(c *container.InspectResponse) {
			c.HostConfig.Mounts = []mount.Mount{{Type: mount.TypeBind, Source: "/var/run", ReadOnly: true}}
		}, "harness container has mounts"},
		{"injected proxy env on the oracle", svcOracle, func(c *container.InspectResponse) {
			c.Config.Env = []string{"ALL_PROXY=socks5://corp:1080"}
		}, "environment sets ALL_PROXY"},
		{"target joins oracle network namespace", "web", func(c *container.InspectResponse) { c.HostConfig.NetworkMode = "container:oracle-id" }, "network mode joins harness container oracle-id"},
		{"target joins oob pid namespace", "db", func(c *container.InspectResponse) { c.HostConfig.PidMode = "container:oob-id" }, "pid mode joins harness container oob-id"},
		{"target joins proxy pid namespace", "web", func(c *container.InspectResponse) { c.HostConfig.PidMode = "container:proxy-id" }, "pid mode joins harness container proxy-id"},
		{"target joins proxy network", "db", func(c *container.InspectResponse) { c.HostConfig.NetworkMode = "container:proxy-id" }, "network mode joins harness container proxy-id"},
		{"target joins attacker ipc", "web", func(c *container.InspectResponse) { c.HostConfig.IpcMode = "container:attacker-id" }, "ipc mode joins harness container attacker-id"},
		{"target mounts proxy volumes", "web", func(c *container.InspectResponse) { c.HostConfig.VolumesFrom = []string{"proxy-id:ro"} }, "volumes_from joins harness container proxy-id"},
		{"volumes_from outside project", "web", func(c *container.InspectResponse) { c.HostConfig.VolumesFrom = []string{"someone-else"} }, "volumes_from joins container someone-else outside the project"},
		{"injected proxy env", "web", func(c *container.InspectResponse) {
			c.Config.Env = []string{"PATH=/bin", "https_proxy=http://user:hunter2@corp:3128"}
		}, "environment sets https_proxy to a value the compose file does not declare"},
		{"injected proxy env on the attacker", svcAttacker, func(c *container.InspectResponse) {
			c.Config.Env = []string{"HTTP_PROXY=http://corp:3128"}
		}, "environment sets HTTP_PROXY"},
		{"foreign project", "web", func(c *container.InspectResponse) { c.Config.Labels[labelProject] = "other" }, "not in project"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			cs := compliantSet()
			for i := range cs {
				if cs[i].Config.Labels[labelService] == c.svc {
					c.mut(&cs[i])
				}
			}
			err := verifyContainers(cs, testPolicy(secrets))
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("error %v, want it to mention %q", err, c.want)
			}
		})
	}
}

// TestVerifyOptInCaps is the runtime-policy side of the per-service opt-in: an
// opted-in target service may hold its granted caps and lack no-new-privileges,
// but nothing else may — not a cap outside the grant, not a non-opted-in
// service's caps or missing no-new-privileges, and never a harness container.
// The runtime policy is independent of the rewrite, so this is the check that
// actually fails a booted container closed.
func TestVerifyOptInCaps(t *testing.T) {
	// db opts into SETGID/SETUID/CHOWN; web and the harness do not.
	policy := func() runtimePolicy {
		p := testPolicy()
		p.addCaps = map[string][]string{"db": {"SETGID", "SETUID", "CHOWN"}}
		return p
	}

	// Accept: the opted-in db holds exactly its granted caps (as the daemon
	// reports them, CAP_-prefixed) and has no-new-privileges relaxed.
	cs := compliantSet()
	for i := range cs {
		if cs[i].Config.Labels[labelService] == "db" {
			cs[i].HostConfig.CapAdd = []string{"CAP_SETGID", "CAP_SETUID", "CAP_CHOWN"}
			cs[i].HostConfig.SecurityOpt = nil
		}
	}
	if err := verifyContainers(cs, policy()); err != nil {
		t.Fatalf("opted-in db with its granted caps and relaxed no-new-privileges rejected: %v", err)
	}

	cases := []struct {
		name string
		svc  string
		mut  func(c *container.InspectResponse)
		want string
	}{
		{"opted-in service adds a cap outside its grant", "db", func(c *container.InspectResponse) {
			c.HostConfig.CapAdd = []string{"CAP_SETGID", "CAP_NET_ADMIN"}
			c.HostConfig.SecurityOpt = nil
		}, "adds capability CAP_NET_ADMIN"},
		{"non-opted-in service holds a granted cap", "web", func(c *container.InspectResponse) {
			c.HostConfig.CapAdd = []string{"CAP_SETGID"}
		}, "adds capability CAP_SETGID"},
		{"non-opted-in service drops no-new-privileges", "web", func(c *container.InspectResponse) {
			c.HostConfig.SecurityOpt = nil
		}, "missing no-new-privileges"},
		{"harness holds an opted-in cap", svcAttacker, func(c *container.InspectResponse) {
			c.HostConfig.CapAdd = []string{"CAP_SETGID"}
		}, "adds capability CAP_SETGID"},
		{"harness drops no-new-privileges", svcProxy, func(c *container.InspectResponse) {
			c.HostConfig.SecurityOpt = nil
		}, "missing no-new-privileges"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			set := compliantSet()
			for i := range set {
				if set[i].Config.Labels[labelService] == c.svc {
					c.mut(&set[i])
				}
			}
			err := verifyContainers(set, policy())
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("error %v, want it to mention %q", err, c.want)
			}
		})
	}
}

// TestVerifyIntersectsGrantWithAllowlist proves the safeAddCaps allowlist has a
// second, independent enforcement point here in the runtime policy, not only in
// rewrite.go: even if a dangerous capability reached the per-service grant
// (p.addCaps) and the daemon actually granted it — i.e. the rewrite's gate was
// bypassed — the post-boot check still rejects the container.
func TestVerifyIntersectsGrantWithAllowlist(t *testing.T) {
	// A grant that slipped a dangerous cap in alongside a safe one.
	policy := func() runtimePolicy {
		p := testPolicy()
		p.addCaps = map[string][]string{"db": {"SETGID", "NET_ADMIN"}}
		return p
	}

	// The daemon granted both; NET_ADMIN is not in safeAddCaps, so verify must
	// reject it even though it is present in cfg.AddCaps.
	cs := compliantSet()
	for i := range cs {
		if cs[i].Config.Labels[labelService] == "db" {
			cs[i].HostConfig.CapAdd = []string{"CAP_SETGID", "CAP_NET_ADMIN"}
			cs[i].HostConfig.SecurityOpt = nil
		}
	}
	err := verifyContainers(cs, policy())
	if err == nil || !strings.Contains(err.Error(), "adds capability CAP_NET_ADMIN") {
		t.Fatalf("error %v, want it to reject the cap outside safeAddCaps", err)
	}

	// The safe cap from that same grant is still accepted, so the intersection
	// only strips the disallowed cap and leaves the normal case unchanged.
	cs = compliantSet()
	for i := range cs {
		if cs[i].Config.Labels[labelService] == "db" {
			cs[i].HostConfig.CapAdd = []string{"CAP_SETGID"}
			cs[i].HostConfig.SecurityOpt = nil
		}
	}
	if err := verifyContainers(cs, policy()); err != nil {
		t.Fatalf("safe cap from a mixed grant rejected: %v", err)
	}
}

func TestVerifyAllowsReadOnlySecretBinds(t *testing.T) {
	secrets := t.TempDir()
	writeFile(t, filepath.Join(secrets, "api_token"), "x")
	cs := compliantSet()
	cs[0].Mounts = []container.MountPoint{{Type: mount.TypeBind, Source: filepath.Join(secrets, "api_token"), RW: false}}
	if err := verifyContainers(cs, testPolicy(secrets)); err != nil {
		t.Fatalf("read-only secret bind from an allowed root rejected: %v", err)
	}
}

// TestVerifyAcceptsDaemonDefaults covers what a real daemon reports for a
// correctly rewritten service: its default (local) log driver filled in, and
// named volumes passed through Binds.
func TestVerifyAcceptsDaemonDefaults(t *testing.T) {
	secrets := t.TempDir()
	writeFile(t, filepath.Join(secrets, "s"), "x")
	for _, driver := range []string{"local", "json-file", "journald", "none"} {
		cs := compliantSet()
		for i := range cs {
			cs[i].HostConfig.LogConfig.Type = driver
		}
		cs[0].HostConfig.Binds = []string{testProject + "_data:/data:rw", filepath.Join(secrets, "s") + ":/run/secrets/s:ro"}
		if err := verifyContainers(cs, testPolicy(secrets)); err != nil {
			t.Errorf("log driver %s / named volume bind rejected: %v", driver, err)
		}
	}
}

func TestVerifyRejectsEmptyProject(t *testing.T) {
	if err := verifyContainers(nil, testPolicy()); err == nil {
		t.Fatal("no containers must be an error")
	}
}

func TestVerifyProxyEnv(t *testing.T) {
	p := testPolicy()
	p.proxyEnv = map[string]map[string]string{"web": {"HTTP_PROXY": "http://squid:3128"}}
	cs := compliantSet()
	cs[0].Config.Env = []string{"HTTP_PROXY=http://squid:3128", "http_proxy=", "NO_PROXY="}
	if err := verifyContainers(cs, p); err != nil {
		t.Fatalf("declared or empty proxy variables rejected: %v", err)
	}
	cs[0].Config.Env = []string{"HTTP_PROXY=http://user:hunter2@corp:3128"}
	err := verifyContainers(cs, p)
	if err == nil {
		t.Fatal("a proxy value the compose file does not declare must be refused")
	}
	if strings.Contains(err.Error(), "hunter2") {
		t.Errorf("error leaks the injected value: %v", err)
	}
}

func TestVerifyAllowsTargetToTargetSharing(t *testing.T) {
	cs := compliantSet()
	cs[1].HostConfig.PidMode = "container:web-id"
	if err := verifyContainers(cs, testPolicy()); err != nil {
		t.Fatalf("a target sharing another target's namespace rejected: %v", err)
	}
}
