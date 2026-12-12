package sandbox

import (
	"slices"
	"testing"
)

func TestEgressPlan(t *testing.T) {
	gateways := []string{"172.30.0.1", "172.31.0.1", "172.32.0.1"}
	ips := map[string]string{svcAttacker: testAttackerIP, svcOOB: testOOBIP, svcOracle: testOracleIP}
	plan := egressPlan(gateways, ips)
	negative := egressTargets(gateways)
	want := map[string]struct {
		bin          string
		extra, reach []string
	}{
		svcAttacker: {toolboxBin, []string{"zt-oob:8081", "172.31.0.4:8081", "zt-oracle:9222", "172.32.0.3:9222", "zt-target:8080"}, []string{"zt-target:8080"}},
		svcProxy:    {proxyBin, []string{"zt-oob:8081"}, []string{"zt-oob:8081"}},
		svcOOB:      {proxyBin, []string{"172.30.0.3:80", "172.32.0.3:9222"}, nil},
		svcOracle:   {toolboxBin, []string{"zt-oob:8081", "172.31.0.4:8081", "172.30.0.3:80", "zt-target:8080"}, []string{"zt-target:8080"}},
	}
	if len(plan) != len(want) {
		t.Fatalf("plan covers %d containers, want %d", len(plan), len(want))
	}
	for _, c := range plan {
		w, ok := want[c.svc]
		if !ok {
			t.Errorf("unexpected container %s in the plan", c.svc)
			continue
		}
		if c.bin != w.bin {
			t.Errorf("%s probes with %s, want %s", c.svc, c.bin, w.bin)
		}
		if got := c.targets; !slices.Equal(got, append(slices.Clone(negative), w.extra...)) {
			t.Errorf("%s targets =\n%v\nwant the internet/host set plus %v", c.svc, got, w.extra)
		}
		if !slices.Equal(c.mustConnect, w.reach) {
			t.Errorf("%s must connect to %v, want %v", c.svc, c.mustConnect, w.reach)
		}
		for _, gw := range gateways {
			if !slices.Contains(c.targets, gw+":22") {
				t.Errorf("%s does not probe gateway %s", c.svc, gw)
			}
		}
	}
}
