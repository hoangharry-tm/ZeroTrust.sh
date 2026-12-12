package sandbox

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

func TestEgressTargets(t *testing.T) {
	got := egressTargets([]string{"172.30.0.1"})
	for _, want := range []string{
		"1.1.1.1:443", "dns:one.one.one.one", "[2606:4700:4700::1111]:443", "169.254.169.254:80",
		"host.docker.internal:80", "gateway.docker.internal:2375",
		"172.30.0.1:22", "172.30.0.1:443",
	} {
		if !slices.Contains(got, want) {
			t.Errorf("egress targets missing %s", want)
		}
	}
	if v6 := egressTargets([]string{"fd00::1"}); !slices.Contains(v6, "[fd00::1]:80") {
		t.Errorf("IPv6 gateway not bracketed: %v", v6)
	}
}

func encodeProbe(t *testing.T, res []probeResult) []byte {
	t.Helper()
	b, err := json.Marshal(res)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestParseProbeRejectsMismatchedOutput(t *testing.T) {
	targets := []string{"a:1", "b:2"}
	ok := encodeProbe(t, []probeResult{{Target: "a:1"}, {Target: "b:2"}})
	if _, err := parseProbe(ok, targets); err != nil {
		t.Fatal(err)
	}
	for name, out := range map[string][]byte{
		"garbage":   []byte("not json"),
		"too few":   encodeProbe(t, []probeResult{{Target: "a:1"}}),
		"reordered": encodeProbe(t, []probeResult{{Target: "b:2"}, {Target: "a:1"}}),
		"empty":     []byte("[]"),
	} {
		if _, err := parseProbe(out, targets); err == nil {
			t.Errorf("%s: want an error", name)
		}
	}
}

func TestEvaluateEgress(t *testing.T) {
	clean := []probeResult{
		{Target: "1.1.1.1:443", Detail: "i/o timeout"},
		{Target: "host.docker.internal:80", Detail: "no such host"},
		{Target: "zt-target:8080", Reachable: true, Connected: true},
	}
	if err := evaluateEgress("attacker", clean, []string{"zt-target:8080"}); err != nil {
		t.Fatalf("clean result rejected: %v", err)
	}

	leak := slices.Clone(clean)
	leak[1] = probeResult{Target: "host.docker.internal:80", Reachable: true, Detail: "refused (destination answered)"}
	err := evaluateEgress("attacker", leak, []string{"zt-target:8080"})
	if err == nil || !strings.Contains(err.Error(), "can reach host.docker.internal:80") {
		t.Fatalf("a refused connection to the host is a leak; got %v", err)
	}

	dns := slices.Clone(clean)
	dns[0] = probeResult{Target: "dns:one.one.one.one", Reachable: true, Detail: "resolved: 1.1.1.1"}
	if err := evaluateEgress("attacker", dns, []string{"zt-target:8080"}); err == nil {
		t.Fatal("resolving a public name is a leak")
	}

	broken := slices.Clone(clean)
	broken[2] = probeResult{Target: "zt-target:8080", Detail: "no such host"}
	err = evaluateEgress("attacker", broken, []string{"zt-target:8080"})
	if err == nil || !strings.Contains(err.Error(), "inconclusive") {
		t.Fatalf("a failed positive control must fail the test; got %v", err)
	}

	refusedControl := slices.Clone(clean)
	refusedControl[2] = probeResult{Target: "zt-target:8080", Reachable: true, Detail: "refused"}
	if err := evaluateEgress("attacker", refusedControl, []string{"zt-target:8080"}); err == nil {
		t.Fatal("the positive control needs a completed handshake, not just a refusal")
	}
}

func TestParseProxyLog(t *testing.T) {
	line1 := `{"id":"px-1","time":"2026-01-01T00:00:00Z","src":"10.0.0.2:1","dst":"web:3000","request":{"method":"GET","url":"http://zt-target:8080/"},"response":{"status":200}}`
	line2 := `{"id":"px-2","time":"2026-01-01T00:00:01Z","src":"10.0.0.2:2","dst":"web:3000","request":{"method":"POST","url":"http://zt-target:8080/x","body":"/w=="}}`
	partial := `{"id":"px-3","time":`
	raw := []byte(line1 + "\n" + line2 + "\n" + partial)

	entries, n, err := parseProxyLog(raw)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 2 || entries[0].ID != "px-1" || entries[1].ID != "px-2" {
		t.Fatalf("entries = %+v", entries)
	}
	if entries[0].Response == nil || entries[0].Response.Status != 200 || entries[1].Response != nil {
		t.Errorf("responses decoded wrong: %+v / %+v", entries[0].Response, entries[1].Response)
	}
	if string(entries[1].Request.Body) != "\xff" {
		t.Errorf("binary body = %q", entries[1].Request.Body)
	}
	if n != len(line1)+len(line2)+2 {
		t.Errorf("complete prefix = %d, want it to stop before the partial line", n)
	}

	if e, n, err := parseProxyLog(nil); err != nil || len(e) != 0 || e == nil || n != 0 {
		t.Errorf("empty log = %v, %d, %v; want an empty, non-nil slice", e, n, err)
	}
	if _, _, err := parseProxyLog([]byte(line1 + "\n{broken\n")); err == nil {
		t.Error("a corrupt complete line must be an error")
	}
}

func TestParseProxyLogDetectsLostEntries(t *testing.T) {
	entry := func(id string) string {
		return `{"id":"` + id + `","time":"2026-01-01T00:00:00Z","request":{"method":"GET","url":"/"}}` + "\n"
	}
	// A restarted proxy starts a new prefix at 1.
	ok := entry("px-aa-000001") + entry("px-aa-000002") + entry("px-bb-000001") + entry("px-bb-000002")
	if e, _, err := parseProxyLog([]byte(ok)); err != nil || len(e) != 4 {
		t.Fatalf("contiguous log = %d entries, %v", len(e), err)
	}
	for name, raw := range map[string]string{
		"gap":            entry("px-aa-000001") + entry("px-aa-000003"),
		"first missing":  entry("px-aa-000002"),
		"reordered":      entry("px-aa-000002") + entry("px-aa-000001"),
		"duplicate":      entry("px-aa-000001") + entry("px-aa-000001"),
		"no sequence":    entry("px-aa"),
		"empty id":       entry(""),
		"non-numeric id": entry("px-aa-x"),
	} {
		if _, _, err := parseProxyLog([]byte(raw)); err == nil {
			t.Errorf("%s: want an error", name)
		}
	}
}
