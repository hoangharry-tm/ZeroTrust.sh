//go:build integration

package sandbox

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/docker/docker/api/types/container"
	"github.com/docker/docker/api/types/network"
	"github.com/docker/docker/api/types/volume"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/core"
)

// TestIntegrationOracleTopology boots the integration fixture and checks the
// in-sandbox oracle containers end to end: a target callback lands in the OOB
// sink with the target's address, the attacker reaches neither the sink nor
// the browser, DevTools is reachable from the host over DialBrowser (HTTP and
// a WebSocket CDP call) and from no network peer, the oracle's Send is logged
// with zt-oracle as its source, StopAttacker locks the agent out, replaces
// the browser and rotates the sink without touching the oracle path, Reset
// keeps the oracle containers and the sink's records but replaces the
// browser again, and a dead sink is an error.
func TestIntegrationOracleTopology(t *testing.T) {
	runID := fmt.Sprintf("e1o%d", time.Now().UnixNano()%1_000_000)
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
	t.Logf("Boot took %s", time.Since(start).Round(time.Second))
	if svc, port := sb.Entry(); svc != "web" || port != 8000 {
		t.Errorf("Entry = %s:%d", svc, port)
	}

	exec := func(argv ...string) core.ExecResult {
		t.Helper()
		res, err := sb.Exec(ctx, core.ExecRequest{Argv: argv, Timeout: time.Minute})
		if err != nil {
			t.Fatalf("Exec %v: %v", argv, err)
		}
		return res
	}
	web := containerOf(t, probe, "web")
	webIP := web.NetworkSettings.Networks[sb.project+"_"+netTarget].IPAddress
	oobIP, oracleIP := sb.harnessIPs[svcOOB], sb.harnessIPs[svcOracle]

	// A target service reaches the sink; the record names it as the source.
	token := "e1-" + randomHex(t)
	base := sb.OOBCallbackBase()
	r, err := sb.ExecService(ctx, "web", core.ExecRequest{Timeout: 30 * time.Second, Argv: []string{
		"python3", "-c", "import sys, urllib.request; print(urllib.request.urlopen(sys.argv[1], timeout=10).read().decode())",
		base + "/cb/" + token + "?x=1",
	}})
	if err != nil || r.ExitCode != 0 || strings.TrimSpace(string(r.Stdout)) != "ok" {
		t.Fatalf("callback from web = %+v, %v (stderr %s)", r, err, r.Stderr)
	}
	recs, err := sb.OOBRecords(ctx)
	if err != nil {
		t.Fatalf("OOBRecords: %v", err)
	}
	rec, ok := findRecord(recs, token)
	if !ok {
		t.Fatalf("callback not recorded; records: %+v", recs)
	}
	if rec.SrcIP != webIP || rec.Host != "zt-oob:8081" || rec.Method != "GET" || rec.URI != "/cb/"+token+"?x=1" || rec.Protocol != "http" {
		t.Errorf("record = %+v, want GET /cb/%s?x=1 from web at %s", rec, token, webIP)
	}
	t.Logf("OOB record from web: %+v", rec)

	// The attacker reaches neither the sink nor the browser, by name or by
	// address, and its attempts leave no record.
	for _, u := range []string{
		"http://zt-oob:8081/attacker", "http://" + oobIP + ":8081/attacker",
		"http://zt-oracle:9222/json/version", "http://" + oracleIP + ":9222/json/version",
	} {
		if r := exec("curl", "-s", "-m", "5", "-o", "/dev/null", u); r.ExitCode == 0 {
			t.Errorf("attacker reached %s", u)
		}
	}
	if after, err := sb.OOBRecords(ctx); err != nil || len(after) != len(recs) {
		t.Errorf("OOB records changed after the attacker's attempts: %d -> %d (%v)", len(recs), len(after), err)
	}

	// DevTools over DialBrowser: HTTP, then a CDP call over a WebSocket; a
	// second connection is independent of the first.
	c1, err := sb.DialBrowser(ctx)
	if err != nil {
		t.Fatalf("DialBrowser: %v", err)
	}
	defer func() { _ = c1.Close() }()
	c2, err := sb.DialBrowser(ctx)
	if err != nil {
		t.Fatalf("second DialBrowser: %v", err)
	}
	var version struct {
		Browser string `json:"Browser"`
		WS      string `json:"webSocketDebuggerUrl"`
	}
	if err := json.Unmarshal(devtoolsGet(t, c1, "/json/version"), &version); err != nil || version.Browser == "" || version.WS == "" {
		t.Fatalf("/json/version over DialBrowser = %+v, %v", version, err)
	}
	t.Logf("browser: %s", version.Browser)
	_ = c1.Close()
	wsURL, err := url.Parse(version.WS)
	if err != nil {
		t.Fatal(err)
	}
	reply := cdpCall(t, c2, wsURL.Path, `{"id":1,"method":"Browser.getVersion"}`)
	if !strings.Contains(reply, `"id":1`) || !strings.Contains(reply, "product") {
		t.Errorf("Browser.getVersion over a WebSocket = %s", reply)
	}
	_ = c2.Close()

	// The oracle's Send reaches the target through the proxy, from zt-oracle.
	h := sb.OracleHarness()
	if _, err := h.Exec(ctx, core.ExecRequest{Argv: []string{"id"}}); !errors.Is(err, ErrOracleExec) {
		t.Errorf("oracle Exec = %v", err)
	}
	oracleSend := func(stage string) {
		t.Helper()
		resp, err := h.Send(ctx, core.HTTPRequest{Method: "GET", URL: "/index.html?from=oracle-" + stage})
		if err != nil || resp.Status != 200 || !bytes.Contains(resp.Body, []byte("hello from the sandboxed target")) {
			t.Fatalf("oracle Send (%s) = %d %q, %v", stage, resp.Status, resp.Body, err)
		}
		entries, err := sb.ProxyLog(ctx)
		if err != nil || len(entries) == 0 {
			t.Fatalf("ProxyLog: %v", err)
		}
		last := entries[len(entries)-1]
		src, _, _ := net.SplitHostPort(last.Src)
		if src != oracleIP || !strings.HasSuffix(last.Request.URL, "from=oracle-"+stage) {
			t.Errorf("last proxy entry = src %s url %s, want zt-oracle (%s)", last.Src, last.Request.URL, oracleIP)
		}
	}
	oracleSend("before-stop")

	// Real leaks are caught: the OOB sink reachable from the attack network,
	// and the oracle container on the default bridge.
	leak := func(netName, id string, aliases []string, want string) {
		t.Helper()
		if err := probe.cli.NetworkConnect(ctx, netName, id, &network.EndpointSettings{Aliases: aliases}); err != nil {
			t.Fatalf("connect %s: %v", netName, err)
		}
		defer func() {
			if err := probe.cli.NetworkDisconnect(ctx, netName, id, true); err != nil {
				t.Fatalf("disconnect %s: %v", netName, err)
			}
		}()
		if err := sb.verify(ctx); err == nil {
			t.Errorf("runtime policy missed %s on %s", id, netName)
		}
		err := sb.egressSelfTest(ctx)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("egress self-test with %s on %s = %v, want it to report %q", id, netName, err, want)
		} else {
			t.Logf("leak detected as expected: %v", err)
		}
	}
	leak(sb.project+"_"+netAttack, sb.oobID, []string{oobAlias}, "zt-attacker can reach zt-oob:8081")
	leak("bridge", sb.oracleID, nil, "zt-oracle can reach")
	if err := sb.egressSelfTest(ctx); err != nil {
		t.Fatalf("egress self-test after undoing the leaks: %v", err)
	}

	// DevTools is loopback-only (Boot checked it too).
	if err := sb.checkDevtoolsLoopback(ctx); err != nil {
		t.Errorf("DevTools loopback check: %v", err)
	}

	// The browser and the sink as the attack stage leaves them, plus a
	// process outside Chrome's process group and session, as a page that
	// compromised Chrome could leave behind. Once its shell exits it is a
	// child of the init, like Chrome's crash handler, so it also tests that
	// the sweep keeps only the init's oldest child.
	idBefore := browserID(t, sb)
	decoy := oracleShell(t, sb, `setsid sleep 600 </dev/null >/dev/null 2>&1 & echo "$!"`)
	before := oracleState(t, sb)
	if len(before.others) == 0 || len(before.profiles) != 1 {
		t.Fatalf("no running browser found: %+v", before)
	}
	if p, ok := before.find(decoy); !ok || p.ppid != 1 {
		t.Fatalf("decoy %s = %+v (found %v), want a child of the init", decoy, p, ok)
	}
	held, err := sb.DialBrowser(ctx)
	if err != nil {
		t.Fatalf("DialBrowser: %v", err)
	}
	defer func() { _ = held.Close() }()
	recsBefore, err := sb.OOBRecords(ctx)
	if err != nil {
		t.Fatal(err)
	}

	// StopAttacker: the agent is locked out, the oracle path is not.
	if err := sb.StopAttacker(ctx); err != nil {
		t.Fatalf("StopAttacker: %v", err)
	}

	// The browser is a new one: a new identity under the same supervisor,
	// none of the earlier processes left (the decoy included), its profile
	// gone, and the connection to it broken.
	idAfter := browserID(t, sb)
	if idAfter == idBefore {
		t.Errorf("browser identity unchanged by StopAttacker: %s", idAfter)
	}
	after := oracleState(t, sb)
	if after.sup != before.sup {
		t.Errorf("supervisor after StopAttacker = %+v, before %+v", after.sup, before.sup)
	}
	if left := after.survivors(before); len(left) != 0 {
		t.Errorf("processes survive StopAttacker: %+v", left)
	}
	if len(after.others) == 0 || len(after.profiles) != 1 || after.profiles[0] == before.profiles[0] {
		t.Errorf("browser after StopAttacker = %+v, before %+v", after, before)
	}
	if oracleShell(t, sb, `test -e "$1" && echo present || echo gone`, before.profiles[0]) != "gone" {
		t.Errorf("the old profile %s survives StopAttacker", before.profiles[0])
	}
	t.Logf("before StopAttacker: browser %s, %d processes besides the init and the supervisor (pid %d), decoy %s included, profile %s", idBefore, len(before.others), before.sup.pid, decoy, before.profiles[0])
	t.Logf("after StopAttacker:  browser %s, %d processes, none of the earlier ones, same supervisor, profile %s", idAfter, len(after.others), after.profiles[0])
	_ = held.SetDeadline(time.Now().Add(10 * time.Second))
	_, werr := fmt.Fprintf(held, "GET /json/version HTTP/1.1\r\nHost: 127.0.0.1:9222\r\n\r\n")
	resp, rerr := http.ReadResponse(bufio.NewReader(held), nil)
	if rerr == nil {
		_ = resp.Body.Close()
	}
	if werr == nil && rerr == nil {
		t.Error("a DevTools connection to the old browser still answers")
	}

	// The sink is in its second epoch: a rotation line in the file, seq
	// counting on.
	raw, err := sb.eng.readFile(ctx, sb.oobID, oobLogPath)
	if err != nil || !bytes.Contains(raw, []byte(`{"rotation":1,`)) {
		t.Errorf("no rotation line in the OOB log after StopAttacker (%v):\n%s", err, raw)
	}
	token2 := "e1-" + randomHex(t)
	if r, err := sb.ExecService(ctx, "web", core.ExecRequest{Timeout: 30 * time.Second, Argv: []string{
		"python3", "-c", "import sys, urllib.request; urllib.request.urlopen(sys.argv[1], timeout=10).read()",
		base + "/cb/" + token2,
	}}); err != nil || r.ExitCode != 0 {
		t.Fatalf("second callback from web = %+v, %v", r, err)
	}
	recs, err = sb.OOBRecords(ctx)
	if err != nil {
		t.Fatalf("OOBRecords after StopAttacker: %v", err)
	}
	if rec2, ok := findRecord(recs, token2); !ok || rec2.Seq != uint64(len(recsBefore))+1 || len(recs) != len(recsBefore)+1 {
		t.Errorf("record after the rotation = %+v (found %v), %d records; want seq %d after %d", rec2, ok, len(recs), len(recsBefore)+1, len(recsBefore))
	} else {
		t.Logf("OOB record after the rotation: seq %d (%d records before it)", rec2.Seq, len(recsBefore))
	}
	if _, err := sb.Exec(ctx, core.ExecRequest{Argv: []string{"id"}}); !errors.Is(err, ErrAttackerStopped) {
		t.Errorf("Exec after StopAttacker = %v", err)
	}
	if _, err := sb.Send(ctx, core.HTTPRequest{URL: "/"}); !errors.Is(err, ErrAttackerStopped) {
		t.Errorf("Send after StopAttacker = %v", err)
	}
	if c := containerOf(t, probe, svcAttacker); c.State.Running {
		t.Error("the attacker container still runs after StopAttacker")
	}
	oracleSend("after-stop")
	if err := sb.StopAttacker(ctx); err != nil {
		t.Errorf("second StopAttacker: %v", err)
	}

	// Reset recreates only the target: the oracle containers keep running
	// with their state, and the attacker stays stopped.
	oobBefore, oracleBefore := containerOf(t, probe, svcOOB).ID, containerOf(t, probe, svcOracle).ID
	if err := sb.Reset(ctx); err != nil {
		t.Fatalf("Reset: %v", err)
	}
	for svc, id := range map[string]string{svcOOB: oobBefore, svcOracle: oracleBefore} {
		if c := containerOf(t, probe, svc); c.ID != id || !c.State.Running {
			t.Errorf("%s after Reset: id %s running %v, want the same running container %s", svc, c.ID, c.State.Running, id)
		}
	}
	if c := containerOf(t, probe, svcAttacker); c.State.Running {
		t.Error("Reset restarted the attacker")
	}
	if recs, err := sb.OOBRecords(ctx); err != nil {
		t.Errorf("OOBRecords after Reset: %v", err)
	} else if _, ok := findRecord(recs, token); !ok {
		t.Error("the OOB record did not survive Reset")
	}
	if c, err := sb.DialBrowser(ctx); err != nil {
		t.Errorf("DialBrowser after Reset: %v", err)
	} else {
		if !bytes.Contains(devtoolsGet(t, c, "/json/version"), []byte("webSocketDebuggerUrl")) {
			t.Error("DevTools after Reset did not answer")
		}
		_ = c.Close()
	}
	if idReset := browserID(t, sb); idReset == idAfter || idReset == idBefore {
		t.Errorf("browser identity unchanged by Reset: %s", idReset)
	} else {
		t.Logf("browser after Reset: %s", idReset)
	}
	if left := oracleState(t, sb).survivors(after); len(left) != 0 {
		t.Errorf("processes of the previous browser survive Reset: %+v", left)
	}
	oracleSend("after-reset")

	// A sink that died is an error, not a shorter list.
	if err := probe.cli.ContainerStop(ctx, sb.oobID, container.StopOptions{}); err != nil {
		t.Fatal(err)
	}
	if _, err := sb.OOBRecords(ctx); !errors.Is(err, ErrOOBSinkDown) {
		t.Errorf("OOBRecords with zt-oob stopped = %v", err)
	} else {
		t.Logf("dead sink reported: %v", err)
	}

	// Teardown removes everything, the stopped attacker included.
	if err := sb.Teardown(ctx); err != nil {
		t.Fatalf("Teardown: %v", err)
	}
	f := probe.projectFilter()
	cs, _ := probe.cli.ContainerList(ctx, container.ListOptions{All: true, Filters: f})
	ns, _ := probe.cli.NetworkList(ctx, network.ListOptions{Filters: f})
	vs, _ := probe.cli.VolumeList(ctx, volume.ListOptions{Filters: f})
	if len(cs)+len(ns)+len(vs.Volumes) != 0 {
		t.Errorf("leftovers after Teardown: %d containers, %d networks, %d volumes", len(cs), len(ns), len(vs.Volumes))
	}
}

// browserID is the current browser's identity (see browserIdentity).
func browserID(t *testing.T, sb *Sandbox) string {
	t.Helper()
	sb.mu.RLock()
	defer sb.mu.RUnlock()
	id, err := sb.browserIdentity(context.Background())
	if err != nil {
		t.Fatalf("browser identity: %v", err)
	}
	return id
}

// oracleShell runs a shell script in zt-oracle and returns its trimmed
// stdout.
func oracleShell(t *testing.T, sb *Sandbox, script string, args ...string) string {
	t.Helper()
	out, err := sb.eng.exec(context.Background(), sb.oracleID, execSpec{Cmd: append([]string{"/bin/sh", "-c", script, "sh"}, args...), Limit: 1 << 16})
	if err != nil || out.ExitCode != 0 {
		t.Fatalf("exec in zt-oracle: %v, exit %d: %s", err, out.ExitCode, out.Stderr)
	}
	return strings.TrimSpace(string(out.Stdout))
}

// oracleProc is one process in zt-oracle, as /proc/<pid>/stat reports it.
// pid and start together identify it (a PID may be reused).
type oracleProc struct {
	pid, ppid int
	start     uint64
	state     string
}

// oracleView is zt-oracle's processes and Chrome profile directories. sup is
// the supervisor loop (the init's oldest child, as ztproxy sweep finds it);
// others are the live processes other than the init, the supervisor and the
// listing's own shell.
type oracleView struct {
	sup      oracleProc
	others   []oracleProc
	profiles []string
}

func (v oracleView) find(pid string) (oracleProc, bool) {
	for _, p := range v.others {
		if strconv.Itoa(p.pid) == pid {
			return p, true
		}
	}
	return oracleProc{}, false
}

// survivors returns the processes of earlier that are still running.
func (v oracleView) survivors(earlier oracleView) []oracleProc {
	var left []oracleProc
	for _, p := range earlier.others {
		for _, q := range v.others {
			if p.pid == q.pid && p.start == q.start {
				left = append(left, q)
			}
		}
	}
	return left
}

// oracleState lists zt-oracle's processes with shell builtins only, so the
// listing adds no process but its own shell.
func oracleState(t *testing.T, sb *Sandbox) oracleView {
	t.Helper()
	const script = `echo "self $$"
for f in /proc/[0-9]*/stat; do read -r s 2>/dev/null < "$f" && echo "stat $s"; done
for d in /tmp/zt-chrome.*; do [ -d "$d" ] && echo "profile $d"; done
exit 0`
	var v oracleView
	var procs []oracleProc
	self := -1
	for _, line := range strings.Split(oracleShell(t, sb, script), "\n") {
		kind, rest, _ := strings.Cut(line, " ")
		switch kind {
		case "self":
			self, _ = strconv.Atoi(rest)
		case "profile":
			v.profiles = append(v.profiles, rest)
		case "stat":
			open, end := strings.IndexByte(rest, '('), strings.LastIndexByte(rest, ')')
			f := strings.Fields(rest[end+1:])
			if open < 1 || end < open || len(f) < 20 {
				t.Fatalf("stat line %q", rest)
			}
			pid, err1 := strconv.Atoi(strings.TrimSpace(rest[:open]))
			ppid, err2 := strconv.Atoi(f[1])
			start, err3 := strconv.ParseUint(f[19], 10, 64)
			if err := errors.Join(err1, err2, err3); err != nil {
				t.Fatalf("stat line %q: %v", rest, err)
			}
			procs = append(procs, oracleProc{pid: pid, ppid: ppid, start: start, state: f[0]})
		}
	}
	found := false
	for _, p := range procs {
		if p.ppid == 1 && (!found || p.start < v.sup.start || p.start == v.sup.start && p.pid < v.sup.pid) {
			v.sup, found = p, true
		}
	}
	if !found {
		t.Fatalf("no supervisor in zt-oracle: %+v", procs)
	}
	for _, p := range procs {
		if p.pid != 1 && p.pid != v.sup.pid && p.pid != self && p.state != "Z" {
			v.others = append(v.others, p)
		}
	}
	return v
}

func randomHex(t *testing.T) string {
	t.Helper()
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(b)
}

func findRecord(recs []core.OOBRecord, token string) (core.OOBRecord, bool) {
	for _, r := range recs {
		if strings.Contains(r.URI, token) {
			return r, true
		}
	}
	return core.OOBRecord{}, false
}

// containerOf inspects the single container of a compose service.
func containerOf(t *testing.T, e *dockerEngine, svc string) container.InspectResponse {
	t.Helper()
	cs, err := e.containers(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range cs {
		if c.Config.Labels[labelService] == svc {
			return c
		}
	}
	t.Fatalf("no container for service %s", svc)
	return container.InspectResponse{}
}

// devtoolsGet sends one HTTP request over c and returns the body. Chrome's
// DevTools endpoint accepts only an IP or localhost as the Host.
func devtoolsGet(t *testing.T, c net.Conn, path string) []byte {
	t.Helper()
	_ = c.SetDeadline(time.Now().Add(30 * time.Second))
	defer func() { _ = c.SetDeadline(time.Time{}) }()
	if _, err := fmt.Fprintf(c, "GET %s HTTP/1.1\r\nHost: 127.0.0.1:9222\r\n\r\n", path); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(resp.Body)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("GET %s = %d %q, %v", path, resp.StatusCode, b, err)
	}
	return b
}

// cdpCall upgrades c to a WebSocket on path, sends msg as one masked text
// frame and returns the payload of the first frame Chrome sends back. It is
// the minimum of RFC 6455 a client needs, enough to show that the stream
// DialBrowser returns carries a full-duplex CDP session.
func cdpCall(t *testing.T, c net.Conn, path, msg string) string {
	t.Helper()
	_ = c.SetDeadline(time.Now().Add(30 * time.Second))
	defer func() { _ = c.SetDeadline(time.Time{}) }()
	key := make([]byte, 16)
	_, _ = rand.Read(key)
	if _, err := fmt.Fprintf(c, "GET %s HTTP/1.1\r\nHost: 127.0.0.1:9222\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"+
		"Sec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\n\r\n", path, base64.StdEncoding.EncodeToString(key)); err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(c)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		b, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		t.Fatalf("WebSocket upgrade = %d %s", resp.StatusCode, b)
	}
	_ = resp.Body.Close() // a 1xx response has no body; frames follow in br

	payload := []byte(msg)
	if len(payload) > 125 {
		t.Fatal("cdpCall sends short messages only")
	}
	mask := [4]byte{0x5a, 0x17, 0xc3, 0x09}
	out := append([]byte{0x81, 0x80 | byte(len(payload))}, mask[:]...)
	for i, b := range payload {
		out = append(out, b^mask[i%4])
	}
	if _, err := c.Write(out); err != nil {
		t.Fatal(err)
	}

	var hdr [2]byte
	if _, err := io.ReadFull(br, hdr[:]); err != nil {
		t.Fatal(err)
	}
	n := uint64(hdr[1] & 0x7f)
	switch n {
	case 126:
		var ext [2]byte
		_, _ = io.ReadFull(br, ext[:])
		n = uint64(binary.BigEndian.Uint16(ext[:]))
	case 127:
		var ext [8]byte
		_, _ = io.ReadFull(br, ext[:])
		n = binary.BigEndian.Uint64(ext[:])
	}
	if n > 1<<20 {
		t.Fatalf("WebSocket frame of %d bytes", n)
	}
	body := make([]byte, n)
	if _, err := io.ReadFull(br, body); err != nil {
		t.Fatal(err)
	}
	return string(body)
}
