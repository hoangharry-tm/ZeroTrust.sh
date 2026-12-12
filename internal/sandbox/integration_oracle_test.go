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
// a WebSocket CDP call), the oracle's Send is logged with zt-oracle as its
// source, StopAttacker locks the agent out without touching the oracle path,
// and Reset leaves the oracle containers and their state alone.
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

	// StopAttacker: the agent is locked out, the oracle path is not.
	if err := sb.StopAttacker(ctx); err != nil {
		t.Fatalf("StopAttacker: %v", err)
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
	oracleSend("after-reset")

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
