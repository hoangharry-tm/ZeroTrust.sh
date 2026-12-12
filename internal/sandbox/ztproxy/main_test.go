package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"reflect"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/core"
)

// TestShapesMatchCore pins the duplicated wire types to their core
// counterparts: same field names, types and JSON tags. If core changes, this
// fails instead of the host silently mis-decoding the proxy log.
func TestShapesMatchCore(t *testing.T) {
	pairs := []struct{ local, core any }{
		{httpRequest{}, core.HTTPRequest{}},
		{httpResponse{}, core.HTTPResponse{}},
		{logEntry{}, core.ProxyLogEntry{}},
		{oobRecord{}, core.OOBRecord{}},
	}
	for _, p := range pairs {
		lt, ct := reflect.TypeOf(p.local), reflect.TypeOf(p.core)
		if lt.NumField() != ct.NumField() {
			t.Fatalf("%s has %d fields, core.%s has %d", lt.Name(), lt.NumField(), ct.Name(), ct.NumField())
		}
		for i := range lt.NumField() {
			lf, cf := lt.Field(i), ct.Field(i)
			if lf.Name != cf.Name || lf.Tag.Get("json") != cf.Tag.Get("json") {
				t.Errorf("%s field %d = %s %q, core has %s %q", lt.Name(), i, lf.Name, lf.Tag.Get("json"), cf.Name, cf.Tag.Get("json"))
			}
			if lf.Type.Kind() != cf.Type.Kind() {
				t.Errorf("%s.%s kind %s, core has %s", lt.Name(), lf.Name, lf.Type.Kind(), cf.Type.Kind())
			}
		}
	}

	// And a real round trip through JSON, including a non-UTF-8 body.
	want := core.ProxyLogEntry{
		ID: "px-1", Time: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC), Src: "10.0.0.2:5555", Dst: "web:3000",
		Request:  core.HTTPRequest{Method: "POST", URL: "http://zt-target:8080/a", Headers: map[string][]string{"X": {"1"}}, Body: []byte{0xff, 0x00}},
		Response: &core.HTTPResponse{Status: 200, Body: []byte("ok")},
	}
	b, err := json.Marshal(logEntry{
		ID: want.ID, Time: want.Time, Src: want.Src, Dst: want.Dst,
		Request:  httpRequest(want.Request),
		Response: &httpResponse{Status: 200, Body: []byte("ok")},
	})
	if err != nil {
		t.Fatal(err)
	}
	var got core.ProxyLogEntry
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("round trip mismatch:\n got %+v\nwant %+v", got, want)
	}
}

// TestOOBRecordMatchesCore pins oobRecord to core.OOBRecord in both
// directions: the conversions compile only while the two have the same
// fields in the same order, and the JSON round trips catch a tag that drifts
// on either side.
func TestOOBRecordMatchesCore(t *testing.T) {
	local := oobRecord{
		Seq: 7, Time: time.Date(2026, 1, 2, 3, 4, 5, 6, time.UTC), Protocol: "http",
		Method: "GET", URI: "/cb/tok?x=1", Host: "zt-oob:8081", SrcIP: "172.31.0.5",
	}
	b, err := json.Marshal(local)
	if err != nil {
		t.Fatal(err)
	}
	var fromLocal core.OOBRecord
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&fromLocal); err != nil {
		t.Fatal(err)
	}
	if fromLocal != core.OOBRecord(local) {
		t.Errorf("sink -> core: %+v, want %+v", fromLocal, core.OOBRecord(local))
	}

	b, err = json.Marshal(core.OOBRecord(local))
	if err != nil {
		t.Fatal(err)
	}
	var fromCore oobRecord
	dec = json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&fromCore); err != nil {
		t.Fatal(err)
	}
	if fromCore != local {
		t.Errorf("core -> sink: %+v, want %+v", fromCore, local)
	}
}

func listen(t *testing.T) (net.Listener, error) {
	t.Helper()
	var lc net.ListenConfig
	return lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
}

func do(t *testing.T, method, url, body string) (*http.Response, error) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), method, url, strings.NewReader(body))
	if err != nil {
		return nil, err
	}
	return http.DefaultClient.Do(req)
}

// upstreamRecorder is a fake target app that records what reached it.
type upstreamRecorder struct {
	mu   sync.Mutex
	reqs []recorded
}

type recorded struct {
	method, requestURI, host string
	header                   http.Header
	body                     []byte
}

func (u *upstreamRecorder) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	b, _ := io.ReadAll(r.Body)
	u.mu.Lock()
	u.reqs = append(u.reqs, recorded{r.Method, r.RequestURI, r.Host, r.Header.Clone(), b})
	u.mu.Unlock()
	w.Header().Set("X-App", "yes")
	w.WriteHeader(http.StatusTeapot)
	_, _ = w.Write([]byte("app-body:" + string(b)))
}

func (u *upstreamRecorder) last(t *testing.T) recorded {
	t.Helper()
	u.mu.Lock()
	defer u.mu.Unlock()
	if len(u.reqs) == 0 {
		t.Fatal("upstream received nothing")
	}
	return u.reqs[len(u.reqs)-1]
}

type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) entries(t *testing.T) []logEntry {
	t.Helper()
	l.mu.Lock()
	defer l.mu.Unlock()
	var out []logEntry
	sc := bufio.NewScanner(bytes.NewReader(l.b.Bytes()))
	sc.Buffer(make([]byte, 0, 1<<20), 64<<20)
	for sc.Scan() {
		var e logEntry
		if err := json.Unmarshal(sc.Bytes(), &e); err != nil {
			t.Fatalf("bad log line %q: %v", sc.Text(), err)
		}
		out = append(out, e)
	}
	return out
}

func startProxy(t *testing.T, upstream string, bodyCap int) (*httptest.Server, *lockedBuffer) {
	t.Helper()
	u, err := url.Parse(upstream)
	if err != nil {
		t.Fatal(err)
	}
	logBuf := &lockedBuffer{}
	p, err := newProxy(u, logBuf, bodyCap)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(p)
	t.Cleanup(srv.Close)
	return srv, logBuf
}

func TestProxyForwardsVerbatimAndLogs(t *testing.T) {
	app := &upstreamRecorder{}
	up := httptest.NewServer(app)
	defer up.Close()
	px, logBuf := startProxy(t, up.URL, defaultBodyCap)

	// A path-traversal style request-target must reach the app unnormalised.
	rawPath := "/static/..%2f../etc/passwd?q=%27%20OR%201=1--"
	req, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, px.URL+rawPath, strings.NewReader("payload"))
	req.Host = "zt-target:8080"
	req.Header.Set("X-Forwarded-For", "127.0.0.1")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()

	if resp.StatusCode != http.StatusTeapot || string(body) != "app-body:payload" {
		t.Fatalf("client got %d %q", resp.StatusCode, body)
	}
	got := app.last(t)
	if got.requestURI != rawPath {
		t.Errorf("app saw request-target %q, want %q", got.requestURI, rawPath)
	}
	if got.host != "zt-target:8080" {
		t.Errorf("app saw Host %q, want the attacker's", got.host)
	}
	if xff := got.header.Get("X-Forwarded-For"); xff != "127.0.0.1" {
		t.Errorf("app saw X-Forwarded-For %q, want the client-supplied value only", xff)
	}

	entries := logBuf.entries(t)
	if len(entries) != 1 {
		t.Fatalf("want 1 log entry, got %d", len(entries))
	}
	e := entries[0]
	if e.ID == "" || e.Time.IsZero() || e.Src == "" || e.Dst != strings.TrimPrefix(up.URL, "http://") {
		t.Errorf("bad entry metadata: %+v", e)
	}
	if e.Request.Method != http.MethodPost || e.Request.URL != "http://zt-target:8080"+rawPath || string(e.Request.Body) != "payload" {
		t.Errorf("bad logged request: %+v", e.Request)
	}
	if e.Request.Headers["Host"][0] != "zt-target:8080" {
		t.Errorf("logged request lost Host: %v", e.Request.Headers)
	}
	if e.Response == nil || e.Response.Status != http.StatusTeapot || string(e.Response.Body) != "app-body:payload" || e.Response.Headers["X-App"][0] != "yes" {
		t.Errorf("bad logged response: %+v", e.Response)
	}
}

// TestLogIDsAreGapless checks the property the host relies on to detect lost
// entries: under concurrency, IDs still appear in file order as 1, 2, 3...
func TestLogIDsAreGapless(t *testing.T) {
	up := httptest.NewServer(&upstreamRecorder{})
	defer up.Close()
	px, logBuf := startProxy(t, up.URL, defaultBodyCap)

	const n = 32
	var wg sync.WaitGroup
	for range n {
		wg.Go(func() {
			if resp, err := do(t, http.MethodGet, px.URL+"/", ""); err == nil {
				_, _ = io.Copy(io.Discard, resp.Body)
				_ = resp.Body.Close()
			}
		})
	}
	wg.Wait()

	entries := logBuf.entries(t)
	if len(entries) != n {
		t.Fatalf("want %d entries, got %d", n, len(entries))
	}
	prefix, _, _ := strings.Cut(strings.TrimPrefix(entries[0].ID, "px-"), "-")
	for i, e := range entries {
		if want := fmt.Sprintf("px-%s-%06d", prefix, i+1); e.ID != want {
			t.Fatalf("entry %d has ID %s, want %s", i, e.ID, want)
		}
	}
}

// TestProxyIsNotAnOpenRelay sends an absolute-form request naming another host.
// It must still land on the configured upstream.
func TestProxyIsNotAnOpenRelay(t *testing.T) {
	app := &upstreamRecorder{}
	up := httptest.NewServer(app)
	defer up.Close()
	px, logBuf := startProxy(t, up.URL, defaultBodyCap)

	conn, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", strings.TrimPrefix(px.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	_, _ = fmt.Fprint(conn, "GET http://example.invalid/steal HTTP/1.1\r\nHost: example.invalid\r\nConnection: close\r\n\r\n")
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusTeapot {
		t.Fatalf("status %d: request did not reach the configured upstream", resp.StatusCode)
	}
	if got := app.last(t); got.requestURI != "/steal" {
		t.Errorf("upstream saw %q", got.requestURI)
	}
	if e := logBuf.entries(t); len(e) != 1 || e[0].Request.URL != "http://example.invalid/steal" {
		t.Errorf("log should record the URL as the client sent it: %+v", e)
	}
}

func TestProxyUpstreamDownLogsNoResponse(t *testing.T) {
	ln, err := listen(t)
	if err != nil {
		t.Fatal(err)
	}
	dead := "http://" + ln.Addr().String()
	_ = ln.Close()
	px, logBuf := startProxy(t, dead, defaultBodyCap)

	resp, err := do(t, http.MethodGet, px.URL+"/x", "")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("status %d, want 502", resp.StatusCode)
	}
	e := logBuf.entries(t)
	if len(e) != 1 || e[0].Response != nil {
		t.Fatalf("want one entry with no response, got %+v", e)
	}
}

func TestProxyCapsLoggedBodyButForwardsAll(t *testing.T) {
	app := &upstreamRecorder{}
	up := httptest.NewServer(app)
	defer up.Close()
	px, logBuf := startProxy(t, up.URL, 8)

	big := strings.Repeat("A", 100)
	resp, err := do(t, http.MethodPost, px.URL+"/", big)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if string(body) != "app-body:"+big {
		t.Fatalf("forwarded response truncated: %d bytes", len(body))
	}
	if got := app.last(t); string(got.body) != big {
		t.Fatalf("forwarded request truncated: %d bytes", len(got.body))
	}
	e := logBuf.entries(t)[0]
	if len(e.Request.Body) != 8 || len(e.Response.Body) != 8 {
		t.Errorf("logged bodies not capped: req %d resp %d", len(e.Request.Body), len(e.Response.Body))
	}
}

func TestSendReportsResponseVerbatim(t *testing.T) {
	var gotUA []string
	var gotHost string
	var gotBody []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotUA = r.Header.Values("User-Agent")
		gotHost = r.Host
		gotBody, _ = io.ReadAll(r.Body)
		w.Header().Set("Location", "/elsewhere")
		w.Header().Set("Content-Encoding", "gzip")
		w.WriteHeader(http.StatusFound)
		_, _ = w.Write([]byte{0x1f, 0x8b, 0xff})
	}))
	defer srv.Close()

	in := sendInput{Request: httpRequest{
		Method:  http.MethodPut,
		URL:     srv.URL + "/a",
		Headers: map[string][]string{"Host": {"spoofed.local"}},
		Body:    []byte{0x00, 0xfe},
	}}
	stdin, _ := json.Marshal(in)
	var stdout bytes.Buffer
	if err := run([]string{"send"}, bytes.NewReader(stdin), &stdout); err != nil {
		t.Fatal(err)
	}
	var out sendOutput
	if err := json.Unmarshal(stdout.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if out.Error != "" || out.Response == nil {
		t.Fatalf("unexpected output %+v", out)
	}
	if out.Response.Status != http.StatusFound {
		t.Errorf("redirect was followed: status %d", out.Response.Status)
	}
	if !bytes.Equal(out.Response.Body, []byte{0x1f, 0x8b, 0xff}) {
		t.Errorf("body altered: %x", out.Response.Body)
	}
	if len(gotUA) != 0 {
		t.Errorf("default User-Agent added: %v", gotUA)
	}
	if gotHost != "spoofed.local" || !bytes.Equal(gotBody, []byte{0x00, 0xfe}) {
		t.Errorf("target saw host %q body %x", gotHost, gotBody)
	}
}

func TestSendReportsTransportErrorInJSON(t *testing.T) {
	ln, _ := listen(t)
	addr := ln.Addr().String()
	_ = ln.Close()
	stdin, _ := json.Marshal(sendInput{Request: httpRequest{URL: "http://" + addr + "/"}, TimeoutMS: 2000})
	var stdout bytes.Buffer
	if err := run([]string{"send"}, bytes.NewReader(stdin), &stdout); err != nil {
		t.Fatal(err)
	}
	var out sendOutput
	_ = json.Unmarshal(stdout.Bytes(), &out)
	if out.Error == "" || out.Response != nil {
		t.Fatalf("want an error and no response, got %+v", out)
	}
}

func TestClassifyDialError(t *testing.T) {
	wrap := func(errno error) error {
		return &net.OpError{Op: "dial", Net: "tcp", Err: &os.SyscallError{Syscall: "connect", Err: errno}}
	}
	cases := []struct {
		name string
		err  error
		want bool
	}{
		{"refused", wrap(syscall.ECONNREFUSED), true},
		{"reset", wrap(syscall.ECONNRESET), true},
		{"net unreachable", wrap(syscall.ENETUNREACH), false},
		{"host unreachable", wrap(syscall.EHOSTUNREACH), false},
		{"timeout", context.DeadlineExceeded, false},
		{"dns", &net.DNSError{Err: "no such host", Name: "x", IsNotFound: true}, false},
		{"other", errors.New("boom"), false},
	}
	for _, c := range cases {
		if got, _ := classifyDialError(c.err); got != c.want {
			t.Errorf("%s: reachable=%v, want %v", c.name, got, c.want)
		}
	}
}

func TestProbeLocal(t *testing.T) {
	ln, err := listen(t)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	closed, _ := listen(t)
	closedAddr := closed.Addr().String()
	_ = closed.Close()

	var stdout bytes.Buffer
	if err := run([]string{"probe", "-timeout", "2s", ln.Addr().String(), closedAddr}, nil, &stdout); err != nil {
		t.Fatal(err)
	}
	var res []probeResult
	if err := json.Unmarshal(stdout.Bytes(), &res); err != nil {
		t.Fatal(err)
	}
	if len(res) != 2 {
		t.Fatalf("want 2 results, got %d", len(res))
	}
	if !res[0].Connected || !res[0].Reachable {
		t.Errorf("open port: %+v", res[0])
	}
	if res[1].Connected || !res[1].Reachable {
		t.Errorf("closed port should be reachable-but-refused: %+v", res[1])
	}
}

func TestRunRejectsUnknownSubcommand(t *testing.T) {
	if err := run([]string{"bogus"}, nil, io.Discard); err == nil {
		t.Fatal("want error")
	}
	if err := run(nil, nil, io.Discard); err == nil {
		t.Fatal("want usage error")
	}
}
