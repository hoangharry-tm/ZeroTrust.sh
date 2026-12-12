package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/core"
)

// oobLog splits a sink's log into records and the rotation numbers between
// them, failing on any line that is neither.
func oobLog(t *testing.T, b []byte) (recs []core.OOBRecord, rotations []uint64) {
	t.Helper()
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(nil, 1<<20)
	for sc.Scan() {
		if bytes.Contains(sc.Bytes(), []byte(`"rotation":`)) {
			var r oobRotation
			if err := json.Unmarshal(sc.Bytes(), &r); err != nil || r.Rotation == 0 {
				t.Fatalf("bad rotation line %q: %v", sc.Text(), err)
			}
			rotations = append(rotations, r.Rotation)
			continue
		}
		var r core.OOBRecord
		dec := json.NewDecoder(bytes.NewReader(sc.Bytes()))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&r); err != nil {
			t.Fatalf("bad record line %q: %v", sc.Text(), err)
		}
		recs = append(recs, r)
	}
	return recs, rotations
}

func testSink(w io.Writer, records uint64, field int) *oobSink {
	return newOOBSink(w, oobState{}, oobLimits{records: records, field: field, rotations: 1})
}

func TestOOBRecordsRequests(t *testing.T) {
	logBuf := &lockedBuffer{}
	sink := testSink(logBuf, 100, 1024)
	sink.now = func() time.Time { return time.Date(2026, 1, 2, 3, 4, 5, 0, time.FixedZone("x", 3600)) }
	srv := httptest.NewServer(sink)
	defer srv.Close()

	// Raw request lines, so the records are checked against exactly what was
	// on the wire: an origin-form target with an odd method and Host, then an
	// absolute-form target, whose host wins over the Host header (RFC 9112
	// section 3.2.2; net/http drops the header).
	for _, raw := range []string{
		"PROPFIND /cb/tok-123?x=%2e HTTP/1.1\r\nHost: tok.zt-oob:8081\r\nContent-Length: 4\r\n\r\nbody",
		"GET http://evil.example/cb/tok-456 HTTP/1.1\r\nHost: zt-oob:8081\r\n\r\n",
	} {
		if status, body := rawRequest(t, srv.Listener.Addr().String(), raw); status != 200 || body != "ok" {
			t.Fatalf("reply = %d %q, want 200 ok", status, body)
		}
	}

	recs, _ := oobLog(t, logBuf.snapshot())
	when := time.Date(2026, 1, 2, 2, 4, 5, 0, time.UTC)
	want := []core.OOBRecord{
		{Seq: 1, Time: when, Protocol: "http", Method: "PROPFIND", URI: "/cb/tok-123?x=%2e", Host: "tok.zt-oob:8081", SrcIP: "127.0.0.1"},
		{Seq: 2, Time: when, Protocol: "http", Method: "GET", URI: "http://evil.example/cb/tok-456", Host: "evil.example", SrcIP: "127.0.0.1"},
	}
	if !slices.Equal(recs, want) {
		t.Errorf("records = %+v\nwant      %+v", recs, want)
	}
	if bytes.Contains(logBuf.snapshot(), []byte("body")) {
		t.Error("the request body must not be recorded")
	}
}

// rawRequest writes raw on a fresh connection and returns the reply. The
// sink serves one request per connection (no keep-alive).
func rawRequest(t *testing.T, addr, raw string) (int, string) {
	t.Helper()
	conn, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	if _, err := io.WriteString(conn, raw); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(body)
}

// TestOOBBounds: past the record cap the sink keeps answering but writes
// nothing, and every recorded field is capped.
func TestOOBBounds(t *testing.T) {
	logBuf := &lockedBuffer{}
	const maxRecords, maxField = 5, 16
	srv := httptest.NewServer(testSink(logBuf, maxRecords, maxField))
	defer srv.Close()

	long := "/" + strings.Repeat("a", 200)
	var wg sync.WaitGroup
	for range 20 {
		wg.Go(func() {
			resp, err := do(t, "GET", srv.URL+long, "")
			if err != nil {
				t.Error(err)
				return
			}
			_ = resp.Body.Close()
			if resp.StatusCode != 200 {
				t.Errorf("status %d after the cap, want 200", resp.StatusCode)
			}
		})
	}
	wg.Wait()

	recs, _ := oobLog(t, logBuf.snapshot())
	if len(recs) != maxRecords {
		t.Fatalf("got %d records, want the cap of %d", len(recs), maxRecords)
	}
	for i, r := range recs {
		if r.Seq != uint64(i+1) {
			t.Errorf("record %d has seq %d; want a gapless 1..n sequence in file order", i, r.Seq)
		}
		if r.URI != long[:maxField] || r.Method != "GET" || r.SrcIP != "127.0.0.1" {
			t.Errorf("record = %+v, want the uri cut to %d bytes", r, maxField)
		}
	}

	// One more line would not fit: the file stays exactly as it was.
	before := len(logBuf.snapshot())
	resp, err := do(t, "GET", srv.URL+"/late", "")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if len(logBuf.snapshot()) != before {
		t.Error("the sink kept writing after its cap")
	}
}

// TestOOBLineBound: the field bound holds after JSON escaping, so a target
// choosing bytes that escape to six (`<`, bytes that are not UTF-8) still
// cannot push a line past oobMaxLine.
func TestOOBLineBound(t *testing.T) {
	logBuf := &lockedBuffer{}
	const maxField = 64
	srv := httptest.NewServer(testSink(logBuf, 100, maxField))
	defer srv.Close()
	for _, uri := range []string{
		"/" + strings.Repeat("<", 3000),
		"/" + strings.Repeat("\xff", 3000),
		"/" + strings.Repeat(`"\`, 1500),
		"/" + strings.Repeat("é<\xe2\x80", 700),
	} {
		if status, _ := rawRequest(t, srv.Listener.Addr().String(), "GET "+uri+" HTTP/1.1\r\nHost: zt-oob:8081\r\n\r\n"); status != 200 {
			t.Fatalf("status %d for %.20q", status, uri)
		}
	}
	lines := bytes.SplitAfter(logBuf.snapshot(), []byte{'\n'})
	lines = lines[:len(lines)-1]
	if len(lines) != 4 {
		t.Fatalf("got %d lines, want 4", len(lines))
	}
	for _, l := range lines {
		if len(l) > oobMaxLine(maxField) {
			t.Errorf("line of %d bytes exceeds oobMaxLine = %d", len(l), oobMaxLine(maxField))
		}
		// The field as written, escapes and all (decoding would turn each
		// \ufffd escape back into a 3-byte rune).
		var raw map[string]json.RawMessage
		if err := json.Unmarshal(l, &raw); err != nil {
			t.Fatal(err)
		}
		if n := len(raw["uri"]) - 2; n > maxField || n < maxField-6 {
			t.Errorf("uri is written as %d bytes, want the longest prefix within %d", n, maxField)
		}
	}
}

func TestFitJSON(t *testing.T) {
	for _, c := range []struct {
		in   string
		max  int
		want string
	}{
		{"abc", 5, "abc"},
		{"abcdef", 3, "abc"},
		{"aé", 2, "a"},
		{"aé", 3, "aé"},
		{"é", 1, ""},
		{"a<b", 6, "a"},  // < encodes as <
		{"a<b", 7, "a<"}, //
		{"\n\n\n", 4, "\n\n"},
		{"\x00x", 6, "\x00"},
		{"\xffa", 5, ""}, // a byte that is not UTF-8 becomes �
		{"\xe2\x80", 6, "\xe2"},
	} {
		if got := fitJSON(c.in, c.max); got != c.want {
			t.Errorf("fitJSON(%q, %d) = %q, want %q", c.in, c.max, got, c.want)
		}
	}
	// Against every short mixture: the result fits, is a prefix cut at a
	// rune boundary, and is the longest such prefix.
	alphabet := []string{"a", "<", "\"", "\n", "\x01", "é", " ", "\xff", "\xe2\x82"}
	var gen func(s string, depth int)
	gen = func(s string, depth int) {
		for maxBytes := range 13 {
			got := fitJSON(s, maxBytes)
			if !strings.HasPrefix(s, got) || jsonLen(got) > maxBytes {
				t.Fatalf("fitJSON(%q, %d) = %q", s, maxBytes, got)
			}
			if rest := s[len(got):]; rest != "" {
				_, size := utf8.DecodeRuneInString(rest)
				if jsonLen(s[:len(got)+size]) <= maxBytes {
					t.Fatalf("fitJSON(%q, %d) = %q, not the longest prefix", s, maxBytes, got)
				}
			}
		}
		if depth == 0 {
			return
		}
		for _, a := range alphabet {
			gen(s+a, depth-1)
		}
	}
	gen("", 3)
}

func TestOOBRotation(t *testing.T) {
	logBuf := &lockedBuffer{}
	sink := testSink(logBuf, 2, 1024)
	srv := httptest.NewServer(sink)
	defer srv.Close()
	hit := func(n int) {
		for range n {
			resp, err := do(t, "GET", srv.URL+"/cb", "")
			if err != nil {
				t.Fatal(err)
			}
			_ = resp.Body.Close()
		}
	}
	hit(3) // one past the cap
	for _, bad := range []uint64{0, 2} {
		if _, err := sink.rotate(bad); err == nil {
			t.Errorf("rotate(%d) at epoch 0: want an error", bad)
		}
	}
	if seq, err := sink.rotate(1); err != nil || seq != 2 {
		t.Fatalf("rotate(1) = %d, %v", seq, err)
	}
	// A retried request for the same epoch changes nothing.
	n := len(logBuf.snapshot())
	if seq, err := sink.rotate(1); err != nil || seq != 2 || len(logBuf.snapshot()) != n {
		t.Fatalf("repeated rotate(1) = %d, %v (log grew by %d bytes)", seq, err, len(logBuf.snapshot())-n)
	}
	hit(3) // the cap starts over
	if _, err := sink.rotate(2); err == nil {
		t.Error("rotate(2) past the limit of 1: want an error")
	}

	recs, rotations := oobLog(t, logBuf.snapshot())
	var seqs []uint64
	for _, r := range recs {
		seqs = append(seqs, r.Seq)
	}
	if !slices.Equal(seqs, []uint64{1, 2, 3, 4}) || !slices.Equal(rotations, []uint64{1}) {
		t.Errorf("seqs %v, rotations %v; want 1 2 | 3 4 (seq keeps counting, the cap starts over)", seqs, rotations)
	}
	if lines := strings.Split(string(logBuf.snapshot()), "\n"); !strings.Contains(lines[2], `"rotation":1`) {
		t.Errorf("rotation line is not between the epochs: %q", lines)
	}
}

// shortTempDir is a temporary directory with a path short enough for a Unix
// socket (macOS caps socket paths at 104 bytes; t.TempDir is longer).
func shortTempDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "zt")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

func TestOOBRotateCommand(t *testing.T) {
	sock := filepath.Join(shortTempDir(t), "oob.sock")
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	logBuf := &lockedBuffer{}
	sink := testSink(logBuf, 10, 1024)
	go sink.serveControl(ln)

	var out bytes.Buffer
	if err := run([]string{"oob-rotate", "-control", sock}, nil, &out); err != nil || out.String() != "ok rotation 1 seq 0\n" {
		t.Fatalf("oob-rotate = %q, %v", out.String(), err)
	}
	if err := run([]string{"oob-rotate", "-control", sock, "-to", "1"}, nil, io.Discard); err != nil {
		t.Errorf("repeated oob-rotate = %v, want success", err)
	}
	if err := run([]string{"oob-rotate", "-control", sock, "-to", "2"}, nil, io.Discard); err == nil || !strings.Contains(err.Error(), "past the limit") {
		t.Errorf("oob-rotate past the limit = %v", err)
	}
	if _, rotations := oobLog(t, logBuf.snapshot()); !slices.Equal(rotations, []uint64{1}) {
		t.Errorf("rotations in the log = %v, want [1]", rotations)
	}

	// Anything but a rotation request is refused.
	c, err := (&net.Dialer{}).DialContext(t.Context(), "unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.WriteString(c, "truncate\n")
	reply, _ := io.ReadAll(c)
	_ = c.Close()
	if !strings.HasPrefix(string(reply), "error: unknown request") {
		t.Errorf("reply to a bad request = %q", reply)
	}

	if err := run([]string{"oob-rotate", "-control", filepath.Join(shortTempDir(t), "none.sock")}, nil, io.Discard); err == nil {
		t.Error("oob-rotate without a sink: want an error")
	}
	if err := run([]string{"oob-rotate", "extra"}, nil, io.Discard); err == nil {
		t.Error("oob-rotate with an argument: want a usage error")
	}
}

// TestOOBRecoversAfterRestart: a restarted sink continues seq, the epoch and
// its record count from the file, and cuts off a half-written line.
func TestOOBRecoversAfterRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "oob.jsonl")
	line := func(seq int) string {
		return `{"seq":` + strconv.Itoa(seq) + `,"time":"2026-01-01T00:00:00Z","protocol":"http","uri":"/x"}` + "\n"
	}
	prior := line(1) + line(2) + line(3) + `{"rotation":1,"time":"2026-01-01T00:00:00Z"}` + "\n" + line(4) + `{"seq":5,"ti`
	if err := os.WriteFile(path, []byte(prior), 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(path, os.O_RDWR|os.O_APPEND, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	st, err := recoverOOBLog(f)
	if err != nil {
		t.Fatal(err)
	}
	if st != (oobState{seq: 4, epoch: 1, count: 1}) {
		t.Errorf("recovered %+v, want seq 4, epoch 1, count 1", st)
	}

	sink := newOOBSink(f, st, oobLimits{records: 2, field: 1024, rotations: 1})
	srv := httptest.NewServer(sink)
	defer srv.Close()
	for range 2 {
		resp, err := do(t, "GET", srv.URL+"/after", "")
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	recs, rotations := oobLog(t, b)
	if len(recs) != 5 || recs[4].Seq != 5 || recs[4].URI != "/after" || !slices.Equal(rotations, []uint64{1}) {
		t.Errorf("after restart: %+v, rotations %v; want one new record, seq 5 (the cut line gone, the epoch's cap of 2 then reached)", recs, rotations)
	}
	if _, err := sink.rotate(2); err == nil {
		t.Error("the rotation limit must survive a restart")
	}

	empty, err := os.CreateTemp(t.TempDir(), "oob")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = empty.Close() }()
	if st, err := recoverOOBLog(empty); err != nil || st != (oobState{}) {
		t.Errorf("new log = %+v, %v", st, err)
	}
}

func TestLimitListener(t *testing.T) {
	inner, err := listen(t)
	if err != nil {
		t.Fatal(err)
	}
	ln := newLimitListener(inner, 2)
	defer func() { _ = ln.Close() }()
	for range 3 {
		c, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", inner.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = c.Close() }()
	}
	accepted := make(chan net.Conn, 3)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				close(accepted)
				return
			}
			accepted <- c
		}
	}()
	first, second := <-accepted, <-accepted
	select {
	case <-accepted:
		t.Fatal("a third connection was accepted with both slots taken")
	case <-time.After(100 * time.Millisecond):
	}
	_ = first.Close()
	_ = first.Close() // a second Close must not free a second slot
	select {
	case c := <-accepted:
		_ = c.Close()
	case <-time.After(2 * time.Second):
		t.Fatal("closing a connection did not free its slot")
	}
	_ = second.Close()

	// Close unblocks an Accept waiting for a slot.
	held := []net.Conn{}
	for range 2 {
		c, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", inner.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = c.Close() }()
		held = append(held, <-accepted)
	}
	_ = ln.Close()
	select {
	case _, ok := <-accepted:
		if ok {
			t.Fatal("accepted after Close")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Close did not unblock Accept")
	}
	for _, c := range held {
		_ = c.Close()
	}
	if _, err := ln.Accept(); !errors.Is(err, net.ErrClosed) {
		t.Errorf("Accept after Close = %v", err)
	}
}

func TestOOBRejectsBadBounds(t *testing.T) {
	for _, args := range [][]string{{"-max-records", "0"}, {"-max-field", "-1"}, {"-max-conns", "0"}} {
		if err := run(append([]string{"oob"}, args...), nil, io.Discard); err == nil {
			t.Errorf("oob %v: want an error", args)
		}
	}
}

func (l *lockedBuffer) snapshot() []byte {
	l.mu.Lock()
	defer l.mu.Unlock()
	return bytes.Clone(l.b.Bytes())
}
