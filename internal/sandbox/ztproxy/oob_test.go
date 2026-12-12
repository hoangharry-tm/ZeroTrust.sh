package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/core"
)

func oobLines(t *testing.T, b []byte) []core.OOBRecord {
	t.Helper()
	var out []core.OOBRecord
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		var r core.OOBRecord
		dec := json.NewDecoder(bytes.NewReader(sc.Bytes()))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&r); err != nil {
			t.Fatalf("bad record line %q: %v", sc.Text(), err)
		}
		out = append(out, r)
	}
	return out
}

func TestOOBRecordsRequests(t *testing.T) {
	logBuf := &lockedBuffer{}
	sink := newOOBSink(logBuf, 100, 2048)
	sink.now = func() time.Time { return time.Date(2026, 1, 2, 3, 4, 5, 0, time.FixedZone("x", 3600)) }
	srv := httptest.NewServer(sink)
	defer srv.Close()

	// Raw request lines, so the records are checked against exactly what was
	// on the wire: an origin-form target with an odd method and Host, then an
	// absolute-form target, whose host wins over the Host header (RFC 9112
	// section 3.2.2; net/http drops the header).
	conn, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	br := bufio.NewReader(conn)
	for _, raw := range []string{
		"PROPFIND /cb/tok-123?x=%2e HTTP/1.1\r\nHost: tok.zt-oob:8081\r\nContent-Length: 4\r\n\r\nbody",
		"GET http://evil.example/cb/tok-456 HTTP/1.1\r\nHost: zt-oob:8081\r\n\r\n",
	} {
		_, _ = io.WriteString(conn, raw)
		resp, err := http.ReadResponse(br, nil)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != 200 || string(body) != "ok" {
			t.Fatalf("reply = %d %q, want 200 ok", resp.StatusCode, body)
		}
	}

	recs := oobLines(t, logBuf.snapshot())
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

// TestOOBBounds: past the record cap the sink keeps answering but writes
// nothing, and every recorded field is capped (TestTruncate covers rune
// boundaries).
func TestOOBBounds(t *testing.T) {
	logBuf := &lockedBuffer{}
	const maxRecords, maxField = 5, 16
	srv := httptest.NewServer(newOOBSink(logBuf, maxRecords, maxField))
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

	recs := oobLines(t, logBuf.snapshot())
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

func TestTruncate(t *testing.T) {
	for _, c := range []struct {
		in   string
		max  int
		want string
	}{
		{"abc", 5, "abc"}, {"abcdef", 3, "abc"}, {"aé", 2, "a"}, {"aé", 3, "aé"}, {"é", 1, ""},
	} {
		if got := truncate(c.in, c.max); got != c.want {
			t.Errorf("truncate(%q, %d) = %q, want %q", c.in, c.max, got, c.want)
		}
	}
}

func TestOOBRejectsBadBounds(t *testing.T) {
	for _, args := range [][]string{{"-max-records", "0"}, {"-max-field", "-1"}} {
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
