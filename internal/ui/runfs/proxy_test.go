package runfs

import (
	"strings"
	"testing"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/core"
)

// TestScanProxy: the corrupt-line rule both views share. A line without a
// decodable ID head is corrupt; every line of a cited ID is decoded in
// full until one decodes, each that does not is corrupt (bad, bad, good
// counts two), and the first whole entry goes to cite; every other line
// with a head goes to rest undecoded and is never counted.
func TestScanProxy(t *testing.T) {
	in := strings.Join([]string{
		`{"id":"px-1","request":5}`,               // cited, malformed: corrupt
		`{"id":"zz","request":5}`,                 // uncited, malformed: rest, not counted
		`{"id":"px-1","request":"no"}`,            // cited, malformed again: corrupt
		`{"id":5}`,                                // no ID head: corrupt
		`{"id":"px-1","response":{"status":201}}`, // cited: its first whole entry
		`{"id":"px-1","request":5}`,               // a later copy: rest, not counted
		``,                                        // blank: skipped
		`{"id":"zz2"}`,                            // uncited: rest
	}, "\n") + "\n"
	var cited []int
	var rest, notes []string
	ScanProxy(strings.NewReader(in), 1<<20, func(id string) bool { return id == "px-1" },
		func(e *core.ProxyLogEntry) { cited = append(cited, e.Response.Status) },
		func(line []byte) { rest = append(rest, string(line)) },
		func(n string) { notes = append(notes, n) })
	if len(cited) != 1 || cited[0] != 201 {
		t.Errorf("cite got %v, want the one whole px-1 entry", cited)
	}
	if want := `{"id":"zz","request":5}|{"id":"px-1","request":5}|{"id":"zz2"}`; strings.Join(rest, "|") != want {
		t.Errorf("rest got %q", rest)
	}
	if want := "proxy.jsonl: 3 line(s) could not be decoded and were skipped"; strings.Join(notes, "\n") != want {
		t.Errorf("notes %q, want %q", notes, want)
	}
}

// TestScanProxyLongLineAndCap: an overlong line is counted on its own
// note; the read cap ends the scan with a note and cuts no line into a
// corrupt one.
func TestScanProxyLongLineAndCap(t *testing.T) {
	long := `{"id":"x","pad":"` + strings.Repeat("a", MaxProxyLineBytes) + `"}`
	in := long + "\n" + `{"id":"px-1"}` + "\n" + `{"id":"px-2"}` + "\n"
	limit := int64(len(long) + 1 + len(`{"id":"px-1"}`) + 5)
	var got, notes []string
	ScanProxy(strings.NewReader(in), limit, func(string) bool { return true },
		func(e *core.ProxyLogEntry) { got = append(got, e.ID) }, nil,
		func(n string) { notes = append(notes, n) })
	if strings.Join(got, ",") != "px-1" {
		t.Errorf("cited %q, want px-1 only", got)
	}
	want := "proxy.jsonl is larger than its " + sizeWords(limit) + " read cap; entries past the cap were not read\n" +
		"proxy.jsonl: 1 line(s) longer than 16 MiB were skipped"
	if strings.Join(notes, "\n") != want {
		t.Errorf("notes:\n%s\nwant:\n%s", strings.Join(notes, "\n"), want)
	}
}
