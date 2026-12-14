package runfs

import (
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/core"
)

func TestPoCRoute(t *testing.T) {
	f := func(method, url string) core.Finding {
		return core.Finding{PoC: core.PoC{Requests: []core.HTTPRequest{{Method: method, URL: url}, {Method: "POST", URL: "/other"}}}}
	}
	for _, tc := range []struct {
		f    core.Finding
		want string
	}{
		{core.Finding{}, ""},
		{f("GET", "http://zt-target:8080/reflect?q=<script>"), "GET /reflect"},
		{f("get", "HTTPS://zt-target/items#x"), "GET /items"},
		{f("GET", "//zt-target/a/b?c=1"), "GET /a/b"},
		{f("POST", "http://zt-target:8080"), "POST /"},
		{f("GET", "http://zt-target:8080?x=1"), "GET /"},
		{f("GET", "/fetch?url=http://zt-oob:8081/T"), "GET /fetch"},
		{f("", "/fetch"), "/fetch"},
	} {
		m, p := PoCRoute(tc.f)
		if got := strings.TrimSpace(m + " " + p); got != tc.want {
			t.Errorf("PoCRoute(%v) = %q, want %q", tc.f.PoC.Requests, got, tc.want)
		}
	}
}

func TestPoCRouteText(t *testing.T) {
	if got := PoCRouteText("GET", "/fetch"); got != "GET /fetch · taken from the PoC request" {
		t.Errorf("%q", got)
	}
	if got := PoCRouteText("", "/fetch"); got != "/fetch · taken from the PoC request" {
		t.Errorf("no method: %q", got)
	}
}

func TestCandidateRoute(t *testing.T) {
	type out struct {
		m, t string
		from RouteFrom
	}
	for _, tc := range []struct {
		name          string
		evM, evR, run string
		confirmed     bool
		pocM, pocP    string
		want          out
	}{
		{"the event's", " GET ", " /fetch ", "POST /other", true, "GET", "/poc", out{"GET", "/fetch", RouteFromEvent}},
		{"event empty, run.json's", "", "", "GET /fetch", true, "GET", "/poc", out{"GET", "/fetch", RouteFromRunJSON}},
		{"a method alone names none", "GET", "", "POST /submit", true, "", "", out{"POST", "/submit", RouteFromRunJSON}},
		{"spaces alone name none", "GET", "   ", "/fetch", false, "", "", out{"", "/fetch", RouteFromRunJSON}},
		{"run.json spaces", "", "", "  ", true, "GET", "/poc", out{"GET", "/poc", RouteFromPoC}},
		{"the PoC's, confirmed only", "", "", "", false, "GET", "/poc", out{"", "", RouteNamedNone}},
		{"no PoC path", "", "", "", true, "GET", " ", out{"", "", RouteNamedNone}},
		{"an escape alone names none", "GET", "\x1b[1m", "", true, "GET", "/poc", out{"GET", "/poc", RouteFromPoC}},
		{"a line break alone names none", "GET", "\n", "", true, "GET", "/poc", out{"GET", "/poc", RouteFromPoC}},
		{"CR LF and spaces name none", "GET", " \r\n ", "GET /fetch", true, "GET", "/poc", out{"GET", "/fetch", RouteFromRunJSON}},
		{"a format character alone names none", "", "\u202e", "", true, "GET", "/poc", out{"GET", "/poc", RouteFromPoC}},
		{"a blank method is none", "\n", "/x", "", true, "", "", out{"", "/x", RouteFromEvent}},
		{"sanitised, not stripped", "G\x1b[1mET", "/a\nb\u202e", "", true, "", "", out{"GET", "/a␤b⟦U+202E⟧", RouteFromEvent}},
		{"run.json's method alone names none", "", "", "GET", true, "POST", "/poc", out{"POST", "/poc", RouteFromPoC}},
		{"a blank PoC method", "", "", "", true, "\x1b[1m", "/poc", out{"", "/poc", RouteFromPoC}},
	} {
		m, tg, from := CandidateRoute(tc.evM, tc.evR, tc.run, tc.confirmed, tc.pocM, tc.pocP)
		if got := (out{m, tg, from}); got != tc.want {
			t.Errorf("%s: %+v, want %+v", tc.name, got, tc.want)
		}
	}
	for in, want := range map[string][2]string{
		"GET /items":    {"GET", "/items"},
		"  POST  /a  ":  {"POST", "/a"},
		"/items":        {"", "/items"},
		"get /items":    {"", "get /items"},
		"GET":           {"GET", ""}, // a method alone: no route
		" POST\t":       {"POST", ""},
		"GET\n/x":       {"GET", "/x"},
		"\x1b[1mGET /x": {"GET", "/x"},
		"\u202e /x":     {"", "⟦U+202E⟧ /x"}, // a marked word is not a method
		"GET \x1b[1m":   {"GET", ""},
		"\n":            {"", ""},
		"M-SEARCH *":    {"M-SEARCH", "*"},
		"HTTP://x /a":   {"", "HTTP://x /a"},
		"A/B /c":        {"", "A/B /c"},
	} {
		if m, tg := SplitRoute(in); [2]string{m, tg} != want {
			t.Errorf("SplitRoute(%q) = %q %q, want %q", in, m, tg, want)
		}
	}
}

// TestRouteFieldRawCap: a raw field is read only to MaxRouteRawBytes, so
// a view that keeps it cut there (RawRoute) gets the same result.
func TestRouteFieldRawCap(t *testing.T) {
	long := strings.Repeat(" ", MaxRouteRawBytes) + "/x"
	if got := RouteField(long); got != "" {
		t.Errorf("RouteField reads past the raw cap: %q", got)
	}
	if got := RouteField(RawRoute(long)); got != RouteField(long) {
		t.Errorf("RawRoute changes the result: %q", got)
	}
	if got := RouteField(strings.Repeat("a", 2*MaxRouteBytes)); len(got) > MaxRouteBytes {
		t.Errorf("RouteField is %d bytes, over MaxRouteBytes", len(got))
	}
}

// TestRouteFieldEdges: a field is judged on what is shown; marks at either
// end are trimmed with the whitespace beside them; a cut raw field leaves
// no half character and no open escape sequence; a method is capped short.
func TestRouteFieldEdges(t *testing.T) {
	for in, want := range map[string]string{
		"\x1b[1m /x":                                      "/x",
		"/x \x1b[1m":                                      "/x",
		strings.Repeat("\u202e", 60) + "/hidden":          "", // only marks within the cap
		strings.Repeat("\x1b[31m", 2000) + "/x":           "", // the cut leaves "\x1b[", dropped
		"    " + strings.Repeat("\u009b31m", 2000) + "/x": "", // the cut leaves "\u009b3", dropped
		strings.Repeat("\u009b31m", 2000) + "/x":          "",
		strings.Repeat("\x1b[31m", 1000) + "/x":           "/x", // within the raw cap
	} {
		if got := RouteField(in); got != want {
			t.Errorf("RouteField(%.40q…) = %q, want %q", in, got, want)
		}
	}
	for _, in := range []string{strings.Repeat("€", 4000), strings.Repeat("a", MaxRouteRawBytes-1) + "€"} {
		if got := RawRoute(in); !utf8.ValidString(got) || len(got) > MaxRouteRawBytes {
			t.Errorf("RawRoute cuts a character: %d bytes, valid %v", len(got), utf8.ValidString(got))
		}
	}
	if got := RawRoute(strings.Repeat("a", MaxRouteRawBytes-2) + "\x1b[31m/x"); got != strings.Repeat("a", MaxRouteRawBytes-2) {
		t.Errorf("RawRoute keeps an open sequence: %q", got[len(got)-4:])
	}
	if got := RawRoute(strings.Repeat("a", MaxRouteRawBytes-5) + "\x1b[31mxyz"); got != strings.Repeat("a", MaxRouteRawBytes-5)+"\x1b[31m" {
		t.Errorf("RawRoute drops a closed sequence: %q", got[len(got)-8:])
	}
	long := strings.Repeat("M", 600)
	if m, _, _ := CandidateRoute(long, "/x", "", false, "", ""); len(m) > MaxMethodBytes {
		t.Errorf("event method is %d bytes, over MaxMethodBytes", len(m))
	}
	if m, _, _ := CandidateRoute("", "", "", true, long, "/x"); len(m) > MaxMethodBytes {
		t.Errorf("PoC method is %d bytes, over MaxMethodBytes", len(m))
	}
	if m, _ := SplitRoute(long + " /x"); m != "" {
		t.Errorf("a method word past MaxMethodBytes is taken as a method: %q", m)
	}
}
