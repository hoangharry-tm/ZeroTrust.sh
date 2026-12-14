package runfs

import (
	"strings"
	"testing"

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
	if got := PoCRouteText("GET", "/fetch"); got != "GET /fetch · from the PoC request (the candidate named none)" {
		t.Errorf("%q", got)
	}
	if got := PoCRouteText("", "/fetch"); got != "/fetch · from the PoC request (the candidate named none)" {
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
	} {
		m, tg, from := CandidateRoute(tc.evM, tc.evR, tc.run, tc.confirmed, tc.pocM, tc.pocP)
		if got := (out{m, tg, from}); got != tc.want {
			t.Errorf("%s: %+v, want %+v", tc.name, got, tc.want)
		}
	}
	for in, want := range map[string][2]string{
		"GET /items":   {"GET", "/items"},
		"  POST  /a  ": {"POST", "/a"},
		"/items":       {"", "/items"},
		"get /items":   {"", "get /items"},
		"GET":          {"", "GET"},
		"HTTP://x /a":  {"", "HTTP://x /a"},
		"A/B /c":       {"", "A/B /c"},
	} {
		if m, tg := SplitRoute(in); [2]string{m, tg} != want {
			t.Errorf("SplitRoute(%q) = %q %q, want %q", in, m, tg, want)
		}
	}
}
