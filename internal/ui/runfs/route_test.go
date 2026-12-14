package runfs

import (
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
		if got := PoCRoute(tc.f); got != tc.want {
			t.Errorf("PoCRoute(%v) = %q, want %q", tc.f.PoC.Requests, got, tc.want)
		}
	}
}
