package oracle

import (
	"testing"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/core"
)

func TestCheckRequestsAcceptsTargetRequests(t *testing.T) {
	ok := []core.HTTPRequest{
		{Method: "GET", URL: "/item/1"},
		{Method: "POST", URL: "search?q=x", Headers: map[string][]string{"Content-Type": {"application/json"}}},
		{URL: "http://target:8080/abs"},
		{Method: "GET", URL: "http://TARGET:8080/case"},
	}
	if note := checkRequests("http://target:8080", ok); note != "" {
		t.Fatalf("checkRequests rejected valid requests: %s", note)
	}
	// Default ports normalise on both sides.
	if note := checkRequests("http://target:80", []core.HTTPRequest{{URL: "http://target/x"}}); note != "" {
		t.Fatalf("default-port request rejected: %s", note)
	}
	// Path-only requests need no base URL.
	if note := checkRequests("", []core.HTTPRequest{{URL: "/x"}}); note != "" {
		t.Fatalf("relative request rejected without a base: %s", note)
	}
}

func TestCheckRequestsRejectsMalformedOrOffTarget(t *testing.T) {
	bad := map[string]core.HTTPRequest{
		"scheme-relative":      {URL: "//evil.example/x"},
		"absolute off-origin":  {URL: "http://169.254.169.254/latest"},
		"other port":           {URL: "http://target:9090/x"},
		"other scheme":         {URL: "https://target:8080/x"},
		"opaque scheme":        {URL: "mailto:a@b"},
		"unparseable URL":      {URL: "http://[::1"},
		"invalid method":       {Method: "GET /x", URL: "/x"},
		"invalid header name":  {URL: "/x", Headers: map[string][]string{"Bad Header": {"v"}}},
		"CRLF in header value": {URL: "/x", Headers: map[string][]string{"X-A": {"v\r\nX-Injected: 1"}}},
	}
	for name, req := range bad {
		if note := checkRequests("http://target:8080", []core.HTTPRequest{req}); note == "" {
			t.Errorf("%s: want a rejection note", name)
		}
	}
	if note := checkRequests("", []core.HTTPRequest{{URL: "//evil.example/x"}}); note == "" {
		t.Error("a host-bearing request with no known base must be rejected")
	}
}
