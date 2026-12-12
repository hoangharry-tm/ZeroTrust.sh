package oracle

import (
	"strings"
	"testing"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/core"
)

func TestResolveURL(t *testing.T) {
	cases := []struct {
		base, ref, want string
	}{
		{"http://t:8080", "/p?x=1", "http://t:8080/p?x=1"},
		{"http://t:8080/", "page", "http://t:8080/page"},
		{"http://t:8080", "https://other/abs", "https://other/abs"},
	}
	for _, c := range cases {
		got, err := resolveURL(c.base, c.ref)
		if err != nil || got != c.want {
			t.Errorf("resolveURL(%q,%q) = %q, %v; want %q", c.base, c.ref, got, err, c.want)
		}
	}
}

func TestIsNavigableScheme(t *testing.T) {
	ok := []string{"http://t/", "https://t:8080/p", "HTTP://t/"}
	bad := []string{"javascript:alert(1)", "data:text/html,<script>1</script>", "ftp://t/", "mailto:a@b", "http:///nohost", ""}
	for _, u := range ok {
		if !isNavigableScheme(u) {
			t.Errorf("isNavigableScheme(%q) = false, want true", u)
		}
	}
	for _, u := range bad {
		if isNavigableScheme(u) {
			t.Errorf("isNavigableScheme(%q) = true, want false", u)
		}
	}
}

func TestSameOrigin(t *testing.T) {
	if !sameOrigin("http://127.0.0.1:8080", "http://127.0.0.1:8080") {
		t.Error("identical origins should match")
	}
	if !sameOrigin("HTTP://127.0.0.1:8080", "http://127.0.0.1:8080") {
		t.Error("origin match should be case-insensitive on scheme/host")
	}
	for _, got := range []string{"http://127.0.0.1:9999", "https://127.0.0.1:8080", "", "://", "about:blank"} {
		if sameOrigin(got, "http://127.0.0.1:8080") {
			t.Errorf("sameOrigin(%q, target) = true, want false", got)
		}
	}
}

func TestNewBrowserRejectsRelativeBase(t *testing.T) {
	if _, err := NewBrowser("/not/absolute"); err == nil {
		t.Fatal("want error for a non-absolute base URL")
	}
}

func TestBrowserBindingCarriesPerRunNonce(t *testing.T) {
	b1, err := NewBrowser("http://127.0.0.1:8080")
	if err != nil {
		t.Fatalf("NewBrowser: %v", err)
	}
	b2, err := NewBrowser("http://127.0.0.1:8080")
	if err != nil {
		t.Fatalf("NewBrowser: %v", err)
	}
	if !strings.Contains(b1.binding, b1.nonce) {
		t.Errorf("binding %q should contain nonce %q", b1.binding, b1.nonce)
	}
	if b1.nonce == b2.nonce || b1.binding == b2.binding {
		t.Error("two browsers should get different nonces/bindings")
	}
}

func TestPayloadCarriesCanary(t *testing.T) {
	b, err := NewBrowser("http://127.0.0.1:8080", WithCanaries([]string{"secret-xyz", ""}))
	if err != nil {
		t.Fatalf("NewBrowser: %v", err)
	}
	if !b.payloadCarriesCanary("exfil=secret-xyz") {
		t.Error("should detect a canary in the payload")
	}
	if b.payloadCarriesCanary("nothing here") {
		t.Error("should not detect a canary that is absent")
	}
}

func TestVisitRejectsJavascriptURL(t *testing.T) {
	b, err := NewBrowser("http://127.0.0.1:1")
	if err != nil {
		t.Fatalf("NewBrowser: %v", err)
	}
	// Returns before launching a browser, so this is hermetic.
	for _, u := range []string{"javascript:window.__x('pwned')", "data:text/html,<script>1</script>"} {
		res, err := b.Visit(t.Context(), core.HTTPRequest{URL: u})
		if err != nil {
			t.Fatalf("Visit(%q): unexpected error %v", u, err)
		}
		if res.ScriptExecuted {
			t.Errorf("Visit(%q) reported execution; javascript:/data: must be refused", u)
		}
		if !strings.Contains(res.Detail, "refused") {
			t.Errorf("Visit(%q) detail = %q, want a refusal note", u, res.Detail)
		}
	}
}

func TestExtraHeaders(t *testing.T) {
	if extraHeaders(nil) != nil {
		t.Error("no headers should yield nil")
	}
	h := extraHeaders(map[string][]string{"Cookie": {"a=1", "b=2"}})
	if h["Cookie"] != "a=1, b=2" {
		t.Errorf("Cookie = %v, want joined values", h["Cookie"])
	}
}

func TestBrowserOracleUnconfirmedWithoutVictim(t *testing.T) {
	o := NewBrowserOracle()
	conf, err := o.Confirm(t.Context(), &fakeHarness{baseURL: "http://127.0.0.1:8080"}, core.PoC{})
	if err != nil {
		t.Fatalf("Confirm: %v", err)
	}
	if conf.Verdict != core.VerdictUnconfirmed {
		t.Fatalf("verdict = %q, want unconfirmed when the PoC has no victim page", conf.Verdict)
	}
	if o.Kind() != core.OracleBrowser {
		t.Errorf("Kind() = %q, want browser", o.Kind())
	}
}
