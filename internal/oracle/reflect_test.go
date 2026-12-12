package oracle

import (
	"encoding/base64"
	"fmt"
	"strings"
	"testing"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/core"
)

func percentEncodeAll(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		fmt.Fprintf(&b, "%%%02X", s[i])
	}
	return b.String()
}

// backslash is built from its code point so no tooling can unescape it.
var backslash = string(rune(92))

// escapeAll encodes every byte of s as a JSON/JS escape: \uXXXX when unicode
// is true, \xXX otherwise.
func escapeAll(s string, unicode bool) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if unicode {
			fmt.Fprintf(&b, "%su%04x", backslash, s[i])
		} else {
			fmt.Fprintf(&b, "%sx%02x", backslash, s[i])
		}
	}
	return b.String()
}

func TestEscapeDecode(t *testing.T) {
	in := escapeAll("0123456789ab", true)
	if !strings.HasPrefix(in, backslash+"u0030") || strings.Contains(in, "0123") {
		t.Fatalf("test input is not a real escape sequence: %q", in)
	}
	if got := escapeDecode(in); got != "0123456789ab" {
		t.Errorf("escapeDecode(\\u...) = %q", got)
	}
	if got := escapeDecode(escapeAll("ab", false)); got != "ab" {
		t.Errorf("escapeDecode(\\x...) = %q", got)
	}
	if got := escapeDecode(backslash + "u00zz" + backslash); got != backslash+"u00zz"+backslash {
		t.Errorf("malformed escapes should pass through, got %q", got)
	}
}

func TestReflectedInAnyCatchesEncodedTokens(t *testing.T) {
	const token = "0123456789abcdef0123456789abcdef"
	jwtPayload := base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"` + token + `"}`))
	jwt := "eyJhbGciOiJIUzI1NiJ9." + jwtPayload + ".c2lnbmF0dXJl"

	cases := map[string]core.HTTPRequest{
		"literal in URL":         {URL: "/x?q=" + token},
		"literal in body":        {Body: []byte("a=" + token)},
		"literal in header":      {Headers: map[string][]string{"X-Token": {token}}},
		"in header name":         {Headers: map[string][]string{"X-" + token: {"1"}}},
		"upper-cased hex":        {URL: "/x?q=" + strings.ToUpper(token)},
		"percent-encoded":        {URL: "/x?q=" + percentEncodeAll(token)},
		"double percent-encoded": {URL: "/x?q=" + strings.ReplaceAll(percentEncodeAll(token), "%", "%25")},
		"percent with stray %":   {URL: "/x?a=100%&q=" + percentEncodeAll(token)},
		"base64 std":             {Body: []byte("v=" + base64.StdEncoding.EncodeToString([]byte(token)))},
		"base64url raw":          {URL: "/x?v=" + base64.RawURLEncoding.EncodeToString([]byte(token))},
		"base64 misaligned":      {Body: []byte("abc" + base64.StdEncoding.EncodeToString([]byte("zz"+token)))},
		"JWT payload":            {Headers: map[string][]string{"Authorization": {"Bearer " + jwt}}},
		"HTML entities":          {Body: []byte("&#x30;&#x31;&#x32;&#x33;&#x34;&#x35;&#x36;&#x37;&#x38;&#x39;&#x61;&#x62;")},
		"JSON unicode escape":    {Body: []byte(`{"q":"` + escapeAll("0123456789ab", true) + `"}`)},
		"JS hex escape":          {Body: []byte(`var q="` + escapeAll("0123456789ab", false) + `"`)},
		"12-char substring":      {URL: "/x?q=89abcdef0123"},
	}
	for name, req := range cases {
		if !reflectedInAny([]core.HTTPRequest{req}, token) {
			t.Errorf("%s: reflection not detected", name)
		}
	}
}

func TestReflectedInAnyIgnoresUnrelatedRequests(t *testing.T) {
	const token = "0123456789abcdef0123456789abcdef"
	reqs := []core.HTTPRequest{
		{Method: "GET", URL: "/download?file=../flag"},
		{Method: "POST", URL: "/login", Body: []byte(`{"user":"admin","pass":"x"}`),
			Headers: map[string][]string{"Cookie": {"s=" + base64.StdEncoding.EncodeToString([]byte("unrelated session"))}}},
		// An 11-character run is below the threshold.
		{URL: "/x?q=0123456789a"},
	}
	if reflectedInAny(reqs, token) {
		t.Fatal("unrelated requests flagged as reflecting the token")
	}
}
