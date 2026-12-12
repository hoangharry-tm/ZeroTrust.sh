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
		"JSON unicode escape":    {Body: []byte(`{"q":"0123456789ab"}`)},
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
