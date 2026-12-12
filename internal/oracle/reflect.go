package oracle

import (
	"encoding/base64"
	"html"
	"strings"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/core"
)

// minReflectedRun is the shortest run of a token's characters that, found in a
// PoC request, marks the token as agent-supplied. Twelve hex characters is 48
// bits, so it cannot occur by chance, and it still catches a token that was
// truncated or split before being sent.
const minReflectedRun = 12

// maxDecodeDepth bounds how many nested encodings (say, base64 of a
// percent-encoded value) the reflection guard unwraps.
const maxDecodeDepth = 3

// minBase64Segment is the shortest base64 run worth decoding: the encoding of a
// minReflectedRun-byte run, rounded up to a full quantum.
const minBase64Segment = 16

// reflectedInAny reports whether token — or any minReflectedRun-character run of
// it — was sent in any of the PoC's own requests, literally or under an encoding
// an app commonly undoes before echoing a value back: case changes, percent
// encoding (repeated, and tolerant of stray '%'), base64/base64url (including
// JWT segments, which split on '.'), HTML entities, and JSON/JS string escapes.
// A token that came in through a request proves nothing when it shows up in a
// response.
//
// This is a heuristic backstop only. An agent that knows a token can always
// invent an encoding the guard does not undo (chunking below the run length,
// hex, nested base64), which is why CanaryOracle.Confirm never accepts a token
// the agent could know: it always checks freshly planted confirm-time tokens.
func reflectedInAny(reqs []core.HTTPRequest, token string) bool {
	runs := tokenRuns(strings.ToLower(token))
	if len(runs) == 0 {
		return false
	}
	for _, req := range reqs {
		for _, field := range requestFields(req) {
			for _, view := range decodedForms(field) {
				for _, run := range runs {
					if strings.Contains(view, run) {
						return true
					}
				}
			}
		}
	}
	return false
}

// tokenRuns returns every minReflectedRun-character window of token (or the whole
// token if it is shorter).
func tokenRuns(token string) []string {
	if token == "" {
		return nil
	}
	if len(token) <= minReflectedRun {
		return []string{token}
	}
	runs := make([]string, 0, len(token)-minReflectedRun+1)
	for i := 0; i+minReflectedRun <= len(token); i++ {
		runs = append(runs, token[i:i+minReflectedRun])
	}
	return runs
}

// requestFields lists every part of a request the agent controls: the URL, the
// body, and each header name and value.
func requestFields(req core.HTTPRequest) []string {
	fields := []string{req.URL, string(req.Body)}
	for name, values := range req.Headers {
		fields = append(fields, name)
		fields = append(fields, values...)
	}
	return fields
}

// decodedForms returns s together with every decoding of it reachable within
// maxDecodeDepth steps, lower-cased for comparison. Decoding always runs on the
// original-case value, since base64 is case-sensitive.
func decodedForms(s string) []string {
	seen := map[string]struct{}{}
	var out []string
	frontier := []string{s}
	for depth := 0; depth <= maxDecodeDepth && len(frontier) > 0; depth++ {
		var next []string
		for _, v := range frontier {
			if v == "" {
				continue
			}
			if _, ok := seen[v]; ok {
				continue
			}
			seen[v] = struct{}{}
			out = append(out, strings.ToLower(v))
			if depth == maxDecodeDepth {
				continue
			}
			next = append(next, percentDecode(v), html.UnescapeString(v), escapeDecode(v))
			next = append(next, base64Decodings(v)...)
		}
		frontier = next
	}
	return out
}

// percentDecode decodes every valid %XX sequence and leaves anything else as is,
// so one stray '%' cannot make the whole value undecodable.
func percentDecode(s string) string {
	if !strings.Contains(s, "%") {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) && isHex(s[i+1]) && isHex(s[i+2]) {
			b.WriteByte(unhex(s[i+1])<<4 | unhex(s[i+2]))
			i += 2
			continue
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// escapeDecode undoes JSON/JavaScript string escapes (\uXXXX, \xXX, and escaped
// punctuation), leaving malformed sequences untouched.
func escapeDecode(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) {
			switch s[i+1] {
			case 'u':
				if i+5 < len(s) && isHex(s[i+2]) && isHex(s[i+3]) && isHex(s[i+4]) && isHex(s[i+5]) {
					r := rune(unhex(s[i+2]))<<12 | rune(unhex(s[i+3]))<<8 | rune(unhex(s[i+4]))<<4 | rune(unhex(s[i+5]))
					b.WriteRune(r)
					i += 5
					continue
				}
			case 'x':
				if i+3 < len(s) && isHex(s[i+2]) && isHex(s[i+3]) {
					b.WriteByte(unhex(s[i+2])<<4 | unhex(s[i+3]))
					i += 3
					continue
				}
			case '/', '\\', '"', '\'':
				b.WriteByte(s[i+1])
				i++
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// base64Decodings decodes every base64/base64url-looking run in s. Runs are
// split on any character outside the base64url-or-standard alphabet (so a JWT's
// '.'-separated parts and '='-padded or key=value forms come apart), and each run
// is tried at all four alignments so leading junk cannot hide an encoded token.
func base64Decodings(s string) []string {
	var out []string
	for _, seg := range strings.FieldsFunc(s, func(r rune) bool { return !isBase64Char(r) }) {
		if len(seg) < minBase64Segment {
			continue
		}
		std := strings.NewReplacer("-", "+", "_", "/").Replace(seg)
		for off := 0; off < 4 && len(std)-off >= minBase64Segment; off++ {
			sub := std[off:]
			sub = sub[:len(sub)-len(sub)%4]
			if dec, err := base64.StdEncoding.DecodeString(sub); err == nil {
				out = append(out, string(dec))
			}
		}
	}
	return out
}

func isBase64Char(r rune) bool {
	return r >= 'A' && r <= 'Z' || r >= 'a' && r <= 'z' || r >= '0' && r <= '9' ||
		r == '+' || r == '/' || r == '-' || r == '_'
}

func isHex(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F'
}

func unhex(c byte) byte {
	switch {
	case c >= '0' && c <= '9':
		return c - '0'
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10
	default:
		return c - 'A' + 10
	}
}
