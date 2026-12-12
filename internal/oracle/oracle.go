// Package oracle implements the deterministic confirmation layer of
// ZeroTrust.sh: one [core.Oracle] per [core.OracleKind], plus the live
// confirmation primitives the agent's tools bind to ([core.OOBListener] and
// [core.VictimBrowser]).
//
// The layer's whole reason to exist is that it never trusts the LLM. An agent
// can claim anything; an oracle reports a confirmation only for something it
// observed itself — a per-run secret surfacing in a response, a callback the
// target made to a listener, injected script actually running in a real
// browser, or an effect reproducing on a freshly reset target. Everything else
// is [core.VerdictUnconfirmed], which the pipeline drops rather than downgrades.
//
// A returned Go error always means an infrastructure failure (the harness could
// not send, reset, or exec; the sink could not be read; the victim login or the
// browser failed), never "the exploit did not work" — that distinction is the
// contract in [core.Oracle.Confirm] and this package upholds it strictly.
//
// The live primitives run inside the sandbox, because the host cannot route
// into its internal networks; the oracles drive them over narrow interfaces
// and keep every judgement on the host. The out-of-band [Listener] reads the
// records of the zt-oob sink ([core.OOBSink]), which only target services can
// reach, and decides itself which records carry a token it issued. The victim
// [Browser] drives the headless Chrome in the zt-oracle container over
// [core.BrowserHost]; topology confines that browser to the target entrypoint,
// and each visit runs in a fresh browser context. The victim's session belongs
// to the oracle: a [Victim] account with a per-run password the agent never
// sees, logged in by the oracle through a harness before every visit; the
// agent's victim headers are dropped.
//
// Target responses, sink records, tool output and anything the agent authored
// are untrusted data here: the oracles only ever byte-compare them against
// values the oracle itself generated, never interpret them, and never echo the
// victim's cookies back to the agent.
package oracle

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net/url"
	"strings"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/core"
)

// randomToken returns a cryptographically-random lowercase-hex token with 128
// bits of entropy. Oracles mint these per run so a payload can never hard-code a
// canary and no two runs share a secret. hex keeps the value safe to embed in a
// URL path or a DNS label.
func randomToken() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("oracle: generate random token: %w", err)
	}
	return hex.EncodeToString(b[:]), nil
}

// fireRequests replays a PoC's request sequence through the harness in order and
// returns the responses. A transport error aborts and is returned as an
// infrastructure error — it is never silently turned into an unconfirmed
// verdict, because "the harness broke" and "the exploit failed" are different
// facts and the pipeline must be able to tell them apart.
func fireRequests(ctx context.Context, h core.Harness, reqs []core.HTTPRequest) ([]core.HTTPResponse, error) {
	out := make([]core.HTTPResponse, 0, len(reqs))
	for i, req := range reqs {
		resp, err := h.Send(ctx, req)
		if err != nil {
			return nil, fmt.Errorf("oracle: send PoC request %d: %w", i, err)
		}
		out = append(out, resp)
	}
	return out, nil
}

// checkRequests validates a PoC's requests before anything is fired, with
// [checkRequest]. It returns "" when every request is acceptable.
func checkRequests(baseURL string, reqs []core.HTTPRequest) string {
	for i, req := range reqs {
		if note := checkRequest(baseURL, fmt.Sprintf("PoC request %d", i), req); note != "" {
			return note
		}
	}
	return ""
}

// checkRequest validates one PoC request (label names it in the note). A request
// with an invalid method or header name, a control character in a header value,
// a URL that does not parse, or a URL that resolves outside the target origin —
// absolute, or scheme-relative like "//evil/x" — makes the PoC malformed: the
// caller reports it unconfirmed with this note rather than letting Send (or the
// victim browser) fail and masquerade as an infrastructure error, or reach
// somewhere other than the target. It returns "" when the request is acceptable.
func checkRequest(baseURL, label string, req core.HTTPRequest) string {
	if req.Method != "" && !isToken(req.Method) {
		return fmt.Sprintf("%s has an invalid method %q", label, req.Method)
	}
	for name, values := range req.Headers {
		if !isToken(name) {
			return fmt.Sprintf("%s has an invalid header name %q", label, name)
		}
		for _, v := range values {
			if strings.ContainsAny(v, "\r\n\x00") {
				return fmt.Sprintf("%s has a control character in header %q", label, name)
			}
		}
	}
	u, err := url.Parse(strings.TrimSpace(req.URL))
	if err != nil {
		return fmt.Sprintf("%s has an unparseable URL: %v", label, err)
	}
	if u.Scheme == "" && u.Host == "" {
		return "" // a path-only reference always resolves onto the target origin
	}
	want, err := originOf(baseURL)
	if err != nil {
		return fmt.Sprintf("%s names a host but the target base URL is unknown", label)
	}
	base, err := url.Parse(baseURL)
	if err != nil {
		return fmt.Sprintf("%s cannot be resolved: target base URL is unparseable", label)
	}
	if resolved := base.ResolveReference(u).String(); !sameOrigin(resolved, want) {
		return fmt.Sprintf("%s resolves to %q, outside the target origin %s", label, resolved, want)
	}
	return ""
}

// isToken reports whether s is a non-empty RFC 9110 token, the syntax of an
// HTTP method and header field name.
func isToken(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case strings.IndexByte("!#$%&'*+-.^_`|~", c) >= 0:
		default:
			return false
		}
	}
	return true
}

// unconfirmed is an Unconfirmed verdict carrying a note on why, for logs. The
// note is never proof of anything; unconfirmed findings are dropped.
func unconfirmed(kind core.OracleKind, note string) core.Confirmation {
	return core.Confirmation{
		Verdict:  core.VerdictUnconfirmed,
		Evidence: []core.Evidence{{Kind: kind, Description: "unconfirmed: " + note}},
	}
}

// responseContains reports whether needle appears in a response's body or any
// header value. The response is untrusted target output; this only byte-compares
// it against an oracle-generated token.
func responseContains(resp core.HTTPResponse, needle string) bool {
	if needle == "" {
		return false
	}
	if bytes.Contains(resp.Body, []byte(needle)) {
		return true
	}
	for _, values := range resp.Headers {
		for _, v := range values {
			if strings.Contains(v, needle) {
				return true
			}
		}
	}
	return false
}

// requestContainsFold reports whether needle appears, case-insensitively, in a
// request's URL, header values or body.
func requestContainsFold(req core.HTTPRequest, needle string) bool {
	if needle == "" {
		return false
	}
	n := strings.ToLower(needle)
	if strings.Contains(strings.ToLower(req.URL), n) || strings.Contains(strings.ToLower(string(req.Body)), n) {
		return true
	}
	for _, values := range req.Headers {
		for _, v := range values {
			if strings.Contains(strings.ToLower(v), n) {
				return true
			}
		}
	}
	return false
}

// firstResponseWith returns the index of the first response containing token, or
// -1. The index aligns with the PoC request that produced it, since fireRequests
// preserves order.
func firstResponseWith(resps []core.HTTPResponse, token string) int {
	for i := range resps {
		if responseContains(resps[i], token) {
			return i
		}
	}
	return -1
}

// proxyLen returns the current length of the proxy log, recorded just before a
// PoC is fired so evidence can cite only entries the PoC itself produced. 0 if
// the log is unavailable.
func proxyLen(ctx context.Context, h core.Harness) int {
	entries, err := h.ProxyLog(ctx)
	if err != nil {
		return 0
	}
	return len(entries)
}

// newEntries returns the proxy-log entries recorded after the first pre
// entries. If the log shrank (e.g. a Reset cleared it) the whole log is new.
func newEntries(ctx context.Context, h core.Harness, pre int) []core.ProxyLogEntry {
	entries, err := h.ProxyLog(ctx)
	if err != nil {
		return nil
	}
	if pre < 0 || pre > len(entries) {
		pre = 0
	}
	return entries[pre:]
}

// proxyRefFor returns the ID of the proxy-log entry, among those recorded after
// pre, whose response proves token surfaced. It prefers the entry for req (the
// PoC request whose response carried the token), so Evidence cites the
// sandbox's ground-truth record of that exact exchange. Empty if none matches
// or the log is unavailable — the log is supporting evidence, not the verdict.
func proxyRefFor(ctx context.Context, h core.Harness, pre int, token string, req *core.HTTPRequest) string {
	fallback := ""
	for _, e := range newEntries(ctx, h, pre) {
		if e.Response == nil || !responseContains(*e.Response, token) {
			continue
		}
		if req != nil && sameRequest(e.Request, *req) {
			return e.ID
		}
		if fallback == "" {
			fallback = e.ID
		}
	}
	return fallback
}

// sameRequest reports whether two requests are the same exchange by method, URL
// and body.
func sameRequest(a, b core.HTTPRequest) bool {
	return a.Method == b.Method && a.URL == b.URL && bytes.Equal(a.Body, b.Body)
}

// reqPtr returns a copy of reqs[i] by pointer for embedding in Evidence, or nil
// if i is out of range.
func reqPtr(reqs []core.HTTPRequest, i int) *core.HTTPRequest {
	if i < 0 || i >= len(reqs) {
		return nil
	}
	r := reqs[i]
	return &r
}

// snippet renders up to 200 bytes of (untrusted) command output for an error
// message, trimmed and length-capped so a flood cannot bloat a log line.
func snippet(b []byte) string {
	const max = 200
	s := strings.TrimSpace(string(b))
	if len(s) > max {
		return s[:max] + "..."
	}
	return s
}
