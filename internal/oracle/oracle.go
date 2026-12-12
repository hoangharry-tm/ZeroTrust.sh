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
// not send, reset, or exec), never "the exploit did not work" — that distinction
// is the contract in [core.Oracle.Confirm] and this package upholds it strictly.
//
// Target responses, tool output and anything the agent authored are untrusted
// data here: the oracles only ever byte-compare them against values the oracle
// itself generated, never interpret them.
package oracle

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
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

// requestContains reports whether needle appears anywhere the agent controls in
// a request: the URL, a header value, or the body.
func requestContains(req core.HTTPRequest, needle string) bool {
	if needle == "" {
		return false
	}
	if strings.Contains(req.URL, needle) {
		return true
	}
	if bytes.Contains(req.Body, []byte(needle)) {
		return true
	}
	for _, values := range req.Headers {
		for _, v := range values {
			if strings.Contains(v, needle) {
				return true
			}
		}
	}
	return false
}

// reflectedInAny reports whether needle was sent in any of the PoC's own
// requests. A token the agent put into a request and the app merely echoed back
// proves nothing about reaching real data, so canary/replay confirmation
// discounts any such reflected value.
func reflectedInAny(reqs []core.HTTPRequest, needle string) bool {
	for _, r := range reqs {
		if requestContains(r, needle) {
			return true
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

// proxyRefFor returns the ID of the proxy-log entry whose recorded response
// proves token surfaced, so Evidence cites the sandbox's ground-truth record
// rather than the oracle's own copy. Empty if none matches or the log is
// unavailable (the log is supporting evidence, not the verdict itself).
func proxyRefFor(ctx context.Context, h core.Harness, token string) string {
	entries, err := h.ProxyLog(ctx)
	if err != nil {
		return ""
	}
	for _, e := range entries {
		if e.Response != nil && responseContains(*e.Response, token) {
			return e.ID
		}
	}
	return ""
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
