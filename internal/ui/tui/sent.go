package tui

import (
	"crypto/sha256"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/core"
)

// engineBase is the base URL the engine resolves an http_request route
// against: internal/sandbox/sandbox.go:305 sets it to "http://" +
// proxyAlias + ":" + proxyPort, which internal/sandbox/rewrite.go:37-38
// name "zt-target" and 8080 (TestTargetURL's base, sandbox_test.go:1025).
const engineBase = "http://zt-target:8080"

// The tools whose request this view can work out (internal/agent/tools.go:
// 34 and 40).
const (
	toolHTTPRequest = "http_request"
	toolXSSCheck    = "xss_check" // has the oracle's victim browser load a page (core.VictimBrowser)
)

// unmatched is why a tool call is never matched to a proxy.jsonl entry,
// for a reason of its own (whyNone: none).
type unmatched int

const (
	whyNone      unmatched = iota
	whyTool                // not http_request or xss_check
	whyMethod              // not a token: nothing is sent
	whyConnect             // CONNECT: not worked out
	whyOffTarget           // targetURL refuses it: nothing is sent
	whyBrowser             // xss_check: the browser may rewrite it
	whyEventCut            // events.jsonl may have cut the route
	whyMismatch            // its return names another method or route
)

// text is the pane's SOURCE clause for why, and its foot's brief.
func (why unmatched) text() (src, brief string) {
	switch why {
	case whyTool:
		return "its tool is not one whose request this view can work out (" + toolHTTPRequest + " or " + toolXSSCheck + "), so no proxy.jsonl entry is matched to it",
			"events.jsonl · request not worked out, not matched"
	case whyMethod:
		return "its method is not a valid HTTP method, so the engine sent no request for it and no proxy.jsonl entry is matched to it",
			"events.jsonl · invalid method, nothing sent"
	case whyConnect:
		return "it is a CONNECT request, which this view does not work out, so no proxy.jsonl entry is matched to it",
			"events.jsonl · CONNECT, not matched"
	case whyOffTarget:
		return "its route is not on the sandboxed target, so the engine sent no request for it and no proxy.jsonl entry is matched to it",
			"events.jsonl · route off the target, nothing sent"
	case whyBrowser:
		return "the victim browser may rewrite its route before loading it, so this view cannot work out the request and no proxy.jsonl entry is matched to it",
			"events.jsonl · the browser may rewrite the route, not matched"
	case whyEventCut:
		return "events.jsonl keeps a route only to " + strconv.Itoa(core.MaxEventDetail) + " bytes and this one is that long, so the request sent may have been longer and no proxy.jsonl entry is matched to it",
			"events.jsonl · route may be cut short, not matched"
	case whyMismatch:
		return "its tool_returned event names another method or route than its tool_called event, so what it sent is not certain and no proxy.jsonl entry is matched to it",
			"events.jsonl · call and return disagree, not matched"
	}
	return "", ""
}

// sentReq is what the engine puts on the wire for a tool call, as
// sentRequest works it out: the method and request-target as the proxy
// logs them, or why that cannot be known for certain.
type sentReq struct {
	method, target string // set when why is whyNone
	why            unmatched
	// prefix is set, with why, when events.jsonl may have cut an
	// http_request's route: method is then the method sent, and target
	// what the request-target sent must start with.
	prefix bool
}

// sentRequest mirrors, byte for byte, how the engine turns a tool call's
// method and route (as the tool_called event carries them: the raw "method"
// and "url" arguments) into the request the proxy logs. It ports, from v2
// (366ac38; read, never imported):
//
//   - internal/agent/tools.go:164-169 httpRequestArgs.toCore: the method is
//     passed as it is; the URL goes through encodeRequestTarget (:204), which
//     keeps an "http://" or "https://" prefix (in any case) or a "//" prefix
//     verbatim up to the first "/", "?" or "#" (splitURLAuthority, :221), cuts
//     the rest at its first "?", and encodes the path and the query with
//     encodeURLComponent (:244): an existing %XX (isPercentEscape, :282) is
//     kept, every byte isRequestTargetByte (:294) refuses becomes %XX in
//     upper-case hex, "?" is kept in the query only, and "#" becomes %23.
//   - internal/sandbox/sandbox.go:731 targetURL: "" is the base and "/"; an
//     absolute or "//" URL must start with the base (in any case) followed by
//     nothing or "/", "?" or "#", else nothing is sent; a route starting with
//     "/" follows the base; any other gets the "/" the engine adds.
//   - internal/sandbox/ztproxy/send.go:82 send: "" sends GET; any other method
//     goes to http.NewRequestWithContext (:91), which refuses a method that is
//     not an RFC 9110 token (net/http validMethod), so nothing is sent. Go
//     sends the method as it is ("get" stays "get") and the URL's
//     RequestURI: for the encoded path and query, the path as it is ("/" when
//     empty) and "?" and the query when the URL had a "?". A CONNECT to an
//     empty path is sent as the bare host (net/http request.go:649); this view
//     works out no CONNECT.
//   - internal/oracle/browser.go:177 Visit, for xss_check (tools.go:692 passes
//     it the same toCore request): the method must be "" or a token
//     (checkRequest, oracle.go:95-97) or nothing is sent; the browser loads the
//     page with GET whatever the method (ignoredParts, browser.go:493). The
//     page goes through Go's url.Parse and ResolveReference
//     (resolveVictimURL, :509) and then Chrome's URL parser
//     (chromedp.Navigate, :307), which may rewrite a route (dot segments,
//     escapes, quotes). Only a route both leave as it is is worked out: one
//     starting with a single "/", with no "%" or "'" or dot segment in its
//     path, and no "'" in its query and no "?" with an empty query; any
//     other is not, absolute and "//" routes included: those two compare
//     only scheme, host and port (browser.go:525, oracle.go:116-125), so a
//     route with userinfo may load, and none is said to be refused.
//
// The events seam on this branch (internal/agent/events.go:50-63 copies
// the raw arguments) passes through core.Emitter.Emit, which cuts a route
// to core.MaxEventDetail bytes on a character boundary
// (internal/core/events.go:162, truncateUTF8 :253). A route the model wrote
// arrives as JSON, so it is valid UTF-8 and the cut keeps at least
// MaxEventDetail-3 bytes: a route of MaxEventDetail-3 to MaxEventDetail
// bytes may have been longer when sent. Its request is not worked out, and
// for http_request the target it must start with is kept as a prefix.
//
// When anything here is not certain for tool, method and route, the result
// says why (sentReq.why); nothing is guessed.
func sentRequest(tool, method, route string) sentReq {
	switch tool {
	case toolHTTPRequest, toolXSSCheck:
	default:
		return sentReq{why: whyTool}
	}
	switch {
	case method != "" && !isToken(method):
		return sentReq{why: whyMethod}
	case method == "":
		method = "GET"
	case tool == toolXSSCheck:
		method = "GET"
	case method == "CONNECT":
		return sentReq{why: whyConnect}
	}
	cut := len(route) >= core.MaxEventDetail-(utf8.UTFMax-1) && len(route) <= core.MaxEventDetail
	if cut {
		// Only what the kept bytes decide: a "%" in the last two may
		// start an escape that the cut bytes complete.
		for i := strings.LastIndexByte(route, '%'); i >= 0 && i >= len(route)-2; i = strings.LastIndexByte(route, '%') {
			route = route[:i]
		}
	}
	// encodeRequestTarget (tools.go:204).
	enc := func(s string, query bool) string {
		const upperhex = "0123456789ABCDEF"
		var b strings.Builder
		for i := 0; i < len(s); i++ {
			c := s[i]
			switch {
			case c == '%' && i+2 < len(s) && isHexByte(s[i+1]) && isHexByte(s[i+2]):
				b.WriteString(s[i : i+3])
				i += 2
			case 'a' <= c && c <= 'z', 'A' <= c && c <= 'Z', '0' <= c && c <= '9',
				strings.IndexByte("-._~!$&'()*+,;=:@/", c) >= 0, query && c == '?':
				b.WriteByte(c)
			default:
				b.WriteByte('%')
				b.WriteByte(upperhex[c>>4])
				b.WriteByte(upperhex[c&15])
			}
		}
		return b.String()
	}
	e := route
	if e != "" {
		prefix, rest := "", e
		lower := strings.ToLower(e)
		start := 0
		switch {
		case strings.HasPrefix(lower, "http://"):
			start = len("http://")
		case strings.HasPrefix(lower, "https://"):
			start = len("https://")
		case strings.HasPrefix(e, "//"):
			start = len("//")
		}
		if start > 0 {
			prefix, rest = e, ""
			if j := strings.IndexAny(e[start:], "/?#"); j >= 0 {
				prefix, rest = e[:start+j], e[start+j:]
			}
		}
		path, query, hasQuery := strings.Cut(rest, "?")
		e = prefix + enc(path, false)
		if hasQuery {
			e += "?" + enc(query, true)
		}
	}
	if tool == toolXSSCheck {
		// resolveVictimURL and checkRequest (browser.go:509, oracle.go:95)
		// compare only scheme, host and port, so an absolute or "//"
		// route (with userinfo, say) may load: such a route, like any
		// outside the subset, is one the browser may rewrite, and none is
		// said to be refused. A cut route keeps no prefix: a dot segment
		// in the cut tail could rewrite the part that was kept.
		if cut {
			return sentReq{why: whyEventCut}
		}
		path, query, hasQuery := strings.Cut(e, "?")
		dots := false
		for _, seg := range strings.Split(path, "/") {
			dots = dots || seg == "." || seg == ".."
		}
		if !strings.HasPrefix(e, "/") || strings.HasPrefix(e, "//") || dots || strings.ContainsAny(path, "%'") ||
			strings.Contains(query, "'") || (hasQuery && query == "") {
			return sentReq{why: whyBrowser}
		}
		return sentReq{method: method, target: e}
	}
	// targetURL (sandbox.go:731) and the RequestURI Go sends.
	var target string
	lower := strings.ToLower(e)
	switch {
	case e == "":
		target = "/"
	case strings.HasPrefix(lower, "http://"), strings.HasPrefix(lower, "https://"), strings.HasPrefix(e, "//"):
		full := e
		if strings.HasPrefix(e, "//") {
			full = "http:" + e
		}
		if !strings.HasPrefix(strings.ToLower(full), engineBase) {
			return sentReq{why: whyOffTarget}
		}
		target = full[len(engineBase):]
		if target != "" && !strings.ContainsAny(target[:1], "/?#") {
			return sentReq{why: whyOffTarget}
		}
		if target == "" || target[0] == '?' {
			target = "/" + target
		}
	case strings.HasPrefix(e, "/"):
		target = e
	default:
		target = "/" + e
	}
	if cut {
		return sentReq{method: method, target: target, prefix: true, why: whyEventCut}
	}
	return sentReq{method: method, target: target}
}

// loggedTarget is the request-target in a proxy.jsonl entry's URL, which
// ztproxy writes as the client's absolute-form target, or else as
// "http://" + Host + the raw request-target (loggedURL,
// internal/sandbox/ztproxy/serve.go:191-196). A Host Go's server accepts
// holds no "/", "?" or "#" (httpguts.ValidHostHeader), and an origin-form
// target starts with "/", so the target is what follows the scheme from
// the first of those, if that is a "/". ok is false for any other URL:
// no request the engine sends is logged so.
func loggedTarget(url string) (target string, ok bool) {
	rest, found := strings.CutPrefix(url, "http://")
	if !found {
		if rest, found = strings.CutPrefix(url, "https://"); !found {
			return "", false
		}
	}
	i := strings.IndexAny(rest, "/?#")
	if i < 0 || rest[i] != '/' {
		return "", false
	}
	return rest[i:], true
}

// sentKey is the key matching compares for a method and request-target: a
// SHA-256 of both, so a call keeps no long route to be matched on.
func sentKey(method, target string) string {
	sum := sha256.Sum256([]byte(strconv.Itoa(len(method)) + ":" + method + target))
	return string(sum[:])
}

// rawKey is the key a tool_returned event is paired with its call on: a
// SHA-256 of the full raw method and route, before runfs.RawRoute cuts
// them.
func rawKey(method, route string) string {
	sum := sha256.Sum256([]byte(strconv.Itoa(len(method)) + ":" + method + route))
	return string(sum[:])
}

// sendsUnknown reports whether a call of tool, whose request sentRequest
// worked out as r, may send requests through the proxy that this view
// cannot work out. It reads the tools of v2 (366ac38; internal/agent/
// tools.go:33-43 names them, and each tool's Name line is cited):
//
//   - read_code and search_code (:466, :542) read the local source tree,
//     oob_token (:619) mints a token in the host process
//     (internal/oracle/oob.go:140-156), oob_poll (:646) reads the sink's
//     log file from its container (oob.go:161 and :216,
//     internal/sandbox/oob.go:42-64), and submit_finding and submit_plan
//     (:752, :831) record what the agent says: none sends a request through
//     the proxy.
//   - http_request (:326) sends the one request sentRequest works out, or
//     none (an invalid method, a route off the target); only a CONNECT is
//     not worked out. One whose route events.jsonl may have cut keeps a
//     prefix (cutShort in newCallPlan).
//   - xss_check (:689, Visit at :692): a visit checkVictim refuses
//     (internal/oracle/browser.go:178-181) sends nothing at all. Else, with
//     a victim configured, the oracle's harness sends the victim's login
//     through the proxy first (browser.go:182, internal/oracle/
//     victim.go:481), and the page the browser loads may load others. The
//     run directory says neither whether a victim is configured nor which
//     visits were refused, so every xss_check is taken to send requests
//     this view cannot work out, besides the visit.
//   - run_tool (:406) runs a program in the attacker container (sb.Exec at
//     :417: curl, sqlmap), and a tool of any other name is not known here:
//     either may send anything.
func sendsUnknown(tool string, r sentReq) bool {
	switch tool {
	case "read_code", "search_code", "oob_token", "oob_poll", "submit_finding", "submit_plan":
		return false
	case toolHTTPRequest:
		return r.why == whyConnect
	}
	return true
}

// isToken reports whether s is a non-empty RFC 9110 token: net/http's
// validMethod (request.go:844) and the oracle's isToken (oracle.go:132).
func isToken(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case 'a' <= c && c <= 'z', 'A' <= c && c <= 'Z', '0' <= c && c <= '9':
		case strings.IndexByte("!#$%&'*+-.^_`|~", c) >= 0:
		default:
			return false
		}
	}
	return true
}

func isHexByte(c byte) bool {
	return '0' <= c && c <= '9' || 'a' <= c && c <= 'f' || 'A' <= c && c <= 'F'
}
