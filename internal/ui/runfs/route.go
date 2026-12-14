package runfs

import (
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/core"
	"github.com/hoangharry-tm/ZeroTrust.sh/internal/ui/sanitize"
)

// PoCRoute is the route every view shows for a confirmed finding when
// neither its candidate_submitted event nor run.json names one: the method
// and path of its pocs file's first PoC request, the path without scheme,
// host, query or fragment (the query is where a payload usually is). The
// candidate table shows the path alone, so the column has one shape
// whether or not an event carried a method; the finding's detail shows
// both (PoCRouteText). It is the finding's own file, not a guess, but it
// is a request, not the route the agent named, so each view marks it as
// taken from the PoC request. path is "" when the file has no request.
// The results are raw: each view sanitises them.
func PoCRoute(f core.Finding) (method, path string) {
	if len(f.PoC.Requests) == 0 {
		return "", ""
	}
	r := f.PoC.Requests[0]
	p := strings.TrimSpace(r.URL)
	l := strings.ToLower(p)
	for _, pre := range []string{"http://", "https://", "//"} {
		if strings.HasPrefix(l, pre) {
			p = p[len(pre):]
			if i := strings.IndexAny(p, "/?#"); i >= 0 {
				p = p[i:]
			} else {
				p = ""
			}
			break
		}
	}
	if i := strings.IndexAny(p, "?#"); i >= 0 {
		p = p[:i]
	}
	if p == "" {
		p = "/"
	}
	return strings.ToUpper(strings.TrimSpace(r.Method)), p
}

// PoCRouteText is the finding detail's words for a route taken from the
// PoC request (PoCRoute): its method and path, and where they came from.
// That the candidate gave none is said where the mark is explained (the
// TUI's help, report.html's screen-reader label), not on every row.
func PoCRouteText(method, path string) string {
	return strings.TrimSpace(method+" "+path) + " · taken from the PoC request"
}

// RouteFrom is the source a candidate's shown route came from.
type RouteFrom int

// The sources of a route, in CandidateRoute's order.
const (
	RouteNamedNone   RouteFrom = iota // no source named one
	RouteFromEvent                    // the candidate_submitted event
	RouteFromRunJSON                  // run.json's confirmed entry
	RouteFromPoC                      // the pocs file's first PoC request
)

// MaxRouteBytes caps a route field as every view shows it, sanitised.
const MaxRouteBytes = 512

// MaxMethodBytes caps a method as every view shows it, sanitised, so a
// long one cannot push the words after it out of a row.
const MaxMethodBytes = 40

// MaxRouteRawBytes caps a raw route field before it is read (RawRoute),
// so a view may keep the raw value and still get CandidateRoute's result.
const MaxRouteRawBytes = 8 << 10

// RawRoute is a raw route field cut to MaxRouteRawBytes, as CandidateRoute
// reads it. A view that keeps raw route fields keeps them through this.
// The cut falls on a character boundary, and an escape sequence it leaves
// open (from the last introducer, ESC or an 8-bit C1 one, that sanitising
// would show as unterminated) is dropped with it, so a cut through
// "\x1b[31m" cannot leave "␛[", which would read as text.
func RawRoute(s string) string {
	if len(s) <= MaxRouteRawBytes {
		return s
	}
	k := MaxRouteRawBytes
	for k > 0 && !utf8.RuneStart(s[k]) {
		k--
	}
	s = s[:k]
	if i := lastIntroducer(s); i >= 0 {
		if l := sanitize.Line(s[i:]); strings.HasPrefix(l, "␛") || strings.HasPrefix(l, "⟦U+009") {
			s = s[:i]
		}
	}
	return s
}

// lastIntroducer is the index of the last escape-sequence introducer in
// s, ESC or an 8-bit DCS, SOS, CSI, OSC, PM or APC, or -1.
func lastIntroducer(s string) int {
	i := strings.LastIndexByte(s, 0x1b)
	for _, c1 := range []string{"\u0090", "\u0098", "\u009b", "\u009d", "\u009e", "\u009f"} {
		i = max(i, strings.LastIndex(s, c1))
	}
	return i
}

// RouteField is one untrusted route field (a method, a route or a path)
// as every view shows it: trimmed of whitespace (a line break at either
// end included), sanitised to one line within MaxRouteBytes and trimmed
// again. A field that shows nothing but whitespace and the marks
// sanitising leaves for controls, line breaks, escape sequences and format
// characters (sanitize.LineVisible) is "": it names nothing. So "\x1b[1m",
// "\n", " \r\n " and "\u202e" are each no route, and no method. What
// counts is what is shown: a field whose first MaxRouteBytes, sanitised,
// are all marks names nothing, whatever follows past the cap.
func RouteField(raw string) string { return routeField(raw, MaxRouteBytes) }

// MethodField is RouteField for a method, within MaxMethodBytes.
func MethodField(raw string) string { return routeField(raw, MaxMethodBytes) }

func routeField(raw string, maxBytes int) string {
	out, visible := sanitize.LineVisible(strings.TrimSpace(RawRoute(raw)), maxBytes)
	if !visible {
		return ""
	}
	return strings.TrimSpace(out)
}

// CandidateRoute is the route every view shows for a candidate, and its
// source. Every input is raw, as the event, run.json or the pocs file has
// it; every result is sanitised (RouteField), so each view gets the same
// method, target and source, and only lays them out. The order:
//
//   - the candidate_submitted event's route, with that event's method;
//   - else run.json's route, which carries its own method ("GET /fetch",
//     SplitRoute);
//   - else, for a confirmed finding only, its pocs file's first PoC
//     request (PoCRoute: pocMethod, pocPath).
//
// A source names a route only if its route field is not blank by
// RouteField's rule: a method with no route, a route of whitespace, or one
// made only of controls, escape sequences or format characters names none,
// and the next source is asked. A method that is blank by that rule is "".
func CandidateRoute(evMethod, evRoute, runRoute string, confirmed bool, pocMethod, pocPath string) (method, target string, from RouteFrom) {
	if t := RouteField(evRoute); t != "" {
		return MethodField(evMethod), t, RouteFromEvent
	}
	if m, t := SplitRoute(runRoute); t != "" {
		return m, t, RouteFromRunJSON
	}
	if p := RouteField(pocPath); confirmed && p != "" {
		return MethodField(pocMethod), p, RouteFromPoC
	}
	return "", "", RouteNamedNone
}

// SplitRoute splits a raw route as run.json records it, "GET /items", into
// its method and target, each sanitised and trimmed (RouteField). The
// first word is the method if it is one by its shape (isMethod: upper-case
// letters, "-" or "_"); else the whole route is the target. A method alone
// ("GET") gives target "": a method with no route names none.
func SplitRoute(raw string) (method, target string) {
	r := strings.TrimSpace(RawRoute(raw))
	word, rest := r, ""
	if i := strings.IndexFunc(r, unicode.IsSpace); i >= 0 {
		word, rest = r[:i], r[i:]
	}
	if m := MethodField(word); isMethod(m) {
		return m, RouteField(rest)
	}
	return "", RouteField(r)
}

// isMethod reports whether w has an HTTP method's shape: upper-case ASCII
// letters, "-" or "_", at least one letter.
func isMethod(w string) bool {
	letter := false
	for _, r := range w {
		switch {
		case r >= 'A' && r <= 'Z':
			letter = true
		case r == '-' || r == '_':
		default:
			return false
		}
	}
	return letter
}
