package recon

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/core"
)

// astGrep extracts routes, handler definitions and sinks with the owned
// structural rules (rules/astgrep).
type astGrep struct{ path string }

func (astGrep) name() string { return "ast-grep" }

func (g astGrep) run(ctx context.Context, srcDir string) (findings, error) {
	bin, err := toolASTGrep.resolve(ctx, g.path)
	if err != nil {
		return findings{}, err
	}
	work, err := os.MkdirTemp("", "zt-astgrep-*")
	if err != nil {
		return findings{}, err
	}
	defer func() { _ = os.RemoveAll(work) }()
	if _, err := writeRules(work, "rules/astgrep"); err != nil {
		return findings{}, err
	}
	cfg := filepath.Join(work, "sgconfig.yml")
	if err := os.WriteFile(cfg, []byte(sgConfig), 0o600); err != nil {
		return findings{}, err
	}

	// Run from our own temp dir with an explicit --config, never from the
	// target tree: see sgConfig for why.
	out, err := runTool(ctx, work, bin, []int{0},
		"scan", "--config", cfg, "--include-metadata", "--json=stream", "--color=never", srcDir)
	if err != nil {
		return findings{}, err
	}
	return parseASTGrep(out, srcDir)
}

// sgMatch is the subset of one ast-grep --json=stream match that recon reads.
// Lines are 0-based in ast-grep's output.
type sgMatch struct {
	File  string `json:"file"`
	Text  string `json:"text"`
	Range struct {
		Start struct {
			Line int `json:"line"`
		} `json:"start"`
		End struct {
			Line int `json:"line"`
		} `json:"end"`
	} `json:"range"`
	RuleID   string `json:"ruleId"`
	Message  string `json:"message"`
	Metadata struct {
		Kind  string `json:"zt_kind"`  // route | func | sink
		Class string `json:"zt_class"` // sinks only
	} `json:"metadata"`
	MetaVariables struct {
		Single map[string]sgText   `json:"single"`
		Multi  map[string][]sgText `json:"multi"`
	} `json:"metaVariables"`
}

type sgText struct {
	Text string `json:"text"`
}

func (m sgMatch) single(name string) string { return m.MetaVariables.Single[name].Text }

// args returns a multi-metavariable's node texts without the "," separator
// nodes ast-grep includes in them.
func (m sgMatch) args(name string) []string {
	var out []string
	for _, t := range m.MetaVariables.Multi[name] {
		if s := strings.TrimSpace(t.Text); s != "" && s != "," {
			out = append(out, s)
		}
	}
	return out
}

// registration is a route as registered, before its handler name (if any)
// is resolved to the function that implements it.
type registration struct {
	route
	handlerName string // "" for inline handlers
}

// funcDef is a named function or method definition.
type funcDef struct {
	name       string
	file       string
	start, end int
}

// parseASTGrep maps ast-grep stream output to routes and sinks. Routes whose
// handler is a named function are resolved to that function's definition, so
// Route.Handler points at the implementation and the route's span covers the
// sinks inside it.
func parseASTGrep(out []byte, srcDir string) (findings, error) {
	var (
		f    findings
		regs []registration
		defs []funcDef
	)
	dec := json.NewDecoder(bytes.NewReader(out))
	for {
		var m sgMatch
		if err := dec.Decode(&m); errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			return findings{}, fmt.Errorf("decode ast-grep output: %w", err)
		}
		file := relPath(srcDir, m.File)
		start, end := m.Range.Start.Line+1, m.Range.End.Line+1
		switch m.Metadata.Kind {
		case "func":
			if name := m.single("NAME"); name != "" {
				defs = append(defs, funcDef{name: name, file: file, start: start, end: end})
			}
		case "route":
			regs = append(regs, parseRoute(m, file, start, end)...)
		case "sink":
			class, err := core.ParseVulnClass(m.Metadata.Class)
			if err != nil {
				return findings{}, fmt.Errorf("ast-grep rule %s: %w", m.RuleID, err)
			}
			f.sinks = append(f.sinks, core.Sink{
				Class:    class,
				Location: core.Location{File: file, Line: start},
				Detail:   m.Message,
			})
		}
	}
	f.routes = resolveHandlers(regs, defs)
	if len(f.routes) == 0 {
		f.gaps = append(f.gaps, "ast-grep found no HTTP routes (route extraction supports Express, Flask-style decorators and Go net/http)")
	}
	return f, nil
}

// parseRoute builds the registrations for one route match. A Flask route with
// methods=[...] yields one per method.
func parseRoute(m sgMatch, file string, start, end int) []registration {
	var (
		methods []string
		path    string
		name    string
		hint    string
	)
	switch m.RuleID {
	case "zt-route-express", "zt-route-go-method":
		methods = []string{httpMethod(m.single("METHOD"))}
		path = unquote(m.single("PATH"))
		name, hint = handlerOf(m.args("HANDLERS"))
	case "zt-route-flask":
		path = unquote(m.single("PATH"))
		if meth := m.single("METHOD"); meth == "route" {
			methods = flaskMethods(strings.Join(m.args("ARGS"), " "))
		} else {
			methods = []string{httpMethod(meth)}
		}
		hint = decoratorAuthHint(m.Text)
	case "zt-route-nethttp":
		var method string
		method, path = splitMethodPattern(unquote(m.single("PATH")))
		methods = []string{method}
		name, hint = handlerOf([]string{m.single("H")})
	default:
		return nil
	}

	path = normalizePath(path)
	regs := make([]registration, 0, len(methods))
	for _, method := range methods {
		regs = append(regs, registration{
			route: route{
				Route: core.Route{
					Method:   method,
					Path:     path,
					Handler:  core.Location{File: file, Line: start},
					AuthHint: hint,
				},
				start: start,
				end:   end,
			},
			handlerName: name,
		})
	}
	return regs
}

// resolveHandlers points each named-handler route at its function definition:
// the unique definition with that name in the registering file, else the
// unique one anywhere. An ambiguous or unknown name leaves the route at its
// registration site.
func resolveHandlers(regs []registration, defs []funcDef) []route {
	byName := make(map[string][]funcDef)
	for _, d := range defs {
		byName[d.name] = append(byName[d.name], d)
	}
	out := make([]route, 0, len(regs))
	for _, reg := range regs {
		r := reg.route
		if reg.handlerName != "" {
			if d, ok := pickDef(byName[reg.handlerName], r.Handler.File); ok {
				r.Handler = core.Location{File: d.file, Line: d.start}
				r.start, r.end = d.start, d.end
			}
		}
		out = append(out, r)
	}
	return out
}

func pickDef(cands []funcDef, file string) (funcDef, bool) {
	var local []funcDef
	for _, d := range cands {
		if d.file == file {
			local = append(local, d)
		}
	}
	switch {
	case len(local) == 1:
		return local[0], true
	case len(local) == 0 && len(cands) == 1:
		return cands[0], true
	}
	return funcDef{}, false
}

var (
	// authRE flags middleware, wrapper and decorator names that suggest an
	// authentication or authorization check. A hint only, never a verdict.
	authRE = regexp.MustCompile(`(?i)auth|login|jwt|session|permission|protect|guard|role`)

	identRE   = regexp.MustCompile(`^[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*$`)
	wrapperRE = regexp.MustCompile(`^([A-Za-z_$][\w$.]*)\((.*)\)$`)

	flaskRouteDecoratorRE = regexp.MustCompile(`^@[\w.]+\.(route|get|post|put|patch|delete)\(`)
	flaskMethodsRE        = regexp.MustCompile(`methods\s*=\s*[\[(]([^\])]*)[\])]`)
	quotedWordRE          = regexp.MustCompile(`['"](\w+)['"]`)

	expressParamRE = regexp.MustCompile(`(^|/):(\w+)`)
	flaskParamRE   = regexp.MustCompile(`<(?:[^:<>]+:)?([^<>]+)>`)
	goWildcardRE   = regexp.MustCompile(`\{(\w+)\.\.\.\}`)
	upperWordRE    = regexp.MustCompile(`^[A-Z]+$`)
)

// handlerOf interprets a route's handler arguments: the last is the handler,
// earlier ones are middleware. It returns the handler's function name when the
// handler is a plain (possibly wrapped) identifier, and an auth hint from
// middleware or wrapper names.
func handlerOf(args []string) (name, hint string) {
	if len(args) == 0 {
		return "", ""
	}
	for _, mw := range args[:len(args)-1] {
		if authRE.MatchString(mw) {
			hint = "auth middleware: " + truncate(mw, 80)
			break
		}
	}
	name, wrappers := handlerIdent(args[len(args)-1])
	if hint == "" {
		for _, w := range wrappers {
			if authRE.MatchString(w) {
				hint = "auth wrapper: " + w
				break
			}
		}
	}
	return name, hint
}

// handlerIdent returns the function name an expression refers to — "h" for
// "h", "items" for "h.items", "h" for "requireAuth(http.HandlerFunc(h))" —
// plus any single-argument wrappers peeled off on the way. Inline functions
// and anything more complex yield "".
func handlerIdent(expr string) (name string, wrappers []string) {
	e := strings.TrimSpace(expr)
	for range 4 {
		if identRE.MatchString(e) {
			return e[strings.LastIndex(e, ".")+1:], wrappers
		}
		m := wrapperRE.FindStringSubmatch(e)
		if m == nil || strings.Contains(m[2], ",") {
			return "", wrappers
		}
		wrappers = append(wrappers, m[1])
		e = strings.TrimSpace(m[2])
	}
	return "", wrappers
}

// decoratorAuthHint looks for an auth-looking decorator (e.g.
// @login_required) among a decorated Python function's decorators.
func decoratorAuthHint(text string) string {
	for _, line := range strings.Split(text, "\n") {
		l := strings.TrimSpace(line)
		if strings.HasPrefix(l, "def ") || strings.HasPrefix(l, "async def ") {
			break
		}
		if strings.HasPrefix(l, "@") && !flaskRouteDecoratorRE.MatchString(l) && authRE.MatchString(l) {
			return "auth decorator: " + truncate(l, 80)
		}
	}
	return ""
}

// flaskMethods reads methods=[...] from a Flask route decorator's extra
// arguments; Flask's default is GET.
func flaskMethods(args string) []string {
	m := flaskMethodsRE.FindStringSubmatch(args)
	if m == nil {
		return []string{"GET"}
	}
	var out []string
	for _, q := range quotedWordRE.FindAllStringSubmatch(m[1], -1) {
		out = append(out, strings.ToUpper(q[1]))
	}
	if len(out) == 0 {
		return []string{"GET"}
	}
	return out
}

// httpMethod canonicalises a framework method name: upper case, with
// Express's catch-all "all" as "ANY".
func httpMethod(s string) string {
	m := strings.ToUpper(s)
	if m == "ALL" {
		return "ANY"
	}
	return m
}

// splitMethodPattern splits a Go 1.22 ServeMux pattern ("GET /items/{id}")
// into method and path. A pattern without a method matches every method.
func splitMethodPattern(p string) (method, path string) {
	if i := strings.IndexAny(p, " \t"); i > 0 && upperWordRE.MatchString(p[:i]) {
		return p[:i], strings.TrimSpace(p[i:])
	}
	return "ANY", p
}

// normalizePath rewrites framework path-parameter syntax to the {name} form
// core.Route uses: Express/gin ":id", Flask "<int:id>", Go "{id...}"; Go's
// "{$}" end anchor is dropped.
func normalizePath(p string) string {
	p = expressParamRE.ReplaceAllString(p, "$1{$2}")
	p = flaskParamRE.ReplaceAllString(p, "{$1}")
	p = goWildcardRE.ReplaceAllString(p, "{$1}")
	p = strings.ReplaceAll(p, "{$}", "")
	if p == "" {
		return "/"
	}
	return p
}

// unquote strips one layer of string-literal quotes (', ", `), after an
// optional Python string prefix. Escapes are left as written: route paths
// rarely contain them, and the value is a hint, not something executed.
func unquote(s string) string {
	s = strings.TrimSpace(s)
	s = strings.TrimLeft(s, "rRuUbB")
	if len(s) >= 2 && strings.ContainsRune("'\"`", rune(s[0])) && s[len(s)-1] == s[0] {
		return s[1 : len(s)-1]
	}
	return s
}
