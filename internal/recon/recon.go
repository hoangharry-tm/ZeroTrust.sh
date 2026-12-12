// Package recon assembles the static context (core.ContextPack) handed to the
// agent team, for each core.ContextMode of the context ablation.
//
// In the static modes it shells out to four pinned scanners — opengrep (taint
// rules owned here), ast-grep (route, handler and sink extraction), osv-scanner
// (dependency vulnerabilities) and gitleaks (secrets) — and maps their JSON
// into core types. A scanner that is missing, too old or fails becomes a Gap,
// so the pipeline can mark recon partial instead of passing off a thin pack as
// complete. It also provides SourceTree, the read/search-code helpers confined
// to the target's source directory that back the agent's code tools.
//
// Route extraction covers three web stacks: Express (JavaScript/TypeScript),
// Flask-style decorator routes (Python; FastAPI's @app.get form also matches)
// and Go net/http (ServeMux, including Go 1.22 "METHOD /path" patterns; the
// same Go rules also catch chi/gin/echo-style r.Get/r.GET helpers). Mount
// prefixes are not composed — an Express router mounted with
// app.use("/api", router), a Flask blueprint's url_prefix or a gin group
// yields routes with their local path only.
//
// Scanned source and everything the scanners print are untrusted data. Recon
// only pattern-matches them; it never executes target code, and the scanners
// run with a scrubbed environment and a working directory outside the target
// tree.
package recon

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/core"
)

// DefaultToolTimeout bounds one scanner run when Builder.ToolTimeout is unset.
const DefaultToolTimeout = 15 * time.Minute

// Builder assembles a core.ContextPack for a target. The zero value is not
// usable; construct one with New.
type Builder struct {
	// ToolTimeout bounds each scanner run; zero means DefaultToolTimeout. A
	// scanner that hits it is recorded as a gap.
	ToolTimeout time.Duration

	analyzers []analyzer
}

// Option configures a Builder.
type Option func(*Builder)

// ToolPaths names explicit scanner binaries by tool name ("opengrep",
// "ast-grep", "osv-scanner", "gitleaks"). The keys are the same names doctor
// reports, so the pipeline can hand recon exactly the binaries preflight
// resolved and version-checked. A named path must exist and pass recon's own
// version check — there is no fallback to the ZT_* env override or PATH for a
// tool whose path was given, so a run cannot silently use an older system
// install. A tool absent from the map still falls back to env-then-PATH.
func ToolPaths(paths map[string]string) Option {
	return func(b *Builder) { b.setToolPaths(paths) }
}

// New returns a Builder backed by the four pinned scanners. Without options each
// is located at Build time via its environment variable (ZT_OPENGREP,
// ZT_ASTGREP, ZT_OSV, ZT_GITLEAKS) or PATH; pass ToolPaths to pin explicit
// binaries instead.
func New(opts ...Option) *Builder {
	b := &Builder{analyzers: []analyzer{openGrep{}, astGrep{}, osvScanner{}, gitleaks{}}}
	for _, opt := range opts {
		opt(b)
	}
	return b
}

// setToolPaths rebuilds the pinned analyzers with the given explicit paths.
// Analyzers whose tool is not named keep their env-then-PATH discovery.
func (b *Builder) setToolPaths(paths map[string]string) {
	b.analyzers = []analyzer{
		openGrep{path: paths[toolOpenGrep.name]},
		astGrep{path: paths[toolASTGrep.name]},
		osvScanner{path: paths[toolOSV.name]},
		gitleaks{path: paths[toolGitleaks.name]},
	}
}

// analyzer is one static-analysis producer. run returns what it found, or an
// error (wrapping errUnavailable when the tool is not usable) that Build turns
// into a gap.
type analyzer interface {
	name() string
	run(ctx context.Context, srcDir string) (findings, error)
}

// findings is one analyzer's contribution, in recon's internal form: routes
// carry their handler span and signals their class, which the plan needs but
// core types do not expose.
type findings struct {
	routes  []route
	sinks   []core.Sink
	signals []signal
	gaps    []string // partial-coverage notes from a run that otherwise worked
}

// route is a core.Route plus the 1-based line span of its handler in
// Handler.File, used to decide which sinks a route reaches.
type route struct {
	core.Route
	start, end int
}

// signal is a core.ScannerSignal plus the web vulnerability class it hints at
// ("" for dependency and secret signals) and, for taint hits, where the
// tainted data entered.
type signal struct {
	core.ScannerSignal
	class  core.VulnClass
	source *core.Location
}

// Build assembles the pack for mode. Blackbox mode returns an empty pack
// without touching the source tree. Source mode only checks that the tree is
// readable. Static modes run every scanner; each one that cannot run adds a
// Gap. Plan mode also derives the attack queue.
//
// Build returns an error only when it cannot produce a pack that means what
// the mode says: an unknown mode, an unreadable source tree, or a cancelled
// context.
func (b *Builder) Build(ctx context.Context, t core.Target, mode core.ContextMode) (core.ContextPack, error) {
	if _, err := mode.MarshalText(); err != nil {
		return core.ContextPack{}, fmt.Errorf("recon: %w", err)
	}
	pack := core.ContextPack{Mode: mode}
	if !mode.IncludesSource() {
		return pack, nil
	}

	srcDir, err := checkSource(t.SourceDir)
	if err != nil {
		return core.ContextPack{}, err
	}
	if !mode.IncludesStatic() {
		return pack, nil
	}
	if len(b.analyzers) == 0 {
		// A pack with no scanners behind it would read as complete.
		return core.ContextPack{}, errors.New("recon: builder has no analyzers (construct it with New)")
	}

	timeout := cmp.Or(b.ToolTimeout, DefaultToolTimeout)
	type outcome struct {
		f   findings
		err error
	}
	outcomes := make([]outcome, len(b.analyzers))
	var wg sync.WaitGroup
	for i, a := range b.analyzers {
		wg.Go(func() {
			actx, cancel := context.WithTimeout(ctx, timeout)
			defer cancel()
			f, err := a.run(actx, srcDir)
			if err != nil && actx.Err() != nil && ctx.Err() == nil {
				err = fmt.Errorf("timed out after %s", timeout)
			}
			outcomes[i] = outcome{f, err}
		})
	}
	wg.Wait()
	if err := ctx.Err(); err != nil {
		return core.ContextPack{}, fmt.Errorf("recon: %w", err)
	}

	var all findings
	for i, o := range outcomes {
		name := b.analyzers[i].name()
		if o.err != nil {
			if errors.Is(o.err, errUnavailable) {
				pack.Gaps = append(pack.Gaps, fmt.Sprintf("%s skipped: %v", name, o.err))
			} else {
				pack.Gaps = append(pack.Gaps, fmt.Sprintf("%s failed: %v", name, o.err))
			}
			continue
		}
		all.routes = append(all.routes, o.f.routes...)
		all.sinks = append(all.sinks, o.f.sinks...)
		all.signals = append(all.signals, o.f.signals...)
		pack.Gaps = append(pack.Gaps, o.f.gaps...)
	}

	all.routes = normalizeRoutes(all.routes)
	pack.Routes = make([]core.Route, len(all.routes))
	for i, r := range all.routes {
		pack.Routes[i] = r.Route
	}
	pack.Sinks = normalizeSinks(all.sinks)
	all.signals = normalizeSignals(all.signals)
	pack.ScannerFindings = make([]core.ScannerSignal, len(all.signals))
	for i, s := range all.signals {
		pack.ScannerFindings[i] = s.ScannerSignal
	}
	if mode.IncludesPlan() {
		pack.Plan = derivePlan(all.routes, pack.Sinks, all.signals)
	}

	if err := pack.Validate(); err != nil {
		return core.ContextPack{}, fmt.Errorf("recon: %w", err)
	}
	return pack, nil
}

// checkSource resolves dir to an absolute, symlink-free path and confirms it
// is a readable directory, through the same confined root the code tools use.
// Resolving symlinks matters because scanners may report canonical paths, and
// relPath must find them under srcDir.
func checkSource(dir string) (string, error) {
	if strings.TrimSpace(dir) == "" {
		return "", errors.New("recon: target source directory is empty")
	}
	abs, err := filepath.Abs(dir)
	if err == nil {
		abs, err = filepath.EvalSymlinks(abs)
	}
	if err != nil {
		return "", fmt.Errorf("recon: resolve source dir: %w", err)
	}
	tree, err := OpenSourceTree(abs)
	if err != nil {
		return "", err
	}
	defer func() { _ = tree.Close() }()
	if _, err := fs.ReadDir(tree.root.FS(), "."); err != nil {
		return "", fmt.Errorf("recon: source dir %q is not readable: %w", abs, err)
	}
	return abs, nil
}

// relPath turns a path reported by a scanner into a slash-separated path
// relative to srcDir. Scanners report absolute paths (they are run on the
// absolute source dir). A path outside srcDir yields "" rather than leaking a
// host path into the pack.
func relPath(srcDir, p string) string {
	if p == "" {
		return ""
	}
	if !filepath.IsAbs(p) {
		p = filepath.Join(srcDir, p)
	}
	rel, err := filepath.Rel(srcDir, p)
	if err != nil || !filepath.IsLocal(rel) {
		return ""
	}
	return filepath.ToSlash(rel)
}

// fmtLoc renders a location as file:line (or just file when the line is
// unknown).
func fmtLoc(l core.Location) string {
	if l.Line > 0 {
		return fmt.Sprintf("%s:%d", l.File, l.Line)
	}
	return l.File
}

// normalizeRoutes sorts routes by location then method/path and drops exact
// duplicates, so a pack is deterministic for a given tree.
func normalizeRoutes(rs []route) []route {
	slices.SortFunc(rs, func(a, b route) int {
		return cmp.Or(
			cmp.Compare(a.Handler.File, b.Handler.File),
			cmp.Compare(a.Handler.Line, b.Handler.Line),
			cmp.Compare(a.Path, b.Path),
			cmp.Compare(a.Method, b.Method),
			cmp.Compare(a.AuthHint, b.AuthHint),
		)
	})
	return slices.CompactFunc(rs, func(a, b route) bool { return a.Route == b.Route })
}

func normalizeSinks(ss []core.Sink) []core.Sink {
	slices.SortFunc(ss, func(a, b core.Sink) int {
		return cmp.Or(
			cmp.Compare(a.Location.File, b.Location.File),
			cmp.Compare(a.Location.Line, b.Location.Line),
			cmp.Compare(a.Class, b.Class),
			cmp.Compare(a.Detail, b.Detail),
		)
	})
	return slices.Compact(ss)
}

func normalizeSignals(ss []signal) []signal {
	slices.SortFunc(ss, func(a, b signal) int {
		return cmp.Or(
			cmp.Compare(a.Tool, b.Tool),
			cmp.Compare(a.Location.File, b.Location.File),
			cmp.Compare(a.Location.Line, b.Location.Line),
			cmp.Compare(a.RuleID, b.RuleID),
			cmp.Compare(a.Message, b.Message),
		)
	})
	return slices.CompactFunc(ss, func(a, b signal) bool { return a.ScannerSignal == b.ScannerSignal })
}
