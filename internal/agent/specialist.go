package agent

import (
	"fmt"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/core"
)

// module is the concrete core.SpecialistModule for a v1 web attack class. A
// module only describes itself — its class prompt, the typed tools its exploit
// agent may call, the oracle kinds that confirm its class, and its benchmark
// tag. The agent runtime (see exploit.go) turns that description into a running
// agent; the per-class knowledge stays here.
type module struct {
	class   core.VulnClass
	prompt  string
	tools   []string
	oracles []core.OracleKind
	tag     string
}

func (m module) Class() core.VulnClass          { return m.class }
func (m module) SystemPrompt() string           { return m.prompt }
func (m module) Skills() []string               { return nil }
func (m module) Tools() []string                { return append([]string(nil), m.tools...) }
func (m module) OracleKinds() []core.OracleKind { return append([]core.OracleKind(nil), m.oracles...) }
func (m module) BenchmarkTag() string           { return m.tag }

var _ core.SpecialistModule = module{}

// Author-written class prompts. These are the one place class knowledge enters
// the model; they are trusted text, never derived from the target. The shared
// exploit preamble (exploit.go) prepends the fencing rule and the
// confirm-with-an-oracle contract, so each prompt here is just the class body.

const injectionPrompt = `You are an injection specialist: SQL, NoSQL, OS command, and LDAP injection.
Probe the given surface for input that reaches a query or command interpreter unsanitised.
Prefer a canary confirmation: exfiltrate one of the per-run secrets listed in your task input, and list
its value in the PoC's expected signals. For a blind sink, mint an out-of-band token with oob_token and
use the callback URL it returns in "where" (do not invent a host); place that URL in a payload the server
will resolve, then confirm the callback with oob_poll. Submit the minimal replayable request sequence with
submit_finding; put the canary value or the OOB token in the PoC's expected signals so the oracle can
confirm it against unforgeable per-run data.`

const xssPrompt = `You are a cross-site scripting specialist: reflected and stored XSS.
Find a sink where input is reflected into an HTML/JS context without encoding, and plant a payload that
embeds, verbatim, the required XSS probe script given in your task input. Confirm it actually executes by
loading the rendered page with xss_check; a response that merely contains your string is not proof.
The victim browser oracle logs the victim in by itself and strips every header from the victim request, so
never rely on a cookie, token or session you supply — supplying one changes nothing. The confirmation
signal is canary_observed, not script_executed: the probe hands the victim's document.cookie to the browser,
and only when that carries the per-visit canary cookie is the injection confirmed. script_executed alone (the
probe was called, but without the canary) proves nothing, since the page's own code can call the probe too.
So embed the probe exactly as given, unmodified, where it runs in the target origin with the victim's
cookies readable. Submit the planting request(s) with submit_finding and set the PoC's victim page to the URL
a victim would load, so the browser oracle can replay the execution.`

const ssrfPrompt = `You are a server-side request forgery specialist.
Find input that controls the destination of a request the server itself makes (URL fetchers, webhooks,
image/PDF loaders, metadata endpoints). Mint an out-of-band token with oob_token and coerce the server into
requesting the callback URL it returns in "where" (use that URL exactly; do not invent a host). Confirm the
callback with oob_poll. Submit the triggering request with submit_finding and put the OOB token in the PoC's
expected signals, so the oracle confirms the server really called out.`

const authzPrompt = `You are a broken-access-control / IDOR specialist.
Look for routes and object identifiers that are served without the authorisation they require. Try reaching
another principal's object or an admin-only route as an unprivileged or anonymous caller. Confirm by reading
the per-run canary object the oracle seeded where you should not be able to. Submit the exact request sequence
with submit_finding and list the canary you expect in the response, so access is confirmed against seeded data,
not against a status code you guessed.`

const sstiPrompt = `You are a server-side template injection specialist.
Find input rendered through a server-side template engine. Inject template syntax and confirm it is evaluated
server-side — an arithmetic marker that only a template engine would compute, or exfiltration of one of the
seeded canaries listed in your task input; for a blind engine mint an out-of-band token with oob_token and use
the callback URL it returns in "where". Submit the request with submit_finding and list the evaluated marker,
canary value or OOB token in the PoC's expected signals so the oracle can confirm real evaluation rather than
reflection.`

// The five v1 specialist modules. Tool lists name the typed tools the runtime
// offers (tools.go); source-reading tools are listed but only wired when the
// context mode grants source access.
var (
	injectionModule = module{
		class:   core.ClassInjection,
		prompt:  injectionPrompt,
		tools:   []string{toolHTTPRequest, toolRunTool, toolReadCode, toolSearchCode, toolOOBToken, toolOOBPoll, toolSubmitFinding},
		oracles: []core.OracleKind{core.OracleCanary, core.OracleOOB, core.OracleReplay},
		tag:     "injection",
	}
	xssModule = module{
		class:   core.ClassXSS,
		prompt:  xssPrompt,
		tools:   []string{toolHTTPRequest, toolReadCode, toolSearchCode, toolXSSCheck, toolSubmitFinding},
		oracles: []core.OracleKind{core.OracleBrowser, core.OracleReplay},
		tag:     "xss",
	}
	ssrfModule = module{
		class:   core.ClassSSRF,
		prompt:  ssrfPrompt,
		tools:   []string{toolHTTPRequest, toolRunTool, toolReadCode, toolSearchCode, toolOOBToken, toolOOBPoll, toolSubmitFinding},
		oracles: []core.OracleKind{core.OracleOOB, core.OracleReplay},
		tag:     "ssrf",
	}
	authzModule = module{
		class:   core.ClassAuthz,
		prompt:  authzPrompt,
		tools:   []string{toolHTTPRequest, toolReadCode, toolSearchCode, toolSubmitFinding},
		oracles: []core.OracleKind{core.OracleCanary, core.OracleReplay},
		tag:     "authz",
	}
	sstiModule = module{
		class:   core.ClassSSTI,
		prompt:  sstiPrompt,
		tools:   []string{toolHTTPRequest, toolReadCode, toolSearchCode, toolOOBToken, toolOOBPoll, toolSubmitFinding},
		oracles: []core.OracleKind{core.OracleCanary, core.OracleOOB, core.OracleReplay},
		tag:     "ssti",
	}
)

// Registry maps a vulnerability class to the specialist module that attacks it.
// The planner only queues classes the registry knows, and the engine resolves
// each queued class to its module here.
type Registry struct {
	byClass map[core.VulnClass]core.SpecialistModule
}

// NewRegistry builds a registry from the given modules. It errors on a duplicate
// class, so two modules can never silently fight over the same class.
func NewRegistry(mods ...core.SpecialistModule) (*Registry, error) {
	r := &Registry{byClass: make(map[core.VulnClass]core.SpecialistModule, len(mods))}
	for _, m := range mods {
		if m == nil {
			return nil, fmt.Errorf("agent: nil specialist module")
		}
		if _, dup := r.byClass[m.Class()]; dup {
			return nil, fmt.Errorf("agent: duplicate specialist module for class %q", m.Class())
		}
		r.byClass[m.Class()] = m
	}
	return r, nil
}

// DefaultRegistry returns the registry of the five v1 web specialist modules:
// injection, XSS, SSRF, authz/IDOR, and SSTI.
func DefaultRegistry() *Registry {
	r, err := NewRegistry(injectionModule, xssModule, ssrfModule, authzModule, sstiModule)
	if err != nil {
		// The default set is fixed and has no duplicate classes; a failure here
		// is a programming error, not a runtime condition.
		panic(err)
	}
	return r
}

// Module returns the module for a class and whether one is registered.
func (r *Registry) Module(c core.VulnClass) (core.SpecialistModule, bool) {
	m, ok := r.byClass[c]
	return m, ok
}

// Classes returns the registered classes in core's stable order, omitting any
// class the registry does not cover.
func (r *Registry) Classes() []core.VulnClass {
	var out []core.VulnClass
	for _, c := range core.VulnClasses() {
		if _, ok := r.byClass[c]; ok {
			out = append(out, c)
		}
	}
	return out
}
