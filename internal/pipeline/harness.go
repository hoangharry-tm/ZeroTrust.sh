package pipeline

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	yaml "go.yaml.in/yaml/v4"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/core"
	"github.com/hoangharry-tm/ZeroTrust.sh/internal/oracle"
)

// harnessSpecFile is the default harness-spec filename at the target's source
// root.
const harnessSpecFile = "zerotrust.yaml"

// harnessSpec is the on-disk zerotrust.yaml shape. Parsing is strict: an
// unknown key is an error, so a typo (or a field from a newer version) fails
// the run loudly rather than being silently ignored. No secrets live here —
// tokens and the victim password are minted per run.
type harnessSpec struct {
	Entry    entrySpec    `yaml:"entry"`
	Canaries []canarySpec `yaml:"canaries"`
	Victim   *victimSpec  `yaml:"victim"`
}

type entrySpec struct {
	Service string `yaml:"service"`
	Port    int    `yaml:"port"`
}

type canarySpec struct {
	Service string   `yaml:"service"`
	File    string   `yaml:"file"`
	Command []string `yaml:"command"`
	Where   string   `yaml:"where"`
}

type victimSpec struct {
	Username string       `yaml:"username"`
	Seed     *seedSpec    `yaml:"seed"`
	Login    requestSpec  `yaml:"login"`
	Check    *requestSpec `yaml:"check"`
}

type seedSpec struct {
	Service string   `yaml:"service"`
	Command []string `yaml:"command"`
}

type requestSpec struct {
	Method  string            `yaml:"method"`
	Path    string            `yaml:"path"`
	Headers map[string]string `yaml:"headers"`
	Body    string            `yaml:"body"`
}

// parsedHarness is the harness spec turned into the oracle objects the runtime
// wires, plus the resolved entrypoint.
type parsedHarness struct {
	entryService string
	entryPort    int
	canaries     []oracle.CanaryPlant
	victim       *oracle.Victim
	notes        []string // degradations surfaced to the oracle stage / report
}

// loadHarnessSpec resolves and parses the harness spec, applies the flag entry
// overrides, and builds the canary plants and victim. A missing default file
// is fine (no canaries, anonymous victim); an explicitly named file that is
// missing or malformed is an error.
func loadHarnessSpec(cfg Config) (parsedHarness, error) {
	path, explicit, err := harnessSpecPath(cfg)
	if err != nil {
		return parsedHarness{}, err
	}

	var spec harnessSpec
	if path != "" {
		raw, rerr := os.ReadFile(path) //nolint:gosec // G304: path is the operator's harness spec (flag or <source>/zerotrust.yaml), not attacker input
		if rerr != nil {
			if explicit || !os.IsNotExist(rerr) {
				return parsedHarness{}, fmt.Errorf("pipeline: read harness spec %q: %w", path, rerr)
			}
		} else {
			if perr := parseHarnessSpec(raw, &spec); perr != nil {
				return parsedHarness{}, fmt.Errorf("pipeline: parse harness spec %q: %w", path, perr)
			}
		}
	}
	return buildParsedHarness(cfg, spec)
}

// harnessSpecPath returns the spec path to use, whether it was explicitly named
// (so a missing file is an error), or "" when there is no spec to look for.
func harnessSpecPath(cfg Config) (path string, explicit bool, err error) {
	if strings.TrimSpace(cfg.HarnessSpecPath) != "" {
		return cfg.HarnessSpecPath, true, nil
	}
	src, err := filepath.Abs(cfg.Target.SourceDir)
	if err != nil {
		return "", false, fmt.Errorf("pipeline: resolve source dir: %w", err)
	}
	return filepath.Join(src, harnessSpecFile), false, nil
}

// parseHarnessSpec decodes raw YAML into spec with unknown-key rejection.
func parseHarnessSpec(raw []byte, spec *harnessSpec) error {
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	if err := dec.Decode(spec); err != nil {
		return err
	}
	return nil
}

// buildParsedHarness turns a parsed spec into oracle objects and resolves the
// entrypoint, flag overrides winning over the spec.
func buildParsedHarness(cfg Config, spec harnessSpec) (parsedHarness, error) {
	ph := parsedHarness{
		entryService: firstNonEmpty(cfg.EntryService, spec.Entry.Service),
		entryPort:    firstNonZero(cfg.EntryPort, spec.Entry.Port),
	}

	plants, err := buildCanaryPlants(spec.Canaries)
	if err != nil {
		return parsedHarness{}, err
	}
	ph.canaries = plants

	if spec.Victim != nil {
		v, note, verr := buildVictim(*spec.Victim)
		if verr != nil {
			return parsedHarness{}, verr
		}
		ph.victim = v
		if note != "" {
			ph.notes = append(ph.notes, note)
		}
	}
	return ph, nil
}

// buildCanaryPlants turns the canary specs into oracle plants. Each needs a
// service and exactly one of file or command.
func buildCanaryPlants(specs []canarySpec) ([]oracle.CanaryPlant, error) {
	var plants []oracle.CanaryPlant
	for i, c := range specs {
		if strings.TrimSpace(c.Service) == "" {
			return nil, fmt.Errorf("canary[%d]: service is required", i)
		}
		hasFile := strings.TrimSpace(c.File) != ""
		hasCmd := len(c.Command) > 0
		switch {
		case hasFile && hasCmd:
			return nil, fmt.Errorf("canary[%d]: set exactly one of file or command, not both", i)
		case hasFile:
			plants = append(plants, oracle.FileCanary(c.Service, c.File))
		case hasCmd:
			cmd := append([]string(nil), c.Command...)
			where := c.Where
			if strings.TrimSpace(where) == "" {
				where = fmt.Sprintf("command %v in service %q", cmd, c.Service)
			}
			plants = append(plants, oracle.CommandCanary(where, c.Service, func(token string) core.ExecRequest {
				return core.ExecRequest{Argv: cmd, Stdin: []byte(token)}
			}))
		default:
			return nil, fmt.Errorf("canary[%d]: set one of file or command", i)
		}
	}
	return plants, nil
}

// buildVictim builds the oracle victim from the spec. It returns a note when a
// field cannot be wired against the current oracle API.
func buildVictim(v victimSpec) (*oracle.Victim, string, error) {
	var seed *oracle.VictimSeed
	if v.Seed != nil {
		seed = &oracle.VictimSeed{Service: v.Seed.Service, Argv: append([]string(nil), v.Seed.Command...)}
	}
	login := toHTTPRequest(v.Login)

	// victim.check wiring: E2 is adding oracle.VictimCheck(req) VictimOption as a
	// variadic option to NewVictim. It is NOT in this base's NewVictim signature
	// yet, so a configured check cannot be wired here. When the option lands,
	// replace this block with:
	//
	//	opts := []oracle.VictimOption{}
	//	if v.Check != nil { opts = append(opts, oracle.VictimCheck(toHTTPRequest(*v.Check))) }
	//	victim, err := oracle.NewVictim(v.Username, seed, login, opts...)
	//
	// TODO(E2 VictimCheck): wire victim.check once NewVictim accepts VictimOption.
	var note string
	if v.Check != nil {
		note = "victim.check is declared but not yet wired (oracle.VictimCheck not in this base); the check request is ignored"
	}

	victim, err := oracle.NewVictim(v.Username, seed, login)
	if err != nil {
		return nil, "", fmt.Errorf("pipeline: victim: %w", err)
	}
	return victim, note, nil
}

// toHTTPRequest converts a request spec into a core.HTTPRequest. An empty
// method defaults to GET; the path becomes the URL (resolved against the base
// URL by the oracle layer).
func toHTTPRequest(r requestSpec) core.HTTPRequest {
	method := strings.TrimSpace(r.Method)
	if method == "" {
		method = "GET"
	}
	var headers map[string][]string
	if len(r.Headers) > 0 {
		headers = make(map[string][]string, len(r.Headers))
		for k, v := range r.Headers {
			headers[k] = []string{v}
		}
	}
	req := core.HTTPRequest{Method: method, URL: r.Path, Headers: headers}
	if r.Body != "" {
		req.Body = []byte(r.Body)
	}
	return req
}

func firstNonEmpty(a, b string) string {
	if strings.TrimSpace(a) != "" {
		return a
	}
	return b
}

func firstNonZero(a, b int) int {
	if a != 0 {
		return a
	}
	return b
}
