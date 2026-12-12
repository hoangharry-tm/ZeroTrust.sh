package pipeline

import (
	"bytes"
	"errors"
	"fmt"
	"io"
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
	path         string // the spec file loaded; "" when the run had none
	entryService string
	entryPort    int
	canaries     []oracle.CanaryPlant
	victim       *oracle.Victim
	// notes are degradations of the oracle set the spec describes; each one
	// makes the oracle stage partial.
	notes []string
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

	var (
		spec   harnessSpec
		loaded string
	)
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
			loaded = path
		}
	}
	ph, err := buildParsedHarness(cfg, spec)
	if err != nil {
		return parsedHarness{}, err
	}
	ph.path = loaded
	return ph, nil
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
		if errors.Is(err, io.EOF) {
			// The decoder reports a file with no YAML document (empty, or only
			// comments) as a bare EOF; say what that means instead.
			return errors.New("the file holds no YAML document; declare at least one of entry, canaries or victim, or delete the file")
		}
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

// buildVictim builds the oracle victim from the spec, wiring its check
// request when one is declared. Without a check, the oracle accepts any login
// that answers 2xx/3xx and sets a cookie, so it cannot tell a working session
// from a login page that sets a tracking cookie; the returned note says so and
// makes the oracle stage partial.
func buildVictim(v victimSpec) (*oracle.Victim, string, error) {
	var seed *oracle.VictimSeed
	if v.Seed != nil {
		seed = &oracle.VictimSeed{Service: v.Seed.Service, Argv: append([]string(nil), v.Seed.Command...)}
	}
	var (
		opts []oracle.VictimOption
		note string
	)
	if v.Check != nil {
		opts = append(opts, oracle.VictimCheck(toHTTPRequest(*v.Check)))
	} else {
		note = "victim login unverified: the harness spec's victim has no check request"
	}
	victim, err := oracle.NewVictim(v.Username, seed, toHTTPRequest(v.Login), opts...)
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
