//go:build integration

package pipeline

import (
	"context"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/santhosh-tekuri/jsonschema/v6"
	"google.golang.org/adk/v2/model"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/agent"
	"github.com/hoangharry-tm/ZeroTrust.sh/internal/core"
	"github.com/hoangharry-tm/ZeroTrust.sh/internal/itest"
)

// dockerOrSkip skips the test when no Docker daemon is reachable, or fails it
// when ZT_REQUIRE_INTEGRATION is set.
func dockerOrSkip(t *testing.T) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if out, err := exec.CommandContext(ctx, "docker", "version", "--format", "{{.Server.Version}}").CombinedOutput(); err != nil {
		itest.SkipOrFail(t, "docker daemon unreachable: %v: %s", err, out)
	}
}

// copyTree copies the directory at src into a fresh temp dir and returns it.
func copyTree(t *testing.T, src string) string {
	t.Helper()
	dst := filepath.Join(t.TempDir(), filepath.Base(src))
	err := filepath.WalkDir(src, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(src, path)
		out := filepath.Join(dst, rel)
		if d.IsDir() {
			return os.MkdirAll(out, 0o755)
		}
		b, rerr := os.ReadFile(path)
		if rerr != nil {
			return rerr
		}
		return os.WriteFile(out, b, 0o644)
	})
	if err != nil {
		t.Fatal(err)
	}
	return dst
}

// containersFor returns the names of any containers (running or not) in the
// given compose project.
func containersFor(t *testing.T, project string) []string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "docker", "ps", "-a", "--filter", "name="+project, "--format", "{{.Names}}").CombinedOutput()
	if err != nil {
		t.Fatalf("docker ps: %v: %s", err, out)
	}
	var names []string
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		if s := strings.TrimSpace(line); s != "" {
			names = append(names, s)
		}
	}
	return names
}

// TestIntegrationPipelineBlackboxNoFindings runs the full pipeline against the
// sandbox integration fixture with a model that probes the target once and
// submits no finding, in black-box mode. It proves the stage statuses, that
// runs/<id>/ is written and the SARIF validates, and that the sandbox is fully
// torn down.
func TestIntegrationPipelineBlackboxNoFindings(t *testing.T) {
	dockerOrSkip(t)

	runID := fmt.Sprintf("pipe-it-%d", time.Now().UnixNano()%1_000_000)
	project := "run-" + runID
	src := copyTree(t, filepath.Join("..", "sandbox", "testdata", "integration"))
	outRoot := t.TempDir()

	// Belt-and-braces: force-remove anything left in our project if the
	// pipeline's own teardown somehow failed. Only our own containers.
	t.Cleanup(func() {
		if names := containersFor(t, project); len(names) > 0 {
			ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
			defer cancel()
			args := append([]string{"rm", "-f"}, names...)
			_ = exec.CommandContext(ctx, "docker", args...).Run()
		}
	})

	// A black-box attack that probes the target but finds nothing: the planner
	// queues one injection probe, and the injection specialist sends a single
	// real GET through the proxy, reads the answer, and submits no finding. The
	// probe matters: an attack phase that sends the target no traffic at all is
	// downgraded to partial (fail loud), so a model that only ends would not
	// represent a complete clean attack.
	fake := agent.NewScriptedModel("probe-nothing", func(req *model.LLMRequest) agent.FakeStep {
		text := agent.RequestText(req)
		switch {
		case strings.Contains(text, "You are the planner"):
			if agent.HasToolResult(req, "submit_plan") {
				return agent.FakeStep{Text: "planned", PromptTokens: 10, OutputTokens: 5}
			}
			items := []any{map[string]any{"class": "injection", "method": "GET", "path": "/", "rationale": "probe the index"}}
			return agent.FakeStep{
				Calls:        []agent.FakeCall{{Name: "submit_plan", Args: map[string]any{"items": items}}},
				PromptTokens: 10, OutputTokens: 5,
			}
		case strings.Contains(text, "for injection vulnerabilities"):
			if !agent.HasToolResult(req, "http_request") {
				return agent.FakeStep{
					Calls:        []agent.FakeCall{{Name: "http_request", Args: map[string]any{"method": "GET", "url": "/"}}},
					PromptTokens: 10, OutputTokens: 5,
				}
			}
			return agent.FakeStep{Text: "no vulnerabilities found", PromptTokens: 10, OutputTokens: 5}
		default:
			return agent.FakeStep{Text: "no vulnerabilities found", PromptTokens: 10, OutputTokens: 5}
		}
	})

	cfg := Config{
		Target:        core.Target{SourceDir: src},
		ContextMode:   core.ContextBlackbox,
		Provider:      "ollama",
		Model:         "noop",
		LLM:           fake,
		RunID:         runID,
		OutputRoot:    outRoot,
		BootTimeout:   30 * time.Minute,
		AttackTimeout: 5 * time.Minute,
		Logger:        slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo})),
	}

	ctx := context.Background()
	res, err := Run(ctx, cfg)
	if err != nil {
		t.Fatalf("pipeline.Run: %v", err)
	}

	// Stage statuses: everything complete except oracle (no canaries -> partial).
	wantStatus := map[core.Stage]core.StageStatus{
		core.StageSandbox:  core.StatusComplete,
		core.StageRecon:    core.StatusComplete,
		core.StageOracle:   core.StatusPartial,
		core.StageAttack:   core.StatusComplete,
		core.StageConfirm:  core.StatusComplete,
		core.StageTeardown: core.StatusComplete,
		core.StageReport:   core.StatusComplete,
	}
	for _, st := range res.Manifest.Stages {
		want, ok := wantStatus[st.Stage]
		if !ok {
			t.Errorf("unexpected stage %s in manifest", st.Stage)
			continue
		}
		if st.Status != want {
			t.Errorf("stage %s = %s, want %s (%s)", st.Stage, st.Status, want, st.Detail)
		}
	}
	if res.Overall != core.StatusPartial {
		t.Errorf("overall = %s, want partial (oracle stage partial with no canaries)", res.Overall)
	}
	if len(res.Confirmed) != 0 {
		t.Errorf("confirmed = %d, want 0 (the model found nothing)", len(res.Confirmed))
	}

	// runs/<id>/ exists with the expected files, and the SARIF validates.
	for _, name := range []string{"run.json", "findings.sarif", "report.md", "proxy.jsonl"} {
		if _, serr := os.Stat(filepath.Join(res.Dir, name)); serr != nil {
			t.Errorf("expected %s in run dir: %v", name, serr)
		}
	}
	validateSARIF(t, filepath.Join(res.Dir, "findings.sarif"))

	// Nothing left running (or stopped) from our project.
	if names := containersFor(t, project); len(names) != 0 {
		t.Errorf("containers left behind after teardown: %v", names)
	}
}

// validateSARIF validates a findings.sarif file against the committed SARIF
// 2.1.0 schema (shared with the report package's own tests).
func validateSARIF(t *testing.T, path string) {
	t.Helper()
	schemaFile := filepath.Join("..", "report", "testdata", "sarif-2.1.0.schema.json")
	sf, err := os.Open(schemaFile)
	if err != nil {
		t.Fatalf("open schema: %v", err)
	}
	defer func() { _ = sf.Close() }()
	doc, err := jsonschema.UnmarshalJSON(sf)
	if err != nil {
		t.Fatalf("parse schema: %v", err)
	}
	c := jsonschema.NewCompiler()
	if err := c.AddResource("sarif.json", doc); err != nil {
		t.Fatalf("add schema: %v", err)
	}
	sch, err := c.Compile("sarif.json")
	if err != nil {
		t.Fatalf("compile schema: %v", err)
	}
	inf, err := os.Open(path)
	if err != nil {
		t.Fatalf("open sarif: %v", err)
	}
	defer func() { _ = inf.Close() }()
	inst, err := jsonschema.UnmarshalJSON(inf)
	if err != nil {
		t.Fatalf("parse sarif: %v", err)
	}
	if err := sch.Validate(inst); err != nil {
		t.Fatalf("findings.sarif not schema-valid:\n%v", err)
	}
}
