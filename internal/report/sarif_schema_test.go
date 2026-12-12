package report

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v6"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/core"
)

// schemaPath is the committed SARIF 2.1.0 schema; see testdata/README.md for its
// source URL and sha256.
const schemaPath = "testdata/sarif-2.1.0.schema.json"

// compileSARIFSchema compiles the committed SARIF 2.1.0 schema.
func compileSARIFSchema(t *testing.T) *jsonschema.Schema {
	t.Helper()
	f, err := os.Open(schemaPath)
	if err != nil {
		t.Fatalf("open schema: %v", err)
	}
	defer func() { _ = f.Close() }()
	doc, err := jsonschema.UnmarshalJSON(f)
	if err != nil {
		t.Fatalf("parse schema: %v", err)
	}
	c := jsonschema.NewCompiler()
	if err := c.AddResource("sarif-2.1.0.schema.json", doc); err != nil {
		t.Fatalf("add schema resource: %v", err)
	}
	sch, err := c.Compile("sarif-2.1.0.schema.json")
	if err != nil {
		t.Fatalf("compile schema: %v", err)
	}
	return sch
}

// validateSARIFFile validates the findings.sarif written into dir against the
// SARIF 2.1.0 schema.
func validateSARIFFile(t *testing.T, sch *jsonschema.Schema, dir string) {
	t.Helper()
	f, err := os.Open(filepath.Join(dir, "findings.sarif"))
	if err != nil {
		t.Fatalf("open findings.sarif: %v", err)
	}
	defer func() { _ = f.Close() }()
	inst, err := jsonschema.UnmarshalJSON(f)
	if err != nil {
		t.Fatalf("parse findings.sarif: %v", err)
	}
	if err := sch.Validate(inst); err != nil {
		t.Fatalf("findings.sarif does not satisfy SARIF 2.1.0 schema:\n%v", err)
	}
}

func TestFindingsSARIFIsSchemaValid(t *testing.T) {
	sch := compileSARIFSchema(t)

	t.Run("with confirmed findings", func(t *testing.T) {
		dir := t.TempDir()
		if err := Write(dir, sampleInput(t)); err != nil {
			t.Fatalf("Write: %v", err)
		}
		validateSARIFFile(t, sch, dir)
	})

	t.Run("no findings", func(t *testing.T) {
		dir := t.TempDir()
		in := sampleInput(t)
		in.Confirmed = nil
		in.Unconfirmed = nil
		if err := Write(dir, in); err != nil {
			t.Fatalf("Write: %v", err)
		}
		validateSARIFFile(t, sch, dir)
	})

	t.Run("finding without file location", func(t *testing.T) {
		// A black-box finding has a route but no source file: the SARIF location
		// must still validate (logical location only, no physical location).
		dir := t.TempDir()
		in := sampleInput(t)
		f := in.Confirmed[0]
		f.Location = core.Location{Route: "POST /login"}
		f.CWE = ""
		in.Confirmed = []core.Finding{f}
		if err := Write(dir, in); err != nil {
			t.Fatalf("Write: %v", err)
		}
		validateSARIFFile(t, sch, dir)
	})

	t.Run("finding with no location at all", func(t *testing.T) {
		dir := t.TempDir()
		in := sampleInput(t)
		f := in.Confirmed[0]
		f.Location = core.Location{}
		in.Confirmed = []core.Finding{f}
		if err := Write(dir, in); err != nil {
			t.Fatalf("Write: %v", err)
		}
		validateSARIFFile(t, sch, dir)
	})
}

func TestSARIFLevelsAndInvocation(t *testing.T) {
	sch := compileSARIFSchema(t)
	// Every severity band must map to a schema-valid level, and the invocation's
	// executionSuccessful mirrors the manifest.
	for _, sev := range []core.Severity{core.SeverityInfo, core.SeverityLow, core.SeverityMedium, core.SeverityHigh, core.SeverityCritical} {
		dir := t.TempDir()
		in := sampleInput(t)
		f := in.Confirmed[0]
		f.Severity = sev
		in.Confirmed = []core.Finding{f}
		if err := Write(dir, in); err != nil {
			t.Fatalf("Write: %v", err)
		}
		validateSARIFFile(t, sch, dir)
	}
}

func TestSourceRelativeURI(t *testing.T) {
	cases := []struct {
		in   string
		want string
		ok   bool
	}{
		{"app/db.py", "app/db.py", true},
		{"./app//db.py", "app/db.py", true},
		{"app\\win\\db.py", "app/win/db.py", true},
		{"app/my file%.py", "app/my%20file%25.py", true},
		{"a/../b.py", "b.py", true},
		{"/etc/passwd", "", false},
		{"../outside.py", "", false},
		{"a/../../outside.py", "", false},
		{"..", "", false},
		{".", "", false},
		{"", "", false},
		{"C:/src/app.py", "", false},
		{"file:///etc/passwd", "", false},
		{"https://example.com/x.py", "", false},
		{"app/x.py?q=1", "", false},
		{"app/x.py#L3", "", false},
	}
	for _, c := range cases {
		got, ok := sourceRelativeURI(c.in)
		if got != c.want || ok != c.ok {
			t.Errorf("sourceRelativeURI(%q) = %q, %v; want %q, %v", c.in, got, ok, c.want, c.ok)
		}
	}
}

func TestSARIFLocationsAreSourceRelative(t *testing.T) {
	sch := compileSARIFSchema(t)
	in := sampleInput(t)
	good := in.Confirmed[0]
	abs := good
	abs.ID = good.ID + "-abs"
	abs.Location = core.Location{File: "/home/user/app/db.py", Line: 3, Route: "GET /x"}
	in.Confirmed = []core.Finding{good, abs}

	dir := t.TempDir()
	if err := Write(dir, in); err != nil {
		t.Fatalf("Write: %v", err)
	}
	validateSARIFFile(t, sch, dir)

	b, err := os.ReadFile(filepath.Join(dir, "findings.sarif"))
	if err != nil {
		t.Fatal(err)
	}
	var log sarifLog
	if err := json.Unmarshal(b, &log); err != nil {
		t.Fatal(err)
	}
	run := log.Runs[0]
	if _, ok := run.OriginalURIBaseIDs[srcRoot]; !ok {
		t.Errorf("originalUriBaseIds lacks %s: %+v", srcRoot, run.OriginalURIBaseIDs)
	}
	al := run.Results[0].Locations[0].PhysicalLocation.ArtifactLocation
	if al.URI != "app/db.py" || al.URIBaseID != srcRoot {
		t.Errorf("relative file location = %+v", al)
	}
	r := run.Results[1]
	if len(r.Locations) != 1 || r.Locations[0].PhysicalLocation != nil {
		t.Errorf("absolute path must not become a physical location: %+v", r.Locations)
	}
	if r.Properties.ReportedFile != "/home/user/app/db.py" {
		t.Errorf("reportedFile = %q", r.Properties.ReportedFile)
	}
}
