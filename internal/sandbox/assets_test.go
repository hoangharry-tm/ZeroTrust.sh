package sandbox

import (
	"bufio"
	"bytes"
	"io/fs"
	"os"
	"path"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// TestEveryProxySourceIsEmbedded: the image build compiles only what is
// embedded, so a ztproxy source file missing from the go:embed list would
// build here and fail (or silently lack a subcommand) inside the image.
func TestEveryProxySourceIsEmbedded(t *testing.T) {
	ents, err := os.ReadDir("ztproxy")
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range ents {
		name := e.Name()
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		if _, err := fs.Stat(buildFiles, path.Join("ztproxy", name)); err != nil {
			t.Errorf("ztproxy/%s is not in the embedded build context", name)
		}
	}
}

// TestPipeReadyLineMatchesHelper pins the host's copy of the pipe's ready
// line to the helper's (the helper is built outside this module and cannot
// be imported).
func TestPipeReadyLineMatchesHelper(t *testing.T) {
	src, err := buildFiles.ReadFile("ztproxy/pipe.go")
	if err != nil {
		t.Fatal(err)
	}
	if want := "const pipeReady = " + strconv.Quote(pipeReadyLine); !bytes.Contains(src, []byte(want)) {
		t.Errorf("ztproxy/pipe.go does not declare %s", want)
	}
}

// TestOOBLineBoundMatchesHelper pins the host's copy of the sink's line
// overhead, which the host uses to reject a record line longer than the sink
// can write.
func TestOOBLineBoundMatchesHelper(t *testing.T) {
	src, err := buildFiles.ReadFile("ztproxy/oob.go")
	if err != nil {
		t.Fatal(err)
	}
	if want := "oobLineOverhead = " + strconv.Itoa(oobLineOverhead); !bytes.Contains(src, []byte(want)) {
		t.Errorf("ztproxy/oob.go does not declare %s", want)
	}
	if want := "func oobMaxLine(maxField int) int { return 4*maxField + oobLineOverhead }"; !bytes.Contains(src, []byte(want)) {
		t.Errorf("ztproxy/oob.go no longer declares %s", want)
	}
}

// proxyVarNames are BuildKit's predefined proxy build args (the test below
// compares names case-insensitively, so the lowercase forms count too). The
// docker CLI passes the operator's proxy configuration in through them, and
// every RUN step sees those values without any declaration; that is
// accepted, since builds keep network access. Undeclared, BuildKit leaves
// them out of the image history. What the test guards is that no harness
// Dockerfile declares one: an ARG would record the operator's value
// (credentials included) in the image history, and an ENV would bake a value
// into the image config and so into every container started from it.
var proxyVarNames = []string{"HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "ALL_PROXY", "FTP_PROXY"}

// dockerfileVars returns the names each ARG and ENV instruction declares,
// with line continuations joined. It is deliberately loose: every
// whitespace-separated word of the instruction counts as a name (up to any
// '='), which over-reports for `ENV KEY value` but never misses a key.
func dockerfileVars(src []byte) []string {
	var names []string
	var logical strings.Builder
	flush := func() {
		fields := strings.Fields(logical.String())
		logical.Reset()
		if len(fields) == 0 {
			return
		}
		switch strings.ToUpper(fields[0]) {
		case "ARG", "ENV":
			for _, f := range fields[1:] {
				name, _, _ := strings.Cut(f, "=")
				names = append(names, strings.Trim(name, `"'`))
			}
		}
	}
	sc := bufio.NewScanner(bytes.NewReader(src))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if strings.HasPrefix(line, "#") && logical.Len() == 0 {
			continue
		}
		if cont, ok := strings.CutSuffix(line, `\`); ok {
			logical.WriteString(cont + " ")
			continue
		}
		logical.WriteString(line)
		flush()
	}
	flush()
	return names
}

func TestDockerfileVars(t *testing.T) {
	src := []byte("# ARG HTTP_PROXY in a comment\nFROM x\nARG a=1\narg B\nENV C=1 \\\n    d=2\nENV E value\nRUN echo ARG F\n")
	if got, want := dockerfileVars(src), []string{"a", "B", "C", "d", "E", "value"}; !slices.Equal(got, want) {
		t.Errorf("dockerfileVars = %v, want %v", got, want)
	}
}

// TestEmbeddedDockerfilesDeclareNoProxyVars: no harness Dockerfile declares
// a proxy variable as ARG or ENV (see proxyVarNames).
func TestEmbeddedDockerfilesDeclareNoProxyVars(t *testing.T) {
	seen := 0
	err := fs.WalkDir(buildFiles, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || path.Base(p) != "Dockerfile" {
			return err
		}
		seen++
		src, err := buildFiles.ReadFile(p)
		if err != nil {
			return err
		}
		for _, name := range dockerfileVars(src) {
			if slices.ContainsFunc(proxyVarNames, func(v string) bool { return strings.EqualFold(v, name) }) {
				t.Errorf("%s declares %s as ARG or ENV", p, name)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if seen != 2 {
		t.Errorf("checked %d embedded Dockerfiles, want the proxy and toolbox ones", seen)
	}
}
