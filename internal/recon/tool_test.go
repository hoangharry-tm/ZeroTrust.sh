package recon

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// TestHelperProcess is not a real test: it lets the test binary stand in for
// an external scanner, so tool handling is tested without any real tool. It
// only acts when invoked with the "zt-helper" sentinel (see helperArgs).
func TestHelperProcess(*testing.T) {
	i := slices.Index(os.Args, "zt-helper")
	if i < 0 || i+2 >= len(os.Args) {
		return
	}
	switch arg := os.Args[i+2]; os.Args[i+1] {
	case "print":
		fmt.Println(arg)
		os.Exit(0)
	case "exit":
		code, _ := strconv.Atoi(arg)
		fmt.Fprintln(os.Stderr, "fake tool failure")
		os.Exit(code)
	case "env":
		fmt.Println(os.Getenv(arg))
		os.Exit(0)
	case "hang":
		time.Sleep(time.Minute) // bounded, so a leaked helper still exits
		os.Exit(0)
	case "hang-tree":
		// Start a grandchild that also hangs, record its PID in the file
		// named by arg, then hang: a timeout must kill both.
		child := exec.CommandContext(context.Background(), os.Args[0], helperArgs("hang", "")...)
		if err := child.Start(); err != nil {
			os.Exit(4)
		}
		if err := os.WriteFile(arg, []byte(strconv.Itoa(child.Process.Pid)), 0o600); err != nil {
			os.Exit(5)
		}
		time.Sleep(time.Minute)
		os.Exit(0)
	}
	os.Exit(3)
}

// helperArgs is argv that makes the test binary behave as a fake tool.
func helperArgs(action, arg string) []string {
	return []string{"-test.run=^TestHelperProcess$", "--", "zt-helper", action, arg}
}

func TestParseSemver(t *testing.T) {
	cases := []struct {
		in   string
		want semver
		ok   bool
	}{
		{"1.22.0\n", semver{1, 22, 0}, true},
		{"ast-grep 0.44.0", semver{0, 44, 0}, true},
		{"osv-scanner version: 2.4.0\nosv-scalibr version: 0.4.5\n", semver{2, 4, 0}, true},
		{"8.30.1", semver{8, 30, 1}, true},
		{"v2.1.0-rc1", semver{2, 1, 0}, true},
		{"no version here", semver{}, false},
		{"", semver{}, false},
	}
	for _, c := range cases {
		got, ok := parseSemver([]byte(c.in))
		if ok != c.ok || got != c.want {
			t.Errorf("parseSemver(%q) = %v, %v; want %v, %v", c.in, got, ok, c.want, c.ok)
		}
	}
}

func TestSemverLess(t *testing.T) {
	cases := []struct {
		a, b semver
		want bool
	}{
		{semver{1, 22, 0}, semver{2, 0, 0}, true},
		{semver{2, 0, 0}, semver{2, 0, 0}, false},
		{semver{2, 1, 0}, semver{2, 0, 9}, false},
		{semver{0, 43, 9}, semver{0, 44, 0}, true},
		{semver{8, 19, 1}, semver{8, 19, 0}, false},
	}
	for _, c := range cases {
		if got := c.a.less(c.b); got != c.want {
			t.Errorf("%v.less(%v) = %v, want %v", c.a, c.b, got, c.want)
		}
	}
}

func TestLocateEnvOverrideMustExist(t *testing.T) {
	tl := tool{name: "zt-fake", envVar: "ZT_TEST_TOOL", min: semver{1, 0, 0}, versionArgs: []string{"--version"}}
	t.Setenv("ZT_TEST_TOOL", "/nonexistent/zt-fake")
	_, err := tl.locate(context.Background())
	if !errors.Is(err, errUnavailable) || !strings.Contains(err.Error(), "ZT_TEST_TOOL") {
		t.Fatalf("locate with missing override: err = %v, want errUnavailable naming ZT_TEST_TOOL", err)
	}
}

func TestLocateNotOnPath(t *testing.T) {
	tl := tool{name: "zt-fake-not-installed", envVar: "ZT_TEST_TOOL", min: semver{2, 0, 0}}
	t.Setenv("ZT_TEST_TOOL", "")
	t.Setenv("PATH", t.TempDir())
	_, err := tl.locate(context.Background())
	if !errors.Is(err, errUnavailable) {
		t.Fatalf("err = %v, want errUnavailable", err)
	}
	for _, want := range []string{"zt-fake-not-installed", "2.0.0", "ZT_TEST_TOOL"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q does not mention %q", err, want)
		}
	}
}

func TestLocateChecksVersion(t *testing.T) {
	t.Setenv("ZT_TEST_TOOL", os.Args[0])
	cases := []struct {
		printed string
		wantErr string // "" means success
	}{
		{"opengrep 1.22.0", "older than the required 2.0.0"},
		{"2.1.0", ""},
		{"unknown build", "cannot parse"},
	}
	for _, c := range cases {
		tl := tool{name: "zt-fake", envVar: "ZT_TEST_TOOL", min: semver{2, 0, 0}, versionArgs: helperArgs("print", c.printed)}
		bin, err := tl.locate(context.Background())
		if c.wantErr == "" {
			if err != nil || bin != os.Args[0] {
				t.Errorf("version %q: locate = %q, %v; want success", c.printed, bin, err)
			}
			continue
		}
		if !errors.Is(err, errUnavailable) || !strings.Contains(err.Error(), c.wantErr) {
			t.Errorf("version %q: err = %v, want errUnavailable containing %q", c.printed, err, c.wantErr)
		}
	}
}

func TestRunToolExitCodes(t *testing.T) {
	ctx := context.Background()
	if _, err := runTool(ctx, "", os.Args[0], []int{0, 1}, helperArgs("exit", "1")...); err != nil {
		t.Errorf("exit 1 with okCodes {0,1}: err = %v, want nil", err)
	}
	_, err := runTool(ctx, "", os.Args[0], []int{0, 1}, helperArgs("exit", "2")...)
	if err == nil || !strings.Contains(err.Error(), "exit status 2") || !strings.Contains(err.Error(), "fake tool failure") {
		t.Errorf("exit 2: err = %v, want exit status 2 with stderr", err)
	}
	out, err := runTool(ctx, "", os.Args[0], []int{0}, helperArgs("print", "hello")...)
	if err != nil || strings.TrimSpace(string(out)) != "hello" {
		t.Errorf("print: out = %q, err = %v", out, err)
	}
}

// TestRunToolKillsHungTool checks a scanner that never exits is killed when
// the context ends, and runTool returns promptly with the context's error.
func TestRunToolKillsHungTool(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := runTool(ctx, "", os.Args[0], []int{0}, helperArgs("hang", "")...)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("err = %v, want context.DeadlineExceeded", err)
	}
	// Well under cmd.WaitDelay (5s): nothing should hold the pipes open.
	if elapsed := time.Since(start); elapsed > 4*time.Second {
		t.Errorf("runTool took %s to return after the deadline", elapsed)
	}
}

// TestLocateRefusesRelativeOverride: a relative ZT_* value would name a
// different file depending on the working directory, so it is refused rather
// than resolved against it (doctor applies the same rule).
func TestLocateRefusesRelativeOverride(t *testing.T) {
	self, err := filepath.Abs(os.Args[0])
	if err != nil {
		t.Fatal(err)
	}
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	rel, err := filepath.Rel(wd, self)
	if err != nil || filepath.IsAbs(rel) {
		t.Skipf("cannot express the test binary relative to %s", wd)
	}
	t.Setenv("ZT_TEST_TOOL", rel)
	tl := tool{name: "zt-fake", envVar: "ZT_TEST_TOOL", min: semver{1, 0, 0}, versionArgs: helperArgs("print", "1.0.0")}
	bin, err := tl.locate(context.Background())
	if !errors.Is(err, errUnavailable) || !strings.Contains(err.Error(), "must be an absolute path") {
		t.Fatalf("locate = %q, %v; want a must-be-absolute refusal", bin, err)
	}

	t.Setenv("ZT_TEST_TOOL", self)
	if bin, err = tl.locate(context.Background()); err != nil || bin != self {
		t.Fatalf("locate with an absolute override = %q, %v", bin, err)
	}
}

func TestRunToolScrubsEnvironment(t *testing.T) {
	t.Setenv("ZT_TEST_SECRET_API_KEY", "must-not-leak")
	out, err := runTool(context.Background(), "", os.Args[0], []int{0}, helperArgs("env", "ZT_TEST_SECRET_API_KEY")...)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(out), "must-not-leak") {
		t.Fatal("scanner subprocess inherited a non-allowlisted environment variable")
	}
	env := toolEnv()
	if !slices.Contains(env, "GIT_CONFIG_KEY_0=core.fsmonitor") || !slices.Contains(env, "GIT_CONFIG_VALUE_0=false") {
		t.Errorf("toolEnv does not neutralise core.fsmonitor: %v", env)
	}
}

func TestCapped(t *testing.T) {
	c := &capped{max: 4}
	_, _ = c.Write([]byte("abc"))
	_, _ = c.Write([]byte("de"))
	if !c.overflow || c.buf.String() != "abcd" {
		t.Errorf("strict cap: overflow=%v buf=%q", c.overflow, c.buf.String())
	}
	tr := &capped{max: 4, truncate: true}
	_, _ = tr.Write([]byte("abcdef"))
	if tr.overflow || tr.buf.String() != "abcd" {
		t.Errorf("truncating cap: overflow=%v buf=%q", tr.overflow, tr.buf.String())
	}
}

func TestTruncate(t *testing.T) {
	if got := truncate("short", 10); got != "short" {
		t.Errorf("truncate short = %q", got)
	}
	if got := truncate("héllo", 2); got != "h..." {
		t.Errorf("truncate on rune boundary = %q, want %q", got, "h...")
	}
}
