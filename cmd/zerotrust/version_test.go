package main

import (
	"bytes"
	"regexp"
	"runtime/debug"
	"strings"
	"testing"
)

func TestFormatVersion(t *testing.T) {
	full := &debug.BuildInfo{
		Main: debug.Module{Version: "v0.1.0"},
		Settings: []debug.BuildSetting{
			{Key: "vcs.revision", Value: "0123456789abcdef0123456789abcdef01234567"},
			{Key: "vcs.time", Value: "2026-12-15T10:00:00Z"},
		},
	}
	cases := []struct {
		name            string
		ver, rev, built string
		info            *debug.BuildInfo
		want            string
	}{
		{"ldflags win over build info", "0.1.0", "abcdef1234567", "2026-01-02T03:04:05Z", full,
			"zerotrust 0.1.0 (commit abcdef1, built 2026-01-02T03:04:05Z)"},
		{"fallback to build info", "", "", "", full,
			"zerotrust v0.1.0 (commit 0123456, built 2026-12-15T10:00:00Z)"},
		{"devel build from a checkout", "", "", "",
			&debug.BuildInfo{Main: debug.Module{Version: "(devel)"}}, "zerotrust dev"},
		{"devel build with vcs stamps", "", "", "",
			&debug.BuildInfo{
				Main:     debug.Module{Version: "(devel)"},
				Settings: []debug.BuildSetting{{Key: "vcs.revision", Value: "abc"}},
			}, "zerotrust dev (commit abc)"},
		{"no build info at all", "", "", "", nil, "zerotrust dev"},
		{"ldflags version only", "0.2.0", "", "", nil, "zerotrust 0.2.0"},
	}
	for _, c := range cases {
		if got := formatVersion(c.ver, c.rev, c.built, c.info); got != c.want {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
}

// A test binary has build info but no ldflags, so this exercises the fallback
// path end to end through cobra.
func TestVersionFlagPrintsOneLine(t *testing.T) {
	root := newRootCmd()
	var out bytes.Buffer
	root.SetOut(&out)
	root.SetErr(&out)
	root.SetArgs([]string{"--version"})
	if err := root.Execute(); err != nil {
		t.Fatalf("--version: %v", err)
	}
	got := out.String()
	if !regexp.MustCompile(`^zerotrust \S+( \([^)]*\))?\n$`).MatchString(got) {
		t.Errorf("--version output is not one plain line: %q", got)
	}
	if strings.Contains(got, "/") {
		t.Errorf("--version output looks like it holds a path: %q", got)
	}
}

func TestRootHelpStatesAuthorisedUse(t *testing.T) {
	root := newRootCmd()
	var out bytes.Buffer
	root.SetOut(&out)
	root.SetArgs([]string{"--help"})
	if err := root.Execute(); err != nil {
		t.Fatalf("--help: %v", err)
	}
	const want = "ZeroTrust.sh is an offensive security tool. Run it only against software you own or have explicit written permission to test. It builds and runs the target's code on your machine inside a container sandbox; the sandbox is container-level isolation, not a virtual machine. You are responsible for complying with the law and any agreements that apply to the software you test."
	if got := strings.Join(strings.Fields(out.String()), " "); !strings.Contains(got, want) {
		t.Errorf("root help lacks the authorised-use paragraph:\n%s", out.String())
	}
}
