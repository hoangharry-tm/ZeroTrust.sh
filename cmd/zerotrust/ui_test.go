package main

import (
	"bytes"
	"os"
	"strings"
	"testing"
)

func TestParseUIMode(t *testing.T) {
	for _, s := range []string{"auto", "tui", "plain", "none"} {
		if m, err := parseUIMode(s, true); err != nil || string(m) != s {
			t.Errorf("run: parseUIMode(%q) = %q, %v", s, m, err)
		}
	}
	for _, s := range []string{"", "TUI", "fancy", "html"} {
		if _, err := parseUIMode(s, true); err == nil {
			t.Errorf("run: parseUIMode(%q) must fail", s)
		}
	}
	if _, err := parseUIMode("none", false); err == nil {
		t.Error("view: --ui=none must be rejected")
	}
	if m, err := parseUIMode("plain", false); err != nil || m != uiPlain {
		t.Errorf("view: parseUIMode(plain) = %q, %v", m, err)
	}
}

func TestResolveUIMode(t *testing.T) {
	tty := termEnv{stdinTTY: true, stdoutTTY: true, term: "xterm-256color"}
	cases := []struct {
		name    string
		req     uiMode
		env     termEnv
		want    uiMode
		wantErr bool
	}{
		{"auto on a terminal", uiAuto, tty, uiTUI, false},
		{"auto with an empty TERM is still a terminal", uiAuto, termEnv{stdinTTY: true, stdoutTTY: true}, uiTUI, false},
		{"auto, stdout piped", uiAuto, termEnv{stdinTTY: true, term: "xterm"}, uiPlain, false},
		{"auto, stdin piped", uiAuto, termEnv{stdoutTTY: true, term: "xterm"}, uiPlain, false},
		{"auto, no terminal", uiAuto, termEnv{}, uiPlain, false},
		{"auto, dumb terminal", uiAuto, termEnv{stdinTTY: true, stdoutTTY: true, term: "dumb"}, uiPlain, false},
		{"explicit tui on a terminal", uiTUI, tty, uiTUI, false},
		{"explicit tui without a terminal", uiTUI, termEnv{term: "xterm"}, "", true},
		{"explicit tui on a dumb terminal", uiTUI, termEnv{stdinTTY: true, stdoutTTY: true, term: "dumb"}, "", true},
		{"explicit plain on a terminal", uiPlain, tty, uiPlain, false},
		{"explicit none on a terminal", uiNone, tty, uiNone, false},
		{"explicit none without a terminal", uiNone, termEnv{}, uiNone, false},
	}
	for _, c := range cases {
		got, err := resolveUIMode(c.req, c.env)
		if (err != nil) != c.wantErr || got != c.want {
			t.Errorf("%s: resolveUIMode = %q, %v; want %q (error %v)", c.name, got, err, c.want, c.wantErr)
		}
	}
}

func TestPlainColor(t *testing.T) {
	for _, c := range []struct {
		env  termEnv
		want bool
	}{
		{termEnv{stdoutTTY: true, term: "xterm"}, true},
		{termEnv{stdoutTTY: true, term: "xterm", noColor: true}, false},
		{termEnv{stdoutTTY: false, term: "xterm"}, false},
		{termEnv{stdoutTTY: true, term: "dumb"}, false},
	} {
		if got := c.env.plainColor(); got != c.want {
			t.Errorf("%+v: plainColor = %v, want %v", c.env, got, c.want)
		}
	}
}

func TestDetectTermEnv(t *testing.T) {
	env := map[string]string{"TERM": "xterm", "NO_COLOR": "1"}
	got := detectTermEnv(strings.NewReader(""), &bytes.Buffer{}, func(k string) string { return env[k] })
	if got.stdinTTY || got.stdoutTTY {
		t.Errorf("buffers are not terminals: %+v", got)
	}
	if got.term != "xterm" || !got.noColor {
		t.Errorf("environment not read: %+v", got)
	}
	// NO_COLOR set but empty does not disable colour (no-color.org).
	got = detectTermEnv(nil, nil, func(k string) string { return map[string]string{"NO_COLOR": ""}[k] })
	if got.noColor {
		t.Error("an empty NO_COLOR must not count")
	}
	// A regular file is an *os.File but not a terminal.
	f, err := os.CreateTemp(t.TempDir(), "out")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if isTerminal(f) {
		t.Error("a regular file is not a terminal")
	}
}
