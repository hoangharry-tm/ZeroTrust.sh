package main

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// statLine is a /proc/<pid>/stat line with the given fields and zeros
// elsewhere, as many fields as a real one.
func statLine(pid int, comm string, state byte, ppid int, start uint64) string {
	f := make([]string, 50)
	for i := range f {
		f[i] = "0"
	}
	f[0], f[1], f[2], f[3], f[21] = strconv.Itoa(pid), "("+comm+")", string(state), strconv.Itoa(ppid), strconv.FormatUint(start, 10)
	return strings.Join(f, " ") + "\n"
}

func TestParseStat(t *testing.T) {
	for _, tc := range []struct {
		line string
		want procStat
	}{
		{statLine(7, "sh", 'S', 1, 120), procStat{7, 1, 'S', 120}},
		{statLine(40, "chrome", 'R', 7, 300), procStat{40, 7, 'R', 300}},
		// A process names itself; fields after the name still count from
		// the last ')'.
		{statLine(41, "x) R 1 0 0 (y", 'S', 7, 301), procStat{41, 7, 'S', 301}},
		{statLine(42, "a b", 'Z', 1, 302), procStat{42, 1, 'Z', 302}},
	} {
		got, err := parseStat([]byte(tc.line))
		if err != nil || got != tc.want {
			t.Errorf("parseStat(%q) = %+v, %v; want %+v", tc.line, got, err, tc.want)
		}
	}
	for _, bad := range []string{"", "7 sh S 1", "(sh) S 1", "x (sh) S 1 " + strings.Repeat("0 ", 20), "7 (sh) S 1 0 0", "7 (sh) S x " + strings.Repeat("0 ", 20), "7 (sh) SS 1 " + strings.Repeat("0 ", 20)} {
		if p, err := parseStat([]byte(bad)); err == nil {
			t.Errorf("parseStat(%q) = %+v, want an error", bad, p)
		}
	}
}

func TestFindSupervisor(t *testing.T) {
	init1 := procStat{1, 0, 'S', 100}
	sup := procStat{7, 1, 'S', 110}
	for name, tc := range map[string]struct {
		ps   []procStat
		want procStat
		ok   bool
	}{
		"alone":      {[]procStat{init1, sup, {9, 7, 'S', 150}}, sup, true},
		"no child":   {[]procStat{init1}, procStat{}, false},
		"no init":    {nil, procStat{}, false},
		"orphan":     {[]procStat{init1, {30, 1, 'S', 400}, sup}, sup, true},
		"pid reused": {[]procStat{init1, sup, {3, 1, 'S', 900}}, sup, true}, // lower PID, later start
		"same tick":  {[]procStat{init1, {8, 1, 'S', 110}, sup}, sup, true},
	} {
		got, ok := findSupervisor(tc.ps)
		if got != tc.want || ok != tc.ok {
			t.Errorf("%s: findSupervisor = %+v, %v; want %+v, %v", name, got, ok, tc.want, tc.ok)
		}
	}
}

// fakeProc is a /proc under a temporary directory. Its kill removes a
// process (or, for the PIDs in zombie, leaves it as a zombie) after running
// onKill. PID 7 plays the supervisor: with respawn set it replaces a killed
// child at once unless stopped, and starts the next Chrome when continued.
// events records every signal in order ("stop 7", "kill 9", "cont 7").
type fakeProc struct {
	t                *testing.T
	root             string
	mu               sync.Mutex
	events           []string
	killed           []int
	zombie           map[int]bool
	onKill           func(pid int) error
	respawn          bool
	ignoreStop       bool
	stopErr, contErr error
	stopped          bool
	nextPID          int
}

func newFakeProc(t *testing.T, lines ...string) *fakeProc {
	t.Helper()
	fp := &fakeProc{t: t, root: t.TempDir(), zombie: map[int]bool{}, nextPID: 100}
	for _, l := range lines {
		fp.add(l)
	}
	// Not a process: ignored.
	if err := os.MkdirAll(filepath.Join(fp.root, "self"), 0o755); err != nil {
		t.Fatal(err)
	}
	return fp
}

func (fp *fakeProc) add(line string) {
	pid := strings.Fields(line)[0]
	dir := filepath.Join(fp.root, pid)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		fp.t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "stat"), []byte(line), 0o644); err != nil {
		fp.t.Fatal(err)
	}
}

// spawn starts a new child of the supervisor.
func (fp *fakeProc) spawn() {
	fp.nextPID++
	fp.add(statLine(fp.nextPID, "sleep", 'S', 7, uint64(1000+fp.nextPID)))
}

func (fp *fakeProc) event(name string, pid int) {
	fp.mu.Lock()
	defer fp.mu.Unlock()
	fp.events = append(fp.events, name+" "+strconv.Itoa(pid))
}

func (fp *fakeProc) kill(pid int) error {
	fp.event("kill", pid)
	fp.killed = append(fp.killed, pid)
	if fp.onKill != nil {
		if err := fp.onKill(pid); err != nil {
			return err
		}
	}
	dir := filepath.Join(fp.root, strconv.Itoa(pid))
	b, err := os.ReadFile(filepath.Join(dir, "stat"))
	if err != nil {
		return os.ErrProcessDone
	}
	p, err := parseStat(b)
	if err != nil {
		fp.t.Fatal(err)
	}
	if fp.zombie[pid] {
		fp.add(statLine(p.pid, "zombie", 'Z', p.ppid, p.start))
	} else if err := os.RemoveAll(dir); err != nil {
		return err
	}
	if fp.respawn && p.ppid == 7 && !fp.stopped {
		fp.spawn()
	}
	return nil
}

func (fp *fakeProc) stop(pid int) error {
	fp.event("stop", pid)
	if fp.stopErr != nil {
		return fp.stopErr
	}
	fp.stopped = !fp.ignoreStop
	return nil
}

func (fp *fakeProc) cont(pid int) error {
	fp.event("cont", pid)
	if fp.contErr != nil {
		return fp.contErr
	}
	if _, err := os.Stat(filepath.Join(fp.root, strconv.Itoa(pid))); err != nil {
		return os.ErrProcessDone
	}
	fp.stopped = false
	if fp.respawn {
		fp.spawn() // the next Chrome
	}
	return nil
}

func (fp *fakeProc) sweeper(self int) sweeper {
	return sweeper{root: fp.root, self: self, kill: fp.kill, stop: fp.stop, cont: fp.cont, wait: 200 * time.Millisecond, poll: time.Millisecond}
}

func (fp *fakeProc) alive() []int {
	ps, err := listProcs(fp.root)
	if err != nil {
		fp.t.Fatal(err)
	}
	var pids []int
	for _, p := range ps {
		if p.state != 'Z' {
			pids = append(pids, p.pid)
		}
	}
	slices.Sort(pids)
	return pids
}

// bracketed checks that the supervisor was stopped before anything was
// killed and continued after the last kill.
func (fp *fakeProc) bracketed(t *testing.T) {
	t.Helper()
	if n := len(fp.events); n < 2 || fp.events[0] != "stop 7" || fp.events[n-1] != "cont 7" {
		t.Errorf("signals = %v, want stop 7 first and cont 7 last", fp.events)
	}
}

// container is the oracle container as the sweep finds it: the init, the
// supervisor, a Chrome with a helper, Chrome's crash handler reparented to
// the init, a process a compromised page left in a session of its own
// (also reparented to the init), and the sweep itself.
func container() []string {
	return []string{
		statLine(1, "docker-init", 'S', 0, 100),
		statLine(7, "sh", 'S', 1, 110),
		statLine(9, "chromium-headle", 'S', 7, 150),
		statLine(12, "chromium-headle", 'S', 9, 152),
		statLine(20, "chrome_crashpad", 'S', 1, 151),
		statLine(31, "sh", 'S', 1, 500),
		statLine(40, "ztproxy", 'R', 0, 600),
	}
}

func TestSweep(t *testing.T) {
	t.Run("kills all but the init, the supervisor and itself", func(t *testing.T) {
		fp := newFakeProc(t, container()...)
		fp.zombie[12] = true
		sup, n, err := fp.sweeper(40).run()
		if err != nil || sup != 7 || n != 4 {
			t.Fatalf("run = %d, %d, %v; want supervisor 7, 4 killed", sup, n, err)
		}
		if got, want := fp.alive(), []int{1, 7, 40}; !slices.Equal(got, want) {
			t.Errorf("alive after the sweep = %v, want %v", got, want)
		}
		slices.Sort(fp.killed)
		if want := []int{9, 12, 20, 31}; !slices.Equal(fp.killed, want) {
			t.Errorf("killed = %v, want %v (each once; zombies left alone)", fp.killed, want)
		}
		fp.bracketed(t)
	})

	t.Run("the supervisor starts nothing while stopped", func(t *testing.T) {
		fp := newFakeProc(t, container()...)
		fp.respawn = true
		if _, n, err := fp.sweeper(40).run(); err != nil || n != 4 {
			t.Fatalf("run = %d killed, %v; want 4", n, err)
		}
		fp.bracketed(t)
		// Continued, it started the next Chrome, which the sweep left alone.
		if got, want := fp.alive(), []int{1, 7, 40, 101}; !slices.Equal(got, want) {
			t.Errorf("alive after the sweep = %v, want %v", got, want)
		}
	})

	t.Run("a supervisor that keeps running is chased until -wait", func(t *testing.T) {
		fp := newFakeProc(t, container()...)
		fp.respawn, fp.ignoreStop = true, true
		if _, _, err := fp.sweeper(40).run(); err == nil || !strings.Contains(err.Error(), "survive") {
			t.Errorf("run = %v, want the sweep to give up", err)
		}
		fp.bracketed(t)
	})

	t.Run("a process started during the sweep", func(t *testing.T) {
		fp := newFakeProc(t, container()...)
		forked := false
		fp.onKill = func(pid int) error {
			if pid == 31 && !forked {
				forked = true
				fp.add(statLine(77, "sh", 'S', 31, 700))
			}
			return nil
		}
		if _, n, err := fp.sweeper(40).run(); err != nil || n != 5 {
			t.Fatalf("run = %d killed, %v; want 5", n, err)
		}
		if got := fp.alive(); !slices.Equal(got, []int{1, 7, 40}) {
			t.Errorf("alive = %v", got)
		}
	})

	t.Run("a process that does not die", func(t *testing.T) {
		fp := newFakeProc(t, container()...)
		fp.onKill = func(pid int) error {
			if pid == 31 {
				return os.ErrProcessDone // says it is gone; still listed
			}
			return nil
		}
		_, _, err := fp.sweeper(40).run()
		if err == nil || !strings.Contains(err.Error(), "processes [31] survive") {
			t.Errorf("run = %v, want the survivor named", err)
		}
		fp.bracketed(t)
	})

	t.Run("a kill that is refused", func(t *testing.T) {
		fp := newFakeProc(t, container()...)
		fp.onKill = func(pid int) error {
			if pid == 20 {
				return syscall.EPERM
			}
			return nil
		}
		if _, _, err := fp.sweeper(40).run(); !errors.Is(err, syscall.EPERM) || !strings.Contains(err.Error(), "kill 20") {
			t.Errorf("run = %v, want EPERM for pid 20", err)
		}
		fp.bracketed(t)
	})

	t.Run("the supervisor cannot be stopped", func(t *testing.T) {
		fp := newFakeProc(t, container()...)
		fp.stopErr = syscall.EPERM
		if _, _, err := fp.sweeper(40).run(); !errors.Is(err, syscall.EPERM) || !strings.Contains(err.Error(), "stop the supervisor (pid 7)") {
			t.Errorf("run = %v", err)
		}
		if len(fp.killed) != 0 {
			t.Errorf("killed %v with the supervisor running", fp.killed)
		}
	})

	t.Run("the supervisor cannot be continued", func(t *testing.T) {
		fp := newFakeProc(t, container()...)
		fp.contErr = syscall.EPERM
		if _, _, err := fp.sweeper(40).run(); !errors.Is(err, syscall.EPERM) || !strings.Contains(err.Error(), "continue the supervisor (pid 7)") {
			t.Errorf("run = %v", err)
		}
	})

	t.Run("the supervisor dies", func(t *testing.T) {
		fp := newFakeProc(t, container()...)
		fp.onKill = func(int) error { return os.RemoveAll(filepath.Join(fp.root, "7")) }
		if _, _, err := fp.sweeper(40).run(); err == nil || !strings.Contains(err.Error(), "supervisor (pid 7) is gone") {
			t.Errorf("run = %v", err)
		}
	})

	t.Run("no supervisor", func(t *testing.T) {
		fp := newFakeProc(t, statLine(1, "docker-init", 'S', 0, 100), statLine(40, "ztproxy", 'R', 0, 600))
		if _, _, err := fp.sweeper(40).run(); err == nil || !strings.Contains(err.Error(), "no supervisor") {
			t.Errorf("run = %v", err)
		}
		if len(fp.events) != 0 {
			t.Errorf("signals %v without a supervisor to keep", fp.events)
		}
	})

	t.Run("nothing to kill", func(t *testing.T) {
		fp := newFakeProc(t, statLine(1, "docker-init", 'S', 0, 100), statLine(7, "sh", 'S', 1, 110), statLine(40, "ztproxy", 'R', 0, 600))
		if sup, n, err := fp.sweeper(40).run(); err != nil || sup != 7 || n != 0 {
			t.Errorf("run = %d, %d, %v", sup, n, err)
		}
		fp.bracketed(t)
	})

	t.Run("unreadable proc", func(t *testing.T) {
		sw := sweeper{root: filepath.Join(t.TempDir(), "missing"), kill: func(int) error { return nil }}
		if _, _, err := sw.run(); err == nil {
			t.Error("run with no /proc succeeded")
		}
	})
}

// TestSweepCommand checks argument handling only: a real sweep signals real
// processes, so tests never run one outside a container.
func TestSweepCommand(t *testing.T) {
	var out strings.Builder
	if err := run([]string{"sweep", "extra"}, nil, &out); err == nil {
		t.Error("sweep with an argument succeeded")
	}
	if err := run([]string{"sweep", "-wait"}, nil, &out); err == nil {
		t.Error("sweep with a bad flag succeeded")
	}
}
