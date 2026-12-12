package main

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// runSweep implements `ztproxy sweep`. The host runs it (via docker exec) in
// the oracle container to replace the victim browser: it SIGKILLs every
// process in the container except PID 1 (the init), the supervisor loop that
// keeps Chrome running, and itself, then the supervisor starts a new Chrome
// on a new profile.
//
// It kills everything rather than Chrome's process group because Chrome runs
// with --no-sandbox as the container's only user: a page that compromised it
// could leave a process outside Chrome's group, and nothing that process can
// write (a PID file, say) may decide what survives. The supervisor is
// therefore found from what the kernel reports, not from a file: it is PID
// 1's oldest child, since the init starts it before anything else exists and
// every other child of PID 1 is an orphan reparented there later (Chrome's
// crash handler, or a process a compromised page left behind). Start times
// break ties by PID, which only grows within one clock tick.
//
// The supervisor is stopped while the sweep runs, so it starts nothing new
// meanwhile, and continued afterwards (see sweeper.run). The sweep exits
// non-zero, naming them, if processes other than those three remain after
// -wait.
func runSweep(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("sweep", flag.ContinueOnError)
	wait := fs.Duration("wait", 5*time.Second, "how long to keep killing until no other process is left")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("sweep: takes no arguments")
	}
	sw := sweeper{root: "/proc", self: os.Getpid(), kill: killPID, stop: stopPID, cont: contPID, wait: *wait, poll: 20 * time.Millisecond}
	sup, n, err := sw.run()
	if err != nil {
		return fmt.Errorf("sweep: %w", err)
	}
	_, err = fmt.Fprintf(stdout, "killed %d processes; kept the init and the supervisor (pid %d)\n", n, sup)
	return err
}

// procStat is what the sweep reads from /proc/<pid>/stat.
type procStat struct {
	pid, ppid int
	state     byte
	start     uint64 // clock ticks after boot
}

// parseStat parses one /proc/<pid>/stat line. The command name (field 2) is
// in parentheses and may itself contain spaces and parentheses (a process
// chooses its own), so the fields after it are counted from the last ')'.
func parseStat(b []byte) (procStat, error) {
	open, end := bytes.IndexByte(b, '('), bytes.LastIndexByte(b, ')')
	if open < 1 || end < open {
		return procStat{}, fmt.Errorf("malformed stat line %q", b)
	}
	pid, err := strconv.Atoi(string(bytes.TrimSpace(b[:open])))
	if err != nil {
		return procStat{}, fmt.Errorf("malformed stat line %q", b)
	}
	// f[0] is field 3 (state), f[1] field 4 (ppid), f[19] field 22
	// (starttime).
	f := strings.Fields(string(b[end+1:]))
	if len(f) < 20 || len(f[0]) != 1 {
		return procStat{}, fmt.Errorf("malformed stat line %q", b)
	}
	ppid, err := strconv.Atoi(f[1])
	if err != nil {
		return procStat{}, fmt.Errorf("malformed stat line %q", b)
	}
	start, err := strconv.ParseUint(f[19], 10, 64)
	if err != nil {
		return procStat{}, fmt.Errorf("malformed stat line %q", b)
	}
	return procStat{pid: pid, ppid: ppid, state: f[0][0], start: start}, nil
}

// listProcs reads every process under root (a /proc). A process that exits
// while it is read is left out.
func listProcs(root string) ([]procStat, error) {
	ents, err := os.ReadDir(root)
	if err != nil {
		return nil, err
	}
	var ps []procStat
	for _, e := range ents {
		if _, err := strconv.Atoi(e.Name()); err != nil {
			continue
		}
		b, err := os.ReadFile(filepath.Join(root, e.Name(), "stat")) //nolint:gosec // G304: a numeric entry under /proc
		if err != nil {
			continue // gone
		}
		p, err := parseStat(b)
		if err != nil {
			return nil, err
		}
		ps = append(ps, p)
	}
	return ps, nil
}

// findSupervisor returns PID 1's oldest child (see runSweep).
func findSupervisor(ps []procStat) (procStat, bool) {
	var sup procStat
	found := false
	for _, p := range ps {
		if p.ppid != 1 {
			continue
		}
		if !found || p.start < sup.start || (p.start == sup.start && p.pid < sup.pid) {
			sup, found = p, true
		}
	}
	return sup, found
}

// procID identifies a process across passes: a PID alone could be reused,
// and its state and parent change (a child is reparented when its parent is
// killed).
type procID struct {
	pid   int
	start uint64
}

func (p procStat) id() procID { return procID{p.pid, p.start} }

type sweeper struct {
	root             string
	self             int
	kill, stop, cont func(pid int) error
	wait, poll       time.Duration
}

// run kills every live process but PID 1, the supervisor and the sweeper
// until none is left, and returns the supervisor's PID and how many
// processes it killed. A process killed in one pass may still be listed in
// the next, and one may have started meanwhile, so it repeats until a pass
// finds nothing to kill. Zombies are already dead and are left to their
// parent (or the init) to reap.
//
// The supervisor is stopped (SIGSTOP) for the duration and continued
// afterwards, whatever the outcome. Left running, it would start a new
// process (rm, sleep, the next Chrome) the moment its child died, each one
// the next pass's target, and the sweep would chase them until -wait ran
// out. Once continued it reaps Chrome, removes the old profile and starts
// the next browser.
func (sw sweeper) run() (supervisor, killed int, err error) {
	ps, err := listProcs(sw.root)
	if err != nil {
		return 0, 0, err
	}
	sup, ok := findSupervisor(ps)
	if !ok {
		return 0, 0, errors.New("found no supervisor: PID 1 has no child")
	}
	if err := sw.stop(sup.pid); err != nil {
		return sup.pid, 0, fmt.Errorf("stop the supervisor (pid %d): %w", sup.pid, err)
	}
	defer func() {
		if cerr := sw.cont(sup.pid); cerr != nil && err == nil {
			err = fmt.Errorf("continue the supervisor (pid %d): %w", sup.pid, cerr)
		}
	}()
	seen := map[procID]bool{}
	deadline := time.Now().Add(sw.wait)
	for {
		var left []int
		supAlive := false
		for _, p := range ps {
			switch {
			case p.id() == sup.id():
				supAlive = true
				continue
			case p.pid == 1 || p.pid == sw.self || p.state == 'Z' || p.state == 'X':
				continue
			}
			left = append(left, p.pid)
			seen[p.id()] = true
			if err := sw.kill(p.pid); err != nil && !errors.Is(err, os.ErrProcessDone) {
				return sup.pid, len(seen), fmt.Errorf("kill %d: %w", p.pid, err)
			}
		}
		if !supAlive {
			return sup.pid, len(seen), fmt.Errorf("the supervisor (pid %d) is gone", sup.pid)
		}
		if len(left) == 0 {
			return sup.pid, len(seen), nil
		}
		if time.Now().After(deadline) {
			return sup.pid, len(seen), fmt.Errorf("processes %v survive after %s", left, sw.wait)
		}
		time.Sleep(sw.poll)
		if ps, err = listProcs(sw.root); err != nil {
			return sup.pid, len(seen), err
		}
	}
}

// signalPID sends sig to pid. If the process exited after it was listed and
// its PID was reused, a SIGKILL reaches a process that started in this
// container after the listing, which the sweep would kill anyway: PID 1, the
// supervisor and the sweeper stay alive throughout, so their PIDs cannot be
// reused.
func signalPID(pid int, sig os.Signal) error {
	p, err := os.FindProcess(pid)
	if err != nil {
		return err
	}
	defer func() { _ = p.Release() }()
	return p.Signal(sig)
}

func killPID(pid int) error { return signalPID(pid, os.Kill) }
