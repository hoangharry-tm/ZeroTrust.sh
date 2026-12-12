package main

import (
	"bytes"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

// echoUpper accepts one connection, reads until the client half-closes, and
// answers with the upper-cased input, then closes. It proves both directions
// of the relay and the half-close.
func echoUpper(t *testing.T) (addr string, got <-chan string) {
	t.Helper()
	ln, err := listen(t)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	ch := make(chan string, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = c.Close() }()
		b, _ := io.ReadAll(c) // returns only once the relay half-closes
		ch <- string(b)
		_, _ = c.Write([]byte(strings.ToUpper(string(b))))
	}()
	return ln.Addr().String(), ch
}

func TestPipeRelaysBothWaysAndHalfCloses(t *testing.T) {
	addr, got := echoUpper(t)
	var stdout bytes.Buffer
	if err := run([]string{"pipe", "-announce", addr}, strings.NewReader("get /json/version"), &stdout); err != nil {
		t.Fatal(err)
	}
	if s := <-got; s != "get /json/version" {
		t.Errorf("server read %q", s)
	}
	if stdout.String() != pipeReady+"GET /JSON/VERSION" {
		t.Errorf("stdout = %q, want the ready line then the reply", stdout.String())
	}
}

func TestPipeWithoutAnnounceIsTransparent(t *testing.T) {
	addr, _ := echoUpper(t)
	var stdout bytes.Buffer
	if err := run([]string{"pipe", addr}, strings.NewReader("abc"), &stdout); err != nil {
		t.Fatal(err)
	}
	if stdout.String() != "ABC" {
		t.Errorf("stdout = %q", stdout.String())
	}
}

// TestPipeLingerBoundsAStuckRemote: a remote that never closes cannot keep the
// relay (and its docker exec session) alive once stdin has ended.
func TestPipeLingerBoundsAStuckRemote(t *testing.T) {
	ln, err := listen(t)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	held := make(chan net.Conn, 1)
	go func() {
		c, err := ln.Accept()
		if err == nil {
			_, _ = c.Write([]byte("partial"))
			held <- c // never closed by the server side
		}
	}()
	start := time.Now()
	var stdout bytes.Buffer
	if err := run([]string{"pipe", "-linger", "200ms", ln.Addr().String()}, strings.NewReader(""), &stdout); err != nil {
		t.Fatal(err)
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("relay took %s with a 200ms linger", d)
	}
	if stdout.String() != "partial" {
		t.Errorf("stdout = %q", stdout.String())
	}
	_ = (<-held).Close()
}

func TestPipeDialFailure(t *testing.T) {
	closed, _ := listen(t)
	addr := closed.Addr().String()
	_ = closed.Close()
	var stdout bytes.Buffer
	err := run([]string{"pipe", "-announce", addr}, strings.NewReader(""), &stdout)
	if err == nil || !strings.Contains(err.Error(), "refused") {
		t.Fatalf("err = %v, want a refused dial", err)
	}
	if stdout.Len() != 0 {
		t.Errorf("a failed dial must not announce readiness: %q", stdout.String())
	}
	for _, args := range [][]string{{"pipe"}, {"pipe", "a:1", "b:2"}} {
		if err := run(args, nil, io.Discard); err == nil {
			t.Errorf("%v: want a usage error", args)
		}
	}
}
