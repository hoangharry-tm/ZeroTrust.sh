package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"time"
)

// pipeReady is written to stdout by `pipe -announce` once the TCP connection
// is up, before any relayed byte. The host reads it to tell "connected" from
// "the dial failed" without waiting for the process to exit.
const pipeReady = "ztpipe-ready\n"

// runPipe relays stdin to one TCP address and that address back to stdout. The
// host runs it through docker exec to reach a port that listens only on a
// container's own loopback (the victim browser's DevTools endpoint).
//
// When stdin ends, the write side of the TCP connection is half-closed so the
// remote sees EOF, and the relay waits at most -linger for the remote to finish
// sending. The process exits when the remote closes, when stdout breaks, or
// when the linger time runs out.
func runPipe(args []string, stdin io.Reader, stdout io.Writer) error {
	fs := flag.NewFlagSet("pipe", flag.ContinueOnError)
	timeout := fs.Duration("timeout", 5*time.Second, "dial timeout")
	announce := fs.Bool("announce", false, "write a ready line to stdout once connected")
	linger := fs.Duration("linger", 30*time.Second, "after stdin closes, how long to wait for the remote to finish")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return fmt.Errorf("pipe: want exactly one host:port argument")
	}
	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()
	var d net.Dialer
	conn, err := d.DialContext(ctx, "tcp", fs.Arg(0))
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	if *announce {
		if _, err := io.WriteString(stdout, pipeReady); err != nil {
			return err
		}
	}

	go func() {
		_, _ = io.Copy(conn, stdin)
		if cw, ok := conn.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
		_ = conn.SetReadDeadline(time.Now().Add(*linger))
	}()
	_, err = io.Copy(stdout, conn)
	if errors.Is(err, os.ErrDeadlineExceeded) {
		// The remote kept the connection open past the linger time after
		// stdin closed; nobody is left to read what it would send.
		return nil
	}
	return err
}
