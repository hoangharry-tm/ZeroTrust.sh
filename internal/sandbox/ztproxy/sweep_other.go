//go:build !unix

package main

import "errors"

// The sweep runs only in the Linux oracle container. Elsewhere it cannot stop
// the supervisor, so it refuses before killing anything.
func stopPID(int) error { return errors.ErrUnsupported }
func contPID(int) error { return errors.ErrUnsupported }
