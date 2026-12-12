//go:build unix

package main

import "syscall"

// stopPID and contPID stop and continue the supervisor around a sweep (see
// sweeper.run).
func stopPID(pid int) error { return signalPID(pid, syscall.SIGSTOP) }
func contPID(pid int) error { return signalPID(pid, syscall.SIGCONT) }
