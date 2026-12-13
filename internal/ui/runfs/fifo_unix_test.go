//go:build unix

package runfs

import "syscall"

func mkfifo(path string) error { return syscall.Mkfifo(path, 0o600) }
