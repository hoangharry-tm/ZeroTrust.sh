//go:build !unix

package runfs

import "errors"

func mkfifo(string) error { return errors.New("no FIFOs on this platform") }
