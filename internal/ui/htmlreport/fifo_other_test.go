//go:build !unix

package htmlreport

import "errors"

func mkfifo(string) error { return errors.New("no FIFOs on this platform") }
