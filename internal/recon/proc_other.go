//go:build !unix

package recon

import "os/exec"

// setProcessGroup is a no-op off unix: cancellation kills only the direct
// child there.
func setProcessGroup(*exec.Cmd) {}
