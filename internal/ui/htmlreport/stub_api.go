// Package htmlreport writes runs/<id>/report.html. This file is a stand-in
// with the contract's API only, so the CLI wiring compiles on a branch where
// the real report is not built; it is dropped when the real package is merged.
package htmlreport

import "errors"

// Write would write runDir/report.html and return its path. In this
// stand-in it always fails.
func Write(_ string) (string, error) {
	return "", errors.New("htmlreport: not built in this branch")
}
