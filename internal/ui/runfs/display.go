package runfs

import (
	"path/filepath"
	"strings"
)

// A view's header, title or settings rows end up in screenshots,
// recordings and shared report files, and a path there can name the
// folders of the machine it ran on. No view shows a path relative to the
// working directory: from an ancestor of the run that keeps every folder
// in between, and report.html would differ by who generated it.

// RunDirName is how every view names a directory the user pointed it at
// (a run directory, a source tree): its final element alone, such as the
// run ID folder's name. "." and ".." name no folder, so they are resolved
// first; that resolution is the only use of the working directory, and
// only the final element of the result is shown. The result is raw: the
// caller sanitises it.
func RunDirName(p string) string {
	if strings.TrimSpace(p) == "" {
		return ""
	}
	// Base drops trailing separators itself; Abs cleans.
	b := filepath.Base(p)
	if b != "." && b != ".." {
		return b
	}
	if a, err := filepath.Abs(p); err == nil {
		return filepath.Base(a)
	}
	return b
}

// SettingsPath is how every view shows a path run.json's settings record
// (the target directory, the compose file, the harness spec), whatever
// the working directory: a relative path that stays below where it is
// relative to, cleaned; any other path, absolute or climbing out with
// "..", only its final element. A path of ".." elements alone names no
// folder and is shown as it is. The result is raw: the caller sanitises
// it.
func SettingsPath(p string) string {
	if strings.TrimSpace(p) == "" {
		return ""
	}
	c := filepath.Clean(p)
	if !filepath.IsAbs(c) && !climbs(c) {
		return c
	}
	if b := filepath.Base(c); b != ".." {
		return b
	}
	return c
}

// climbs reports whether a cleaned relative path leaves its base and names
// a folder outside it: Clean leaves ".." only at the start. ".." alone
// names none, and SettingsPath shows it as it is either way.
func climbs(c string) bool {
	return strings.HasPrefix(c, ".."+string(filepath.Separator))
}
