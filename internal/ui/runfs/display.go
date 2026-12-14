package runfs

import (
	"os"
	"path/filepath"
	"strings"
)

// DisplayPath is a path as every view shows it (a run directory, a target
// directory): relative to the working directory when it lies inside it,
// otherwise only its final element. A view's header or title ends up in
// screenshots and recordings, and an absolute path names the folders of
// the machine it ran on. The result is raw: the caller sanitises it.
func DisplayPath(p string) string {
	wd, err := os.Getwd()
	if err != nil {
		wd = ""
	}
	return displayPath(p, wd)
}

func displayPath(p, wd string) string {
	if strings.TrimSpace(p) == "" {
		return ""
	}
	c := filepath.Clean(p)
	if !filepath.IsAbs(c) {
		if c == ".." || strings.HasPrefix(c, ".."+string(filepath.Separator)) {
			return outside(c, wd)
		}
		return c
	}
	if rel, ok := inside(c, wd); ok {
		return rel
	}
	// The same folder by another name (a symlinked working directory).
	if rc, err := filepath.EvalSymlinks(c); err == nil {
		if rw, err := filepath.EvalSymlinks(wd); err == nil {
			if rel, ok := inside(rc, rw); ok {
				return rel
			}
		}
	}
	return filepath.Base(c)
}

// outside is the final element of a relative path that leaves wd.
func outside(c, wd string) string {
	if wd != "" {
		return filepath.Base(filepath.Join(wd, c))
	}
	return filepath.Base(c)
}

// inside is c relative to wd, if c is wd or below it.
func inside(c, wd string) (string, bool) {
	if wd == "" {
		return "", false
	}
	rel, err := filepath.Rel(wd, c)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", false
	}
	return rel, true
}
