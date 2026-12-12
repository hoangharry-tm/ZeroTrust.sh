package pipeline

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// Containment is decided by file identity, never by comparing path strings.
// A string comparison is defeated by any second name for the same directory:
// a case variant on a case-insensitive filesystem (APFS, NTFS), a symlink
// placed inside the tree, a symlink elsewhere pointing into it, a ".." after a
// symlink. Instead the path is resolved the way the kernel resolves it, one
// component at a time with every symlink followed, and it counts as inside
// the tree if any directory visited on the way is the tree's root
// (os.SameFile: same device and inode).
//
// What is walked must be exactly what is later used. A tool path is handed to
// the kernel as given, so InsideTree walks it as given, ".." included. The
// output root is joined with the run ID by filepath.Join, which cleans ".."
// as text, so CheckTarget cleans it first, walks the cleaned path and returns
// it for the writer to use unchanged.

// maxSymlinks bounds symlink expansion during a walk, as the kernel does.
const maxSymlinks = 255

// CheckTarget validates the target source tree and the output root before
// anything else runs. It returns the source tree's real path (absolute, every
// symlink resolved) and the output root to write under: outputRoot made
// absolute and cleaned, the exact path that was checked, so the caller must
// write there and nowhere else. The source must be an existing directory. The
// output root must not lie inside it: a scan must not write its results into
// the code it scans (recon would read them back, and a reset could wipe
// them). The cleaned output root is walked up to its nearest existing
// ancestor; the components below that do not exist yet and will be created as
// plain directories under it.
func CheckTarget(sourceDir, outputRoot string) (src, outRoot string, err error) {
	if strings.TrimSpace(sourceDir) == "" {
		return "", "", errors.New("pipeline: target source directory is required")
	}
	if strings.TrimSpace(outputRoot) == "" {
		return "", "", errors.New("pipeline: output root is required")
	}
	abs, err := filepath.Abs(sourceDir)
	if err != nil {
		return "", "", fmt.Errorf("pipeline: target source directory: %w", err)
	}
	src, err = filepath.EvalSymlinks(abs)
	if err != nil {
		return "", "", fmt.Errorf("pipeline: target source directory: %w", err)
	}
	info, err := os.Stat(src)
	if err != nil {
		return "", "", fmt.Errorf("pipeline: target source directory: %w", err)
	}
	if !info.IsDir() {
		return "", "", fmt.Errorf("pipeline: target source %q is not a directory", sourceDir)
	}
	// filepath.Abs cleans: ".." is removed as text here, exactly as the
	// writer's filepath.Join(outRoot, runID) would remove it.
	outRoot, err = filepath.Abs(outputRoot)
	if err != nil {
		return "", "", fmt.Errorf("pipeline: output root: %w", err)
	}
	inside, err := passesThrough(info, outRoot)
	if err != nil {
		return "", "", fmt.Errorf("pipeline: resolve output root: %w", err)
	}
	if inside {
		return "", "", fmt.Errorf("pipeline: output root %q (%s) is inside the target source tree %q; choose a root outside it", outputRoot, outRoot, src)
	}
	return src, outRoot, nil
}

// InsideTree reports whether path is reached through the directory root (as
// returned by CheckTarget): whether resolving it, component by component with
// every symlink followed, visits root. A binary in the tree, a binary under a
// symlinked directory placed in the tree, a symlink placed in the tree, a
// symlink elsewhere pointing into the tree and a case-variant spelling of the
// tree are all inside. It is how the CLI refuses to execute a tool binary
// supplied by the target's own source tree.
func InsideTree(root, path string) (bool, error) {
	info, err := os.Stat(root)
	if err != nil {
		return false, fmt.Errorf("stat tree root: %w", err)
	}
	return passesThrough(info, path)
}

// passesThrough walks path the way the kernel resolves it and reports whether
// any directory it visits is root. A relative path is taken from the working
// directory, without cleaning it first: ".." is applied to the directory
// actually reached, as the kernel applies it, not lexically (a caller that
// will use the path cleaned must clean it before the walk, as CheckTarget
// does). The walk stops at the first component that does not exist, since
// nothing below it can be resolved yet.
func passesThrough(root os.FileInfo, path string) (bool, error) {
	if !filepath.IsAbs(path) {
		wd, err := os.Getwd()
		if err != nil {
			return false, err
		}
		path = wd + string(filepath.Separator) + path
	}
	vol := filepath.VolumeName(path)
	cur := vol + string(filepath.Separator)
	if same(cur, root) {
		return true, nil
	}
	pending := splitPath(path[len(vol):])
	links := 0
	for len(pending) > 0 {
		c := pending[0]
		pending = pending[1:]
		if c == ".." {
			cur = filepath.Dir(cur) // cur is fully resolved, so this is its real parent
			if same(cur, root) {
				return true, nil
			}
			continue
		}
		next := filepath.Join(cur, c)
		fi, err := os.Lstat(next)
		if errors.Is(err, fs.ErrNotExist) {
			return false, nil
		}
		if err != nil {
			return false, err
		}
		if fi.Mode()&fs.ModeSymlink != 0 {
			links++
			if links > maxSymlinks {
				return false, fmt.Errorf("too many symlinks resolving %q", path)
			}
			target, err := os.Readlink(next)
			if err != nil {
				return false, err
			}
			if filepath.IsAbs(target) {
				tv := filepath.VolumeName(target)
				cur = tv + string(filepath.Separator)
				if same(cur, root) {
					return true, nil
				}
				target = target[len(tv):]
			}
			pending = append(splitPath(target), pending...)
			continue
		}
		cur = next
		if os.SameFile(fi, root) {
			return true, nil
		}
	}
	return false, nil
}

// splitPath splits a path into its components, dropping empty ones and ".".
func splitPath(p string) []string {
	var out []string
	for _, c := range strings.Split(p, string(filepath.Separator)) {
		if c != "" && c != "." {
			out = append(out, c)
		}
	}
	return out
}

// same reports whether the directory at path is root.
func same(path string, root os.FileInfo) bool {
	fi, err := os.Stat(path)
	return err == nil && os.SameFile(fi, root)
}
