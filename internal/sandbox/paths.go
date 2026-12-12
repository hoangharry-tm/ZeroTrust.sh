package sandbox

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/compose-spec/compose-go/v2/types"
)

// pathPolicy confines every host file the sandbox reads or mounts on behalf
// of a target compose file (the compose file itself, its .env, env_file and
// label_file entries, build contexts, secret and config files) to the target's
// source tree. The target is untrusted: a path that reaches outside it can copy
// operator files, such as an env file holding LLM keys, into a container.
type pathPolicy struct {
	roots []string // symlink-resolved
}

func newPathPolicy(roots []string) pathPolicy {
	var pp pathPolicy
	for _, r := range roots {
		pp.roots = append(pp.roots, realPath(r))
	}
	return pp
}

var errOutsideRoots = errors.New("is outside the target source tree")

// check fails unless path exists, resolves through every symlink to a regular
// file or directory, and lies inside one of the roots. Sockets, devices and
// FIFOs are refused even inside the tree: bind-mounted, they hand a container
// a host socket or device; read by the loader, they can block or never end.
func (pp pathPolicy) check(path string) error {
	real, err := filepath.EvalSymlinks(path)
	if errors.Is(err, fs.ErrNotExist) {
		if !pp.inside(realPath(path)) {
			return errOutsideRoots
		}
		return errors.New("does not exist (or is a dangling symlink)")
	}
	if err != nil {
		return fmt.Errorf("cannot be resolved: %w", err)
	}
	if !pp.inside(real) {
		return errOutsideRoots
	}
	fi, err := os.Stat(real)
	if err != nil {
		return fmt.Errorf("cannot be read: %w", err)
	}
	if m := fi.Mode(); !m.IsRegular() && !m.IsDir() {
		return fmt.Errorf("is a %s, not a regular file or directory", fileType(m))
	}
	return nil
}

func (pp pathPolicy) inside(real string) bool {
	for _, root := range pp.roots {
		if rel, err := filepath.Rel(root, real); err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return true
		}
	}
	return false
}

// envFiles checks env_file entries. A missing optional one is skipped, as the
// loader skips it.
func (pp pathPolicy) envFiles(where string, efs []types.EnvFile) error {
	for _, ef := range efs {
		if !bool(ef.Required) && missing(ef.Path) {
			continue
		}
		if err := pp.check(ef.Path); err != nil {
			return fmt.Errorf("sandbox: %s: env_file %q %w", where, ef.Path, err)
		}
	}
	return nil
}

func (pp pathPolicy) labelFiles(where string, lfs []string) error {
	for _, lf := range lfs {
		if err := pp.check(lf); err != nil {
			return fmt.Errorf("sandbox: %s: label_file %q %w", where, lf, err)
		}
	}
	return nil
}

// missing reports whether nothing, not even a dangling symlink, is at path.
func missing(path string) bool {
	_, err := os.Lstat(path)
	return errors.Is(err, fs.ErrNotExist)
}

func fileType(m fs.FileMode) string {
	switch {
	case m&fs.ModeSocket != 0:
		return "socket"
	case m&fs.ModeNamedPipe != 0:
		return "named pipe"
	case m&fs.ModeDevice != 0:
		return "device"
	default:
		return "special file"
	}
}

// realPath resolves symlinks in the longest existing prefix of p, so a path
// that does not exist yet still compares correctly against resolved roots
// (macOS temp dirs live behind the /var -> /private/var symlink).
func realPath(p string) string {
	p = filepath.Clean(p)
	var rest []string
	for cur := p; ; cur = filepath.Dir(cur) {
		if real, err := filepath.EvalSymlinks(cur); err == nil {
			return filepath.Join(append([]string{real}, rest...)...)
		}
		if parent := filepath.Dir(cur); parent == cur {
			return p
		}
		rest = append([]string{filepath.Base(cur)}, rest...)
	}
}

// singleFileLoader is a compose-go resource loader that serves nothing. It
// claims every reference except the main compose file, so loading fails as
// soon as the file uses `include` or `extends.file`. Both read further compose
// files, and include also reads env files and a project directory, from paths
// that interpolation and nesting can point anywhere on the host, before the
// rewrite ever sees the model. The sandbox refuses them rather than chase
// every path they can name.
type singleFileLoader struct{ main string }

func (l singleFileLoader) Accept(ref string) bool { return ref != l.main }

func (l singleFileLoader) Load(_ context.Context, ref string) (string, error) {
	return "", fmt.Errorf("%q: include and extends.file are not supported; the sandbox loads only the target's own compose file", ref)
}

func (l singleFileLoader) Dir(ref string) string { return filepath.Dir(ref) }
