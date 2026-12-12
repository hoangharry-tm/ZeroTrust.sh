package sandbox

import (
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
)

// buildFiles is the image build context for the proxy and toolbox images. It
// is embedded so an installed zerotrust binary can build them without the
// source tree. Only the non-test ztproxy sources are listed.
//
//go:embed toolbox/Dockerfile ztproxy/Dockerfile ztproxy/main.go ztproxy/serve.go ztproxy/send.go ztproxy/probe.go
var buildFiles embed.FS

// buildContextHash is a short content hash of the embedded build context. It
// tags the built images, so a binary with changed Dockerfiles or proxy code
// builds fresh images instead of reusing stale ones.
func buildContextHash() (string, error) {
	h := sha256.New()
	err := fs.WalkDir(buildFiles, ".", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := buildFiles.ReadFile(path)
		if err != nil {
			return err
		}
		_, _ = fmt.Fprintf(h, "%s\x00%d\x00", path, len(b))
		_, _ = h.Write(b)
		return nil
	})
	if err != nil {
		return "", fmt.Errorf("sandbox: hash build context: %w", err)
	}
	return hex.EncodeToString(h.Sum(nil))[:12], nil
}

// writeBuildContext materialises the embedded build context under dir.
func writeBuildContext(dir string) error {
	return fs.WalkDir(buildFiles, ".", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		dst := filepath.Join(dir, filepath.FromSlash(path))
		if d.IsDir() {
			return os.MkdirAll(dst, 0o700)
		}
		b, err := buildFiles.ReadFile(path)
		if err != nil {
			return err
		}
		return os.WriteFile(dst, b, 0o600)
	})
}
