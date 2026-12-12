package recon

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
)

// Limits that keep a code-tool answer bounded however large or hostile the
// tree is. They exist to protect the agent's context window and recon's
// memory, not as tuned values.
const (
	maxReadBytes       = 1 << 20  // largest file ReadCode will open
	maxReadLines       = 400      // most lines one ReadCode call returns
	maxReadTextBytes   = 64 << 10 // most text one ReadCode call returns
	maxReadLineBytes   = 1000     // a longer line (e.g. minified JS) is cut
	maxSearchFileBytes = 1 << 20  // larger files are skipped by SearchCode
	maxSearchPattern   = 1024     // longest accepted search regexp
	maxMatchLineBytes  = 300      // a matched line is cut to this length
	defaultMaxResults  = 100
	maxMaxResults      = 1000
)

// searchSkipDirs are directory names SearchCode never descends into: VCS
// metadata and installed third-party code, which drown real matches.
var searchSkipDirs = map[string]bool{".git": true, "node_modules": true}

// SourceTree is read-only access to a target's source tree, confined to its
// root. Every path is resolved through an os.Root, so neither ".." nor an
// absolute path nor a symlink pointing outside the tree can reach a file
// beyond it. It backs the agent's read_code and search_code tools; callers
// pass paths relative to the tree root, exactly as core.Location.File holds
// them.
//
// File contents are untrusted data: SourceTree returns them verbatim and never
// interprets them.
type SourceTree struct {
	root *os.Root
}

// OpenSourceTree opens dir as a confined source tree. Close it when done.
func OpenSourceTree(dir string) (*SourceTree, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, fmt.Errorf("recon: open source tree: %w", err)
	}
	return &SourceTree{root: root}, nil
}

// Close releases the tree's root handle.
func (s *SourceTree) Close() error { return s.root.Close() }

// Snippet is a line range of one source file.
type Snippet struct {
	Path       string `json:"path"`        // slash-separated, relative to the tree root
	StartLine  int    `json:"start_line"`  // 1-based, inclusive
	EndLine    int    `json:"end_line"`    // 1-based, inclusive
	TotalLines int    `json:"total_lines"` // lines in the whole file
	Text       string `json:"text"`        // the lines, newline-joined
	// Truncated reports that Text is not the full requested range verbatim:
	// a line was cut at maxReadLineBytes, or the line or byte cap ended the
	// snippet before the requested end line (EndLine says where).
	Truncated bool `json:"truncated,omitempty"`
}

// ReadCode returns lines startLine..endLine (1-based, inclusive) of the file
// at path. startLine <= 0 means 1; endLine <= 0 means to the end of the file.
// The answer is bounded — at most maxReadLines lines and maxReadTextBytes of
// text, each line cut at maxReadLineBytes — and Snippet.Truncated says when a
// bound applied. Directories, non-regular files, binary files and files over
// maxReadBytes are refused.
func (s *SourceTree) ReadCode(path string, startLine, endLine int) (Snippet, error) {
	name, err := localPath(path)
	if err != nil {
		return Snippet{}, err
	}
	data, err := s.readFile(name, maxReadBytes)
	if err != nil {
		return Snippet{}, err
	}
	if isBinary(data) {
		return Snippet{}, fmt.Errorf("recon: %s is a binary file", path)
	}

	lines := splitLines(data)
	total := len(lines)
	if startLine <= 0 {
		startLine = 1
	}
	if total == 0 && startLine == 1 {
		return Snippet{Path: name, StartLine: 1, EndLine: 0}, nil
	}
	if startLine > total {
		return Snippet{}, fmt.Errorf("recon: %s has %d lines; start line %d is past the end", path, total, startLine)
	}
	if endLine <= 0 || endLine > total {
		endLine = total
	}
	if endLine < startLine {
		return Snippet{}, fmt.Errorf("recon: end line %d is before start line %d", endLine, startLine)
	}
	snip := Snippet{Path: name, StartLine: startLine, TotalLines: total}
	if limit := startLine + maxReadLines - 1; endLine > limit {
		endLine, snip.Truncated = limit, true
	}
	var b strings.Builder
	for n := startLine; n <= endLine; n++ {
		line := lines[n-1]
		if len(line) > maxReadLineBytes {
			line, snip.Truncated = truncate(line, maxReadLineBytes), true
		}
		if n > startLine && b.Len()+1+len(line) > maxReadTextBytes {
			snip.Truncated = true
			break
		}
		if n > startLine {
			b.WriteByte('\n')
		}
		b.WriteString(line)
		snip.EndLine = n
	}
	snip.Text = b.String()
	return snip, nil
}

// SearchOptions narrows a SearchCode call.
type SearchOptions struct {
	// Dir limits the search to a subtree, relative to the tree root. Empty
	// means the whole tree.
	Dir string
	// MaxResults caps the matches returned; <= 0 means defaultMaxResults, and
	// it is clamped to maxMaxResults.
	MaxResults int
}

// SearchMatch is one line matching a search.
type SearchMatch struct {
	Path string `json:"path"` // slash-separated, relative to the tree root
	Line int    `json:"line"` // 1-based
	Text string `json:"text"` // the matching line, cut to maxMatchLineBytes
}

// SearchCode returns lines matching pattern, a Go (RE2) regular expression —
// linear-time, so an agent-supplied pattern cannot cause catastrophic
// backtracking. It walks regular files only: symlinks are skipped (so a link
// out of the tree is never followed), as are binary files, files over
// maxSearchFileBytes and the directories in searchSkipDirs. truncated reports
// whether more matches existed beyond the cap.
func (s *SourceTree) SearchCode(ctx context.Context, pattern string, opt SearchOptions) (matches []SearchMatch, truncated bool, err error) {
	if pattern == "" {
		return nil, false, errors.New("recon: empty search pattern")
	}
	if len(pattern) > maxSearchPattern {
		return nil, false, fmt.Errorf("recon: search pattern longer than %d bytes", maxSearchPattern)
	}
	re, err := regexp.Compile(pattern)
	if err != nil {
		return nil, false, fmt.Errorf("recon: invalid search pattern: %w", err)
	}
	dir := "."
	if opt.Dir != "" {
		if dir, err = localPath(opt.Dir); err != nil {
			return nil, false, err
		}
	}
	limit := opt.MaxResults
	if limit <= 0 {
		limit = defaultMaxResults
	}
	limit = min(limit, maxMaxResults)

	errStop := errors.New("stop")
	walkErr := fs.WalkDir(s.root.FS(), dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			if p == dir {
				return err // the search root itself is unusable
			}
			return nil // unreadable entry deeper down: skip it
		}
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ctxErr
		}
		if d.IsDir() {
			if p != dir && searchSkipDirs[d.Name()] {
				return fs.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil // symlink, device, fifo, socket
		}
		data, err := s.readFile(p, maxSearchFileBytes)
		if err != nil || isBinary(data) {
			return nil
		}
		for i, line := range splitLines(data) {
			if !re.MatchString(line) {
				continue
			}
			if len(matches) == limit {
				truncated = true
				return errStop
			}
			matches = append(matches, SearchMatch{Path: p, Line: i + 1, Text: truncate(line, maxMatchLineBytes)})
		}
		return nil
	})
	if walkErr != nil && !errors.Is(walkErr, errStop) {
		return nil, false, fmt.Errorf("recon: search %s: %w", dir, walkErr)
	}
	return matches, truncated, nil
}

// readFile reads the regular file name (already validated by localPath)
// through the root, refusing anything larger than limit.
func (s *SourceTree) readFile(name string, limit int64) ([]byte, error) {
	// Stat before Open: opening a FIFO would block until a writer appears.
	info, err := s.root.Stat(name)
	if err != nil {
		return nil, fmt.Errorf("recon: %w", err)
	}
	if info.IsDir() {
		return nil, fmt.Errorf("recon: %s is a directory", name)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("recon: %s is not a regular file", name)
	}
	if info.Size() > limit {
		return nil, fmt.Errorf("recon: %s is larger than %d bytes", name, limit)
	}
	f, err := s.root.Open(name)
	if err != nil {
		return nil, fmt.Errorf("recon: %w", err)
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, fmt.Errorf("recon: read %s: %w", name, err)
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("recon: %s is larger than %d bytes", name, limit)
	}
	return data, nil
}

// localPath validates a caller-supplied path and returns it cleaned and
// slash-separated. It must be relative and stay inside the tree lexically; the
// os.Root then also blocks symlink escapes at open time. Checking here too
// gives a clear error instead of a generic "path escapes" from the root.
func localPath(p string) (string, error) {
	if p == "" {
		return "", errors.New("recon: empty path")
	}
	if strings.ContainsRune(p, 0) {
		return "", errors.New("recon: path contains a NUL byte")
	}
	if filepath.IsAbs(p) || strings.HasPrefix(p, "/") || strings.HasPrefix(p, `\`) {
		return "", fmt.Errorf("recon: path %q must be relative to the source root", p)
	}
	clean := path.Clean(filepath.ToSlash(p))
	if !filepath.IsLocal(filepath.FromSlash(clean)) {
		return "", fmt.Errorf("recon: path %q escapes the source root", p)
	}
	return clean, nil
}

// isBinary reports whether data looks binary (a NUL byte in its first 8 KiB,
// the heuristic git and grep use).
func isBinary(data []byte) bool {
	return bytes.IndexByte(data[:min(len(data), 8<<10)], 0) >= 0
}

// splitLines splits data into lines without their terminators (\n or \r\n).
// A trailing newline does not produce an empty final line.
func splitLines(data []byte) []string {
	if len(data) == 0 {
		return nil
	}
	s := strings.TrimSuffix(string(data), "\n")
	lines := strings.Split(s, "\n")
	for i, l := range lines {
		lines[i] = strings.TrimSuffix(l, "\r")
	}
	return lines
}
