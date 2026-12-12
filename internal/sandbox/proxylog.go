package sandbox

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/core"
)

// parseProxyLog decodes the proxy's JSONL log. It returns the entries and the
// length of the complete prefix of raw. A trailing line without a newline is
// an entry still being written and is left for the next snapshot. A malformed
// complete line, or a gap in an ID sequence, means evidence was lost or
// corrupted, which is an error.
func parseProxyLog(raw []byte) ([]core.ProxyLogEntry, int, error) {
	complete := bytes.LastIndexByte(raw, '\n') + 1
	entries := []core.ProxyLogEntry{}
	last := map[string]uint64{} // ID prefix (one per proxy process) -> last seq
	for i, line := range bytes.Split(raw[:complete], []byte{'\n'}) {
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		var e core.ProxyLogEntry
		if err := json.Unmarshal(line, &e); err != nil {
			return nil, 0, fmt.Errorf("sandbox: proxy log line %d is corrupt: %w", i+1, err)
		}
		// The proxy assigns <prefix>-<seq> under its write lock, so within a
		// prefix seq runs 1, 2, 3... in file order (see ztproxy entryLog).
		cut := strings.LastIndexByte(e.ID, '-')
		seq, err := strconv.ParseUint(e.ID[cut+1:], 10, 64)
		if cut <= 0 || err != nil {
			return nil, 0, fmt.Errorf("sandbox: proxy log line %d has malformed id %q", i+1, e.ID)
		}
		prefix := e.ID[:cut]
		if want := last[prefix] + 1; seq != want {
			return nil, 0, fmt.Errorf("sandbox: proxy log is missing entries: line %d has id %s, want sequence number %d", i+1, e.ID, want)
		}
		last[prefix] = seq
		entries = append(entries, e)
	}
	return entries, complete, nil
}
