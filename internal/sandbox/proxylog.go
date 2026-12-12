package sandbox

import (
	"bytes"
	"encoding/json"
	"fmt"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/core"
)

// parseProxyLog decodes the proxy's JSONL log. It returns the entries and the
// length of the complete prefix of raw. A trailing line without a newline is
// an entry still being written and is left for the next snapshot; a malformed
// complete line means the evidence log is corrupt, which is an error.
func parseProxyLog(raw []byte) ([]core.ProxyLogEntry, int, error) {
	complete := bytes.LastIndexByte(raw, '\n') + 1
	entries := []core.ProxyLogEntry{}
	for i, line := range bytes.Split(raw[:complete], []byte{'\n'}) {
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		var e core.ProxyLogEntry
		if err := json.Unmarshal(line, &e); err != nil {
			return nil, 0, fmt.Errorf("sandbox: proxy log line %d is corrupt: %w", i+1, err)
		}
		entries = append(entries, e)
	}
	return entries, complete, nil
}
