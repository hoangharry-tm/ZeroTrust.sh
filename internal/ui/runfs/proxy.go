package runfs

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/core"
)

// ScanProxy reads proxy.jsonl from r line by line, at most limit bytes
// (MaxProxyBytes outside tests), as both views read it, so they skip and
// count the same lines.
//
// A line counts as corrupt when it does not decode as {"id": string}. A
// line whose ID cited reports as cited (by evidence the views show) is
// decoded as a whole entry while cite does not yet have one for that ID:
// each such line that fails is counted as corrupt, and the next line with
// that ID is tried in its place, so bad, bad, good counts two and gives
// cite the third. cite gets the first whole entry for each cited ID. Every
// other line with an ID head, an uncited entry or a copy of a cited one
// after cite has its entry, goes to rest undecoded (rest may be nil); what
// rest makes of it is never counted, so a view that looks at more lines
// than the cited ones (the TUI's route lookup) notes no more than one that
// does not.
//
// Notes, worded here for both views, go to note: a line over
// MaxProxyLineBytes, a corrupt line, the read cap, a read error. Values in
// them are raw: the caller sanitises the note.
func ScanProxy(r io.Reader, limit int64, cited func(id string) bool, cite func(*core.ProxyLogEntry), rest func(line []byte), note func(string)) {
	br := bufio.NewReaderSize(LimitReader(r, limit), 64<<10)
	got := map[string]bool{} // cited IDs whose entry cite already has
	bad, long := 0, 0
	for {
		line, tooLong, err := ReadLine(br, MaxProxyLineBytes)
		if errors.Is(err, io.EOF) {
			break
		}
		if errors.Is(err, ErrTooLarge) {
			note(fmt.Sprintf("proxy.jsonl is larger than its %s read cap; entries past the cap were not read", sizeWords(limit)))
			break
		}
		if err != nil {
			note(fmt.Sprintf("proxy.jsonl could not be read to the end: %v", err))
			break
		}
		if tooLong {
			long++
			continue
		}
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		var head struct {
			ID string `json:"id"`
		}
		if json.Unmarshal(line, &head) != nil {
			bad++
			continue
		}
		if !got[head.ID] && cited(head.ID) {
			var e core.ProxyLogEntry
			if json.Unmarshal(line, &e) != nil {
				bad++
				continue
			}
			got[head.ID] = true
			cite(&e)
			continue
		}
		if rest != nil {
			rest(line)
		}
	}
	if bad > 0 {
		note(fmt.Sprintf("proxy.jsonl: %d line(s) could not be decoded and were skipped", bad))
	}
	if long > 0 {
		note(fmt.Sprintf("proxy.jsonl: %d line(s) longer than %s were skipped", long, sizeWords(MaxProxyLineBytes)))
	}
}

// ProxyOpenNote is the note both views make when proxy.jsonl is there but
// cannot be opened (it is a directory, a FIFO, a symlink, or unreadable).
// err is raw: the caller sanitises the note.
func ProxyOpenNote(err error) string {
	return fmt.Sprintf("proxy.jsonl was skipped: %v", err)
}
