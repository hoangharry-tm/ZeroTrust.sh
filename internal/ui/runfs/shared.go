package runfs

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// The TUI and report.html must show the same evidence for the same run
// directory, so the caps and readers below are the only ones either uses for
// pocs/ and proxy.jsonl. A view words its own notes for everything else.
const (
	// MaxPoCFileBytes caps one pocs/*.json file. The engine writes one
	// finding per file; its largest parts are request and response bodies
	// (each capped at 4 MiB by the proxy) carried base64-encoded in JSON, so
	// a real file stays well under this. A larger file is refused with a
	// note and does not use up any of MaxPoCTotalBytes.
	MaxPoCFileBytes = 16 << 20

	// MaxPoCFiles caps how many pocs/*.json files are read, in name order;
	// the rest are not read, with a note. A run confirms far fewer findings
	// than this; the cap bounds the per-file work and notes a planted
	// directory of tiny files could cause, which MaxPoCTotalBytes alone
	// does not.
	MaxPoCFiles = 1000

	// MaxEvidenceItems caps the evidence items of one finding that either
	// view uses. A finding carries a handful; a file of hundreds of
	// thousands of tiny items (each citing a proxy log entry) would
	// otherwise cost a proxy lookup and a rendered row per item.
	MaxEvidenceItems = 64

	// MaxProxyLineBytes caps one proxy.jsonl line: two 4 MiB bodies,
	// base64-encoded, plus headers. A longer line is skipped with a note.
	MaxProxyLineBytes = 16 << 20
)

// ReadLine returns the next line of br without its line ending ("\n" or
// "\r\n"). A line of more than limit bytes, not counting its line ending,
// is read through and reported as tooLong, never buffered; the cap is the
// same for a line that ends in "\n", in "\r\n" or at the end of the input.
// A last line without a newline is returned with a nil error; the call
// after it returns io.EOF.
//
// Any other error is returned with a nil line, even if part of a line was
// read: a line cut off by a LimitReader cap (ErrTooLarge) is never used,
// whether the cap falls inside it or on its newline, and never counted as
// corrupt.
func ReadLine(br *bufio.Reader, limit int) (line []byte, tooLong bool, err error) {
	for {
		chunk, err := br.ReadSlice('\n')
		if !tooLong {
			if len(line)+len(chunk) > limit+2 { // the most a line within the cap holds, with "\r\n"
				tooLong, line = true, nil
			} else {
				line = append(line, chunk...)
			}
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		if errors.Is(err, io.EOF) && (len(line) > 0 || tooLong) {
			err = nil // a last line without a newline
		}
		if err != nil {
			return nil, false, err
		}
		if tooLong {
			return nil, true, nil
		}
		line = trimEnding(line)
		if len(line) > limit {
			return nil, true, nil
		}
		return line, false, nil
	}
}

// trimEnding drops a line's ending: "\n" or "\r\n", nothing else.
func trimEnding(b []byte) []byte {
	if n := len(b); n > 0 && b[n-1] == '\n' {
		b = b[:n-1]
		if n := len(b); n > 0 && b[n-1] == '\r' {
			b = b[:n-1]
		}
	}
	return b
}

// ReadPoCs reads the *.json files in dir, a pocs/ directory, in name order:
// at most MaxPoCFiles of them, each at most MaxPoCFileBytes, and together
// at most budget bytes (MaxPoCTotalBytes outside tests). use gets each file
// read in full. A file that is not a regular file, cannot be read, is over
// its own cap or is larger than what is left of the budget is skipped and
// uses none of the budget, so a later, smaller file is still read. Once
// the budget is used up exactly, and past the count cap, the remaining
// files are not read. A file over its own cap gets that note, not the
// budget note, even when less than MaxPoCFileBytes of the budget is left.
// Each skip is reported to note in words both views share. The file names
// in a note are raw: the caller sanitises the note. The error is from
// listing dir.
func ReadPoCs(dir string, budget int64, use func(name string, data []byte), note func(string)) error {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	names := make([]string, 0, len(ents))
	for _, e := range ents {
		if !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		if !e.Type().IsRegular() {
			note(fmt.Sprintf("pocs/%s was skipped: it is %s", e.Name(), DescribeType(e.Type())))
			continue
		}
		names = append(names, e.Name())
	}
	sort.Strings(names)
	if len(names) > MaxPoCFiles {
		note(fmt.Sprintf("pocs/ holds %d files; only the first %d were read", len(names), MaxPoCFiles))
		names = names[:MaxPoCFiles]
	}
	var total int64
	for i, name := range names {
		if total >= budget {
			note(fmt.Sprintf("pocs/: the %s budget for PoC files was used up; %d file(s) from %s on were not read",
				sizeWords(budget), len(names)-i, name))
			return nil
		}
		limit := min(MaxPoCFileBytes, budget-total)
		b, err := readPoC(filepath.Join(dir, name), limit)
		if errors.Is(err, errOverBudget) {
			// Within its own cap but not within what is left of the
			// budget. It uses none of it, so a smaller file after it is
			// still read.
			note(fmt.Sprintf("pocs/%s was not read: it is larger than the %d bytes left of the %s budget for PoC files; later files are read while they fit",
				name, limit, sizeWords(budget)))
			continue
		}
		if err != nil {
			note(fmt.Sprintf("pocs/%s could not be read: %v", name, err))
			continue
		}
		total += int64(len(b))
		use(name, b)
	}
	return nil
}

// errOverBudget reports a pocs file within MaxPoCFileBytes but larger than
// what is left of the budget.
var errOverBudget = errors.New("over the PoC budget")

// readPoC reads one pocs file of at most limit bytes, limit being at most
// MaxPoCFileBytes. A file over MaxPoCFileBytes is refused for its own cap
// (ErrTooLarge), checked first, so it gets that note even when less than
// MaxPoCFileBytes of the budget is left; a file within its own cap but over
// limit is errOverBudget. Both are decided on the file's size before any of
// it is read.
func readPoC(path string, limit int64) ([]byte, error) {
	f, err := Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	size := int64(-1) // unknown: the read decides
	if st, err := f.Stat(); err == nil {
		size = st.Size()
	}
	return readPoCFrom(f, size, limit)
}

// readPoCFrom is readPoC on r, whose size Stat reported as size (-1 when
// unknown). A file whose size is over its own cap or over limit is not read
// at all. One that grew after Stat, or whose size is unknown, is read up to
// limit and refused once it crosses it: for its own cap when limit is
// MaxPoCFileBytes, else as over the budget.
func readPoCFrom(r io.Reader, size, limit int64) ([]byte, error) {
	ownCap := fmt.Errorf("%w: larger than %d bytes", ErrTooLarge, MaxPoCFileBytes)
	switch {
	case size > MaxPoCFileBytes:
		return nil, ownCap
	case size > limit:
		return nil, errOverBudget
	}
	b, err := io.ReadAll(LimitReader(r, limit))
	if errors.Is(err, ErrTooLarge) {
		if limit < MaxPoCFileBytes {
			return nil, errOverBudget
		}
		return nil, ownCap
	}
	return b, err
}

// sizeWords is n bytes in MiB when it is a whole number of them, else in
// bytes, so a note never rounds a size down to "0 MiB".
func sizeWords(n int64) string {
	if n > 0 && n%(1<<20) == 0 {
		return fmt.Sprintf("%d MiB", n>>20)
	}
	return fmt.Sprintf("%d bytes", n)
}

// EvidenceCapLine is the line both views show inside a finding whose file
// holds n evidence items, more than MaxEvidenceItems, so a reader of the
// finding sees that more exist; the run's notes carry EvidenceNote. The
// numbers lead, so a narrow pane that cuts the line keeps them.
func EvidenceCapLine(n int) string {
	return fmt.Sprintf("%d of %d evidence items shown; see the notes", MaxEvidenceItems, n)
}

// EvidenceNote is the note for a pocs file whose finding holds n evidence
// items, more than MaxEvidenceItems; file is its raw name.
func EvidenceNote(file string, n int) string {
	return fmt.Sprintf("pocs/%s holds %d evidence items; only the first %d are used", file, n, MaxEvidenceItems)
}

// BothListed is the IDs run.json lists both as confirmed and as
// unconfirmed, each once, sorted. Both views show such a candidate once, as
// not confirmed (with the unconfirmed entry's verdict), without its oracle
// evidence, and make ContradictionNote for it.
func BothListed(confirmed, unconfirmed []string) []string {
	unc := make(map[string]bool, len(unconfirmed))
	for _, id := range unconfirmed {
		unc[id] = true
	}
	seen := map[string]bool{}
	var out []string
	for _, id := range confirmed {
		if unc[id] && !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	sort.Strings(out)
	return out
}

// ContradictionNote is the note for the IDs BothListed returned. The IDs
// are raw and come last, so a view's cap on a note cuts them, not the words
// that say what is wrong; the caller sanitises the note.
func ContradictionNote(ids []string) string {
	return fmt.Sprintf("run.json lists %d candidate(s) as both confirmed and unconfirmed; each is shown once, as not confirmed: %s",
		len(ids), strings.Join(ids, ", "))
}

// OrphanNote is the note for the candidates events.jsonl submits that a
// decoded run.json does not list. run.json is canonical, so neither view
// lists them as findings, whatever verdict the events gave them. ids are
// raw, sorted here, and come last; the caller sanitises the note.
func OrphanNote(ids []string) string {
	s := append([]string(nil), ids...)
	sort.Strings(s)
	return fmt.Sprintf("%d candidate(s) in events.jsonl are not in run.json and are not listed as findings: %s",
		len(s), strings.Join(s, ", "))
}

// Repeated is the IDs that occur more than once within one of lists (run
// json's confirmed list, its unconfirmed list), each once, sorted. Both
// views keep only the first entry for such an ID in each list and make
// RepeatNote for them. An ID in both lists once each is BothListed's case.
func Repeated(lists ...[]string) []string {
	rep := map[string]bool{}
	for _, l := range lists {
		seen := make(map[string]bool, len(l))
		for _, id := range l {
			if seen[id] {
				rep[id] = true
			}
			seen[id] = true
		}
	}
	out := make([]string, 0, len(rep))
	for id := range rep {
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

// RepeatNote is the note for the IDs Repeated returned. The IDs are raw
// and come last; the caller sanitises the note.
func RepeatNote(ids []string) string {
	return fmt.Sprintf("run.json lists %d candidate(s) more than once; each is shown once: %s", len(ids), strings.Join(ids, ", "))
}
