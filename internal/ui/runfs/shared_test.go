package runfs

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// readAll reads every line of s through ReadLine, stopping at the first
// error; a cap of limitBytes is applied as LimitReader would.
func readAll(t *testing.T, s string, lineLimit int, limitBytes int64) (got []string, err error) {
	t.Helper()
	br := bufio.NewReaderSize(LimitReader(strings.NewReader(s), limitBytes), 16)
	for {
		line, long, err := ReadLine(br, lineLimit)
		if err != nil {
			return got, err
		}
		switch {
		case long:
			got = append(got, "<long>")
		case len(line) > 0:
			got = append(got, string(line))
		}
	}
}

func TestReadLineSkipsOverlongLines(t *testing.T) {
	got, err := readAll(t, "short\n"+strings.Repeat("x", 100)+"\nlast", 20, 1<<20)
	if !errors.Is(err, io.EOF) || strings.Join(got, ",") != "short,<long>,last" {
		t.Fatalf("lines = %q, err = %v", got, err)
	}
}

// TestReadLineAtTheCap: a line the read cap cuts is never returned, whether
// the cap falls inside it or exactly on its newline; the lines before it
// are, and the error says the cap was crossed.
func TestReadLineAtTheCap(t *testing.T) {
	const s = "first\nsecond\nthird\n"
	for _, c := range []struct {
		name string
		cap  int64
		want string
	}{
		{"mid-line", int64(strings.Index(s, "cond")), "first"},
		{"at the newline", int64(strings.Index(s, "\nthird")), "first"},
		{"after the newline", int64(strings.Index(s, "third")), "first,second"},
	} {
		t.Run(c.name, func(t *testing.T) {
			got, err := readAll(t, s, 100, c.cap)
			if !errors.Is(err, ErrTooLarge) || strings.Join(got, ",") != c.want {
				t.Fatalf("lines = %q, err = %v; want %q and ErrTooLarge", got, err, c.want)
			}
		})
	}
}

func TestReadPoCs(t *testing.T) {
	dir := t.TempDir()
	write := func(name string, n int) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(strings.Repeat("x", n)), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("a.json", 10)
	write("b.json", 10)
	write("c.json", 10)
	write("notes.txt", 10)
	if err := os.Mkdir(filepath.Join(dir, "d.json"), 0o700); err != nil {
		t.Fatal(err)
	}
	var read, notes []string
	err := ReadPoCs(dir, 20, func(name string, b []byte) { read = append(read, fmt.Sprintf("%s:%d", name, len(b))) },
		func(n string) { notes = append(notes, n) })
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(read, ",") != "a.json:10,b.json:10" {
		t.Errorf("read %q", read)
	}
	want := "pocs/d.json was skipped: it is a directory\npocs/: the 20 bytes budget for PoC files was used up; 1 file(s) from c.json on were not read"
	if got := strings.Join(notes, "\n"); got != want {
		t.Errorf("notes:\n%s\nwant:\n%s", got, want)
	}
	if err := ReadPoCs(filepath.Join(dir, "missing"), 20, nil, nil); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("missing dir: %v", err)
	}
}

// TestReadLineCapIsExact: a line of exactly limit bytes, not counting its
// ending, is returned and one of limit+1 is too long, whether it ends in
// "\n", in "\r\n" or at the end of the input. The line after an overlong
// one is still read, and an overlong last line is reported, not dropped.
// A lone "\r" at the end of the input is not a line ending: it is kept, and
// counts against the cap.
func TestReadLineCapIsExact(t *testing.T) {
	t.Run("lone CR at EOF", func(t *testing.T) {
		br := bufio.NewReader(strings.NewReader("abc\r"))
		if line, long, err := ReadLine(br, 3); err != nil || !long || line != nil {
			t.Fatalf("limit 3: %q, tooLong %v, %v; want too long", line, long, err)
		}
		br = bufio.NewReader(strings.NewReader("abc\r"))
		if line, long, err := ReadLine(br, 4); err != nil || long || string(line) != "abc\r" {
			t.Fatalf("limit 4: %q, tooLong %v, %v; want \"abc\\r\"", line, long, err)
		}
	})
	const limit = 32
	for _, end := range []struct{ name, s string }{{"LF", "\n"}, {"CRLF", "\r\n"}, {"EOF", ""}} {
		for _, n := range []int{limit - 1, limit, limit + 1, limit + 2, limit + 3, 5 * limit} {
			t.Run(fmt.Sprintf("%s/%d", end.name, n), func(t *testing.T) {
				body := strings.Repeat("x", n)
				s := body + end.s
				if end.s != "" {
					s += "next\n"
				}
				// Reader buffers both shorter and longer than the line.
				for _, size := range []int{16, 4096} {
					br := bufio.NewReaderSize(strings.NewReader(s), size)
					line, long, err := ReadLine(br, limit)
					if err != nil {
						t.Fatalf("buffer %d: err %v", size, err)
					}
					if wantLong := n > limit; long != wantLong {
						t.Fatalf("buffer %d: %d bytes + %q: tooLong = %v, want %v", size, n, end.s, long, wantLong)
					}
					if !long && string(line) != body {
						t.Fatalf("buffer %d: line %q, want %q", size, line, body)
					}
					if long && line != nil {
						t.Fatalf("buffer %d: an overlong line returned %d bytes", size, len(line))
					}
					if end.s != "" {
						if next, long, err := ReadLine(br, limit); err != nil || long || string(next) != "next" {
							t.Fatalf("buffer %d: the next line = %q, %v, %v", size, next, long, err)
						}
					}
					if _, _, err := ReadLine(br, limit); !errors.Is(err, io.EOF) {
						t.Fatalf("buffer %d: after the last line: %v, want io.EOF", size, err)
					}
				}
			})
		}
	}
}

// TestReadLineKeepsInnerCR: only one "\r\n" or "\n" ending is dropped; a
// carriage return before it is part of the line and counts against the cap.
func TestReadLineKeepsInnerCR(t *testing.T) {
	br := bufio.NewReader(strings.NewReader("ab\r\r\n"))
	if line, long, err := ReadLine(br, 3); err != nil || long || string(line) != "ab\r" {
		t.Fatalf("line %q, %v, %v; want \"ab\\r\"", line, long, err)
	}
	br = bufio.NewReader(strings.NewReader("ab\r\r\n"))
	if _, long, err := ReadLine(br, 2); err != nil || !long {
		t.Fatalf("limit 2: tooLong %v, %v; want true", long, err)
	}
}

// readPoCs runs ReadPoCs over dir and returns the files read, as name:size,
// and the notes.
func readPoCs(t *testing.T, dir string, budget int64) (read, notes []string) {
	t.Helper()
	err := ReadPoCs(dir, budget, func(name string, b []byte) { read = append(read, fmt.Sprintf("%s:%d", name, len(b))) },
		func(n string) { notes = append(notes, n) })
	if err != nil {
		t.Fatal(err)
	}
	return read, notes
}

func writeN(t *testing.T, dir, name string, n int) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(strings.Repeat("x", n)), 0o600); err != nil {
		t.Fatal(err)
	}
}

// TestReadPoCsBudgetUsedUpOnce: once the budget is used up exactly, every
// later file is counted on one note, not one note each.
func TestReadPoCsBudgetUsedUpOnce(t *testing.T) {
	dir := t.TempDir()
	writeN(t, dir, "a.json", 10)
	writeN(t, dir, "b.json", 1)
	writeN(t, dir, "c.json", 1)
	writeN(t, dir, "d.json", 1)
	read, notes := readPoCs(t, dir, 10)
	if strings.Join(read, ",") != "a.json:10" {
		t.Errorf("read %q", read)
	}
	want := "pocs/: the 10 bytes budget for PoC files was used up; 3 file(s) from b.json on were not read"
	if strings.Join(notes, "\n") != want {
		t.Errorf("notes:\n%s\nwant:\n%s", strings.Join(notes, "\n"), want)
	}
}

// TestReadPoCsOverBudgetFileIsSkipped: a file within its own cap but larger
// than what is left of the budget is skipped with its own note and uses
// none of the budget, so a smaller file after it is still read.
func TestReadPoCsOverBudgetFileIsSkipped(t *testing.T) {
	dir := t.TempDir()
	writeN(t, dir, "a.json", 6)
	writeN(t, dir, "b.json", 6)
	writeN(t, dir, "c.json", 4)
	read, notes := readPoCs(t, dir, 10)
	if strings.Join(read, ",") != "a.json:6,c.json:4" {
		t.Errorf("read %q", read)
	}
	want := "pocs/b.json was not read: it is larger than the 4 bytes left of the 10 bytes budget for PoC files; later files are read while they fit"
	if strings.Join(notes, "\n") != want {
		t.Errorf("notes:\n%s\nwant:\n%s", strings.Join(notes, "\n"), want)
	}
}

// TestReadPoCsOverCapFileUsesNoBudget: a file over MaxPoCFileBytes is
// refused for its own cap and uses none of the budget: with a budget of
// exactly MaxPoCFileBytes, the file after it is read in full.
func TestReadPoCsOverCapFileUsesNoBudget(t *testing.T) {
	dir := t.TempDir()
	writeN(t, dir, "a.json", MaxPoCFileBytes+1)
	writeN(t, dir, "b.json", 10)
	read, notes := readPoCs(t, dir, MaxPoCFileBytes)
	if strings.Join(read, ",") != "b.json:10" {
		t.Errorf("read %q", read)
	}
	want := fmt.Sprintf("pocs/a.json could not be read: file exceeds its size cap: larger than %d bytes", MaxPoCFileBytes)
	if strings.Join(notes, "\n") != want {
		t.Errorf("notes:\n%s\nwant:\n%s", strings.Join(notes, "\n"), want)
	}
}

// TestReadPoCsFileCount: exactly MaxPoCFiles files are all read with no
// note; one more is left unread with a note.
func TestReadPoCsFileCount(t *testing.T) {
	dir := t.TempDir()
	for i := range MaxPoCFiles {
		writeN(t, dir, fmt.Sprintf("f%04d.json", i), 1)
	}
	read, notes := readPoCs(t, dir, 1<<20)
	if len(read) != MaxPoCFiles || len(notes) != 0 {
		t.Fatalf("at the cap: %d read, notes %q", len(read), notes)
	}
	writeN(t, dir, fmt.Sprintf("f%04d.json", MaxPoCFiles), 1)
	read, notes = readPoCs(t, dir, 1<<20)
	want := fmt.Sprintf("pocs/ holds %d files; only the first %d were read", MaxPoCFiles+1, MaxPoCFiles)
	if len(read) != MaxPoCFiles || strings.Join(notes, "\n") != want {
		t.Fatalf("over the cap: %d read, notes %q", len(read), notes)
	}
}

// TestReadPoCsOverCapFileGetsOwnCapNote: a file over MaxPoCFileBytes gets
// the note for its own cap, not the budget note, also when less than
// MaxPoCFileBytes of the budget is left.
func TestReadPoCsOverCapFileGetsOwnCapNote(t *testing.T) {
	dir := t.TempDir()
	writeN(t, dir, "a.json", 6)
	writeN(t, dir, "b.json", MaxPoCFileBytes+1)
	writeN(t, dir, "c.json", 4)
	read, notes := readPoCs(t, dir, MaxPoCFileBytes)
	if strings.Join(read, ",") != "a.json:6,c.json:4" {
		t.Errorf("read %q", read)
	}
	want := fmt.Sprintf("pocs/b.json could not be read: file exceeds its size cap: larger than %d bytes", MaxPoCFileBytes)
	if strings.Join(notes, "\n") != want {
		t.Errorf("notes:\n%s\nwant:\n%s", strings.Join(notes, "\n"), want)
	}
}

// TestReadPoCsFileAtItsOwnCap: a file of exactly MaxPoCFileBytes is within
// its own cap and is read in full, with no note.
func TestReadPoCsFileAtItsOwnCap(t *testing.T) {
	dir := t.TempDir()
	writeN(t, dir, "a.json", MaxPoCFileBytes)
	read, notes := readPoCs(t, dir, MaxPoCFileBytes)
	if strings.Join(read, ",") != fmt.Sprintf("a.json:%d", MaxPoCFileBytes) || len(notes) != 0 {
		t.Errorf("read %q, notes %q", read, notes)
	}
}

// noRead fails the test if it is read: a file refused on its size must be
// refused before any of it is read.
type noRead struct{ t *testing.T }

func (r noRead) Read([]byte) (int, error) {
	r.t.Error("read a file its size had already refused")
	return 0, io.EOF
}

// TestReadPoCFromSize: a file over its own cap, or within it but over what
// is left of the budget, is refused on its size without being read, and
// the over-cap refusal comes first. A file that grew after Stat (its size
// within the limit, its content not) is refused once the read crosses the
// limit: as over the budget below MaxPoCFileBytes, for its own cap at it.
func TestReadPoCFromSize(t *testing.T) {
	ownCap := fmt.Sprintf("file exceeds its size cap: larger than %d bytes", MaxPoCFileBytes)
	for _, tc := range []struct {
		name        string
		r           io.Reader
		size, limit int64
		want        string // error text, or "read:N"
	}{
		{"over its own cap, little budget left", noRead{t}, MaxPoCFileBytes + 1, 4, ownCap},
		{"over its own cap", noRead{t}, MaxPoCFileBytes + 1, MaxPoCFileBytes, ownCap},
		{"over the budget left", noRead{t}, 5, 4, errOverBudget.Error()},
		{"at the budget left", strings.NewReader("xxxx"), 4, 4, "read:4"},
		{"size unknown, within", strings.NewReader("xxx"), -1, 4, "read:3"},
		{"size unknown, over the budget left", strings.NewReader("xxxxx"), -1, 4, errOverBudget.Error()},
		{"grew after Stat, budget left", strings.NewReader("xxxxx"), 3, 4, errOverBudget.Error()},
		{"grew after Stat, own cap", io.MultiReader(strings.NewReader(strings.Repeat("x", MaxPoCFileBytes)), strings.NewReader("x")), 3, MaxPoCFileBytes, ownCap},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b, err := readPoCFrom(tc.r, tc.size, tc.limit)
			got := fmt.Sprintf("read:%d", len(b))
			if err != nil {
				got = err.Error()
			}
			if got != tc.want {
				t.Errorf("got %q, want %q", got, tc.want)
			}
		})
	}
}

func TestBothListedAndNotes(t *testing.T) {
	got := BothListed([]string{"b", "a", "c", "b"}, []string{"b", "x", "a", "b"})
	if strings.Join(got, ",") != "a,b" {
		t.Errorf("BothListed = %q", got)
	}
	if n := ContradictionNote(got); !strings.HasSuffix(n, "as not confirmed: a, b") || !strings.HasPrefix(n, "run.json lists 2 candidate(s)") {
		t.Errorf("ContradictionNote = %q", n)
	}
	if n := OrphanNote([]string{"z", "o"}); !strings.HasPrefix(n, "2 candidate(s) in events.jsonl are not in run.json") || !strings.HasSuffix(n, ": o, z") {
		t.Errorf("OrphanNote = %q", n)
	}
}

func TestRepeated(t *testing.T) {
	got := Repeated([]string{"c", "a", "c", "c"}, []string{"u", "a", "u"}, []string{"b"})
	if strings.Join(got, ",") != "c,u" {
		t.Errorf("Repeated = %q", got)
	}
	if n := RepeatNote(got); n != "run.json lists 2 candidate(s) more than once; each is shown once: c, u" {
		t.Errorf("RepeatNote = %q", n)
	}
}
