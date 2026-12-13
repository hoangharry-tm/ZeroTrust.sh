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
	want := "pocs/d.json was skipped: it is a directory\npocs/: the 0 MiB budget for PoC files was used up; 1 file(s) from c.json on were not read"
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
func TestReadLineCapIsExact(t *testing.T) {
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
