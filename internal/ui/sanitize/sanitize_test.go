package sanitize

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"
)

// fixture is one adversarial case from testdata/adversarial.json. In carries
// the input as a JSON string; InHex carries raw bytes (for invalid UTF-8,
// which JSON cannot hold). Line is checked only when present.
type fixture struct {
	Name  string  `json:"name"`
	Class string  `json:"class"`
	In    string  `json:"in"`
	InHex string  `json:"in_hex"`
	Text  string  `json:"text"`
	Line  *string `json:"line"`
}

func (f fixture) input(t testing.TB) string {
	if f.InHex == "" {
		return f.In
	}
	b, err := hex.DecodeString(strings.ReplaceAll(f.InHex, " ", ""))
	if err != nil {
		t.Fatalf("%s: bad in_hex: %v", f.Name, err)
	}
	return string(b)
}

func loadFixtures(t testing.TB) []fixture {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", "adversarial.json"))
	if err != nil {
		t.Fatal(err)
	}
	var fs []fixture
	if err := json.Unmarshal(data, &fs); err != nil {
		t.Fatalf("parse adversarial.json: %v", err)
	}
	if len(fs) == 0 {
		t.Fatal("adversarial.json has no cases")
	}
	return fs
}

func TestTextFixtures(t *testing.T) {
	classes := map[string]bool{}
	for _, f := range loadFixtures(t) {
		classes[f.Class] = true
		t.Run(f.Name, func(t *testing.T) {
			in := f.input(t)
			if got := Text(in); got != f.Text {
				t.Errorf("Text(%q)\n got %q\nwant %q", in, got, f.Text)
			}
			if f.Line != nil {
				if got := Line(in); got != *f.Line {
					t.Errorf("Line(%q)\n got %q\nwant %q", in, got, *f.Line)
				}
			}
			assertSafe(t, Text(in), false)
			assertSafe(t, Line(in), true)
		})
	}
	// Every threat class the package claims to handle must have a fixture.
	for _, c := range []string{
		"csi", "osc-title", "osc-hyperlink", "osc-clipboard", "dcs", "apc", "pm",
		"sos", "esc-short", "lone-esc", "c1", "bidi", "c0", "utf8", "invisible",
	} {
		if !classes[c] {
			t.Errorf("no adversarial fixture for class %q", c)
		}
	}
}

func TestLine(t *testing.T) {
	tests := []struct{ in, want string }{
		{"a\nb", "a␤b"},
		{"a\r\nb", "a␤b"},
		{"a\tb", "a b"},
		{"\x1b[31mred\x1b[0m\n", "red␤"},
		{"", ""},
	}
	for _, tt := range tests {
		if got := Line(tt.in); got != tt.want {
			t.Errorf("Line(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
}

func TestLimit(t *testing.T) {
	tests := []struct {
		name string
		in   string
		max  int
		want string
	}{
		{"fits exactly", "abcdef", 6, "abcdef"},
		{"fits with room", "abc", 10, "abc"},
		{"truncated", "abcdefghij", 6, "abc…"},
		{"zero", "abc", 0, ""},
		{"negative", "abc", -1, ""},
		{"cap below ellipsis", "abcdef", 2, "ab"},
		{"multibyte boundary", "ééééé", 7, "éé…"},
		{"marker not split", "ab\u202eXYZ", 12, "ab…"},
		{"marker fits", "ab\u202e", 14, "ab⟦U+202E⟧"},
		{"stripped sequence costs nothing", "\x1b[2J\x1b[Habc", 3, "abc"},
		{"empty", "", 5, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := TextLimit(tt.in, tt.max)
			if got != tt.want {
				t.Errorf("TextLimit(%q, %d) = %q, want %q", tt.in, tt.max, got, tt.want)
			}
			if tt.max > 0 && len(got) > tt.max {
				t.Errorf("len %d exceeds cap %d", len(got), tt.max)
			}
		})
	}
	if got := LineLimit("line one\nline two", 14); got != "line one␤…" {
		t.Errorf("LineLimit = %q", got)
	}
}

func TestLimitLargeInputIsBounded(t *testing.T) {
	big := strings.Repeat("\x1b]0;x\x07A", 1<<16)
	got := TextLimit(big, 64)
	if len(got) > 64 || !strings.HasSuffix(got, Ellipsis) {
		t.Fatalf("TextLimit on large input = %q", got)
	}
}

// adversarialUnits are the patterns that would make a careless scanner
// rescan: an introducer with no terminator, repeated, with and without a
// body, in 7-bit and 8-bit form.
var adversarialUnits = []string{
	"\x1b]", "\x9d", "\u009d", "\x1b[", "\u009b1;", "\x1bP", "\x1b ", "\x1b",
	"\x1b]0;" + strings.Repeat("a", 64), "\x1b[" + strings.Repeat("1;", 64),
	"\x1b]0;" + strings.Repeat("a", MaxSequenceBytes+500),
	"\x1b[" + strings.Repeat("1", MaxSequenceBytes+500),
}

// TestWorkIsLinear guards against quadratic rescans of unterminated
// sequences by counting the bytes the scan examines (examinedHook), not by
// timing it, so it cannot flake on a loaded runner.
//
// The bound is steps <= 2*len(input). scan advances through the input
// once, at most len(input) bytes. A sequence scan (escSequence, csiBody,
// stringBody) starts after its introducer and reads on until it finds its
// end or the first byte that cannot continue it, the next ESC or C1
// introducer included, and examines that last byte too; a scan that fails
// is re-read as plain text by scan, but no sequence scan reads past the
// next introducer or MaxSequenceBytes, so the windows of two sequence
// scans never overlap and together they cover at most len(input) bytes.
// A scan that re-read bytes already read by another would break the
// second half, and a quadratic one far exceeds it. Sizes run from a few
// bytes to well past MaxSequenceBytes.
func TestWorkIsLinear(t *testing.T) {
	const c = 2
	for _, unit := range adversarialUnits {
		for _, reps := range []int{1, 2, 7, 100, 1_000, 20_000} {
			in := strings.Repeat(unit, reps)
			if len(in) > 4<<20 {
				continue
			}
			for name, run := range map[string]func(string){
				"Text":      func(s string) { _ = Text(s) },
				"Line":      func(s string) { _ = Line(s) },
				"TextLimit": func(s string) { _ = TextLimit(s, len(s)+8) },
			} {
				if got := steps(run, in); got > c*len(in) {
					t.Errorf("%s of %d x %.20q (%d bytes): %d steps, over %d*len", name, reps, unit, len(in), got, c)
				}
			}
		}
	}
	// A single sequence longer than the cap, unterminated: the scan reads
	// MaxSequenceBytes of it once, not once per byte.
	for _, in := range []string{
		"\x1b]" + strings.Repeat("a", 10*MaxSequenceBytes),
		"\x1b[" + strings.Repeat("1", 10*MaxSequenceBytes),
		"\x9d" + strings.Repeat("a", 10*MaxSequenceBytes),
	} {
		if got := steps(func(s string) { _ = Text(s) }, in); got > 2*len(in) {
			t.Errorf("%.8q...: %d steps for %d bytes", in, got, len(in))
		}
	}
}

// TestSequenceScanCap checks that no sequence is scanned more than
// MaxSequenceBytes ahead: a longer one is shown, not stripped.
func TestSequenceScanCap(t *testing.T) {
	body := strings.Repeat("a", MaxSequenceBytes)
	tests := []struct{ name, in, want string }{
		{"osc within cap", "\x1b]0;" + body[:MaxSequenceBytes-4] + "\x07x", "⟦OSC⟧x"},
		{"osc beyond cap", "\x1b]0;" + body + "\x07x", "␛]0;" + body + "␇x"},
		{"8-bit osc beyond cap", "\u009d" + body + "\u009c", "⟦U+009D⟧" + body + "⟦U+009C⟧"},
		{"csi beyond cap", "\x1b[" + strings.Repeat("1", MaxSequenceBytes) + "m", "␛[" + strings.Repeat("1", MaxSequenceBytes) + "m"},
		{"csi within cap", "\x1b[" + strings.Repeat("1", MaxSequenceBytes-1) + "mx", "x"},
	}
	for _, tt := range tests {
		if got := Text(tt.in); got != tt.want {
			t.Errorf("%s: got %d bytes %.40q…, want %d bytes %.40q…", tt.name, len(got), got, len(tt.want), tt.want)
		}
	}
}

func TestIdempotent(t *testing.T) {
	for _, f := range loadFixtures(t) {
		in := f.input(t)
		once := Text(in)
		if twice := Text(once); twice != once {
			t.Errorf("%s: Text not idempotent: %q -> %q", f.Name, once, twice)
		}
		lonce := Line(in)
		if ltwice := Line(lonce); ltwice != lonce {
			t.Errorf("%s: Line not idempotent: %q -> %q", f.Name, lonce, ltwice)
		}
	}
}

// TestVariationSelector16Dropped: U+FE0F is removed so a width measured per
// code point matches what terminals that ignore it display.
func TestVariationSelector16Dropped(t *testing.T) {
	in := "\u2764\ufe0f ok \U0001F44D\ufe0f\ufe0f"
	if got, want := Text(in), "\u2764 ok \U0001F44D"; got != want {
		t.Errorf("Text = %q, want %q", got, want)
	}
	if got, want := Line(in+"\n"), "\u2764 ok \U0001F44D\u2424"; got != want {
		t.Errorf("Line = %q, want %q", got, want)
	}
	if !IsUnsafe(0xfe0f) {
		t.Error("IsUnsafe(U+FE0F) = false, want true")
	}
	if got := TextLimit("\ufe0f\ufe0fab", 2); got != "ab" {
		t.Errorf("TextLimit = %q, want %q", got, "ab")
	}
}

func TestEveryControlIsVisible(t *testing.T) {
	// Every C0 except \n, \t, \r (CR LF folds) and ESC (starts a sequence)
	// must survive as exactly one Control Picture, never be deleted.
	for c := rune(0); c < 0x20; c++ {
		if c == '\n' || c == '\t' || c == esc {
			continue
		}
		got := Text("[" + string(c) + "]")
		want := "[" + string(0x2400+c) + "]"
		if got != want {
			t.Errorf("C0 %#02x: got %q, want %q", c, got, want)
		}
	}
	// Every C1 code point, including an introducer whose sequence never
	// completes, must survive as a ⟦U+00XX⟧ marker.
	for c := rune(0x80); c <= 0x9f; c++ {
		got := Text(string(c) + "\n")
		if want := codepointMarker(c) + "\n"; got != want {
			t.Errorf("C1 %#02x: got %q, want %q", c, got, want)
		}
	}
}

// assertSafe checks the package's output invariant.
func assertSafe(t testing.TB, out string, line bool) {
	t.Helper()
	if !utf8.ValidString(out) {
		t.Fatalf("output is not valid UTF-8: %q", out)
	}
	for i := 0; i < len(out); i++ {
		b := out[i]
		if (b <= 0x08) || (b >= 0x0b && b <= 0x1f) || b == 0x7f {
			t.Fatalf("output contains control byte %#02x: %q", b, out)
		}
		if line && (b == '\n' || b == '\t') {
			t.Fatalf("Line output contains %q: %q", b, out)
		}
	}
	for _, r := range out {
		if IsUnsafe(r) {
			t.Fatalf("output contains unsafe code point %U: %q", r, out)
		}
		if r >= 0x80 && r <= 0x9f {
			t.Fatalf("output contains C1 %U: %q", r, out)
		}
		// Checked independently of IsUnsafe: no invisible format character
		// (category Cf: bidi, ZWJ/ZWSP, BOM, soft hyphen, tags …) and no
		// blank-rendering Hangul filler.
		if unicode.Is(unicode.Cf, r) || r == 0x115f || r == 0x1160 || r == 0x3164 || r == 0xffa0 {
			t.Fatalf("output contains invisible code point %U: %q", r, out)
		}
	}
}

func FuzzText(f *testing.F) {
	for _, fx := range loadFixtures(f) {
		f.Add(fx.input(f), 64)
	}
	f.Add("\x1b]8;;http://a\x1b\\b\x1b]8;;\x1b\\", 5)
	f.Add("\xe2\x80\xae\xc2\x9b\x1b", 3)
	f.Add("ad\u200dmin\ufeff\u00ad\u3164", 9)
	f.Add("\x1b\ufe0f[2J\r\ufe0f\n\u2764\ufe0f", 7)
	f.Fuzz(func(t *testing.T, in string, limit int) {
		text := Text(in)
		assertSafe(t, text, false)
		if again := Text(text); again != text {
			t.Fatalf("Text not idempotent: %q -> %q", text, again)
		}
		line := Line(in)
		assertSafe(t, line, true)
		if again := Line(line); again != line {
			t.Fatalf("Line not idempotent: %q -> %q", line, again)
		}

		limit %= 4096
		tl := TextLimit(in, limit)
		assertSafe(t, tl, false)
		if limit <= 0 && tl != "" {
			t.Fatalf("TextLimit(%d) = %q, want empty", limit, tl)
		}
		if limit > 0 && len(tl) > limit {
			t.Fatalf("TextLimit(%d) returned %d bytes", limit, len(tl))
		}
		if len(text) <= limit && tl != text {
			t.Fatalf("TextLimit(%d) = %q, want untruncated %q", limit, tl, text)
		}
		ll := LineLimit(in, limit)
		assertSafe(t, ll, true)
		if limit <= 0 && ll != "" {
			t.Fatalf("LineLimit(%d) = %q, want empty", limit, ll)
		}
		if limit > 0 && len(ll) > limit {
			t.Fatalf("LineLimit(%d) returned %d bytes", limit, len(ll))
		}
		if len(line) <= limit && ll != line {
			t.Fatalf("LineLimit(%d) = %q, want untruncated %q", limit, ll, line)
		}
	})
}

// TestVisible: a field shows something only when Line keeps a character as
// itself that is not whitespace; escape sequences, controls, line breaks
// and format characters, whatever marks they leave, do not count
// (LineVisible, with room for all of it).
func TestVisible(t *testing.T) {
	for s, want := range map[string]bool{
		"":                           false,
		" ":                          false,
		"\n":                         false,
		" \r\n ":                     false,
		"\t\r":                       false,
		"\x1b[1m":                    false,
		"\x1b]0;title\x07":           false,
		"\u202e\u200b\u2028":         false,
		"\x00\x7f\u0085":             false,
		"\ufe0f":                     false,
		"/x":                         true,
		"\x1b[1m/x":                  true,
		" \u202ea":                   true,
		"␤":                          true, // the character itself, not a mark
		"\xff":                       true, // shown as U+FFFD
		strings.Repeat(" ", 9) + "x": true,
	} {
		if _, got := LineVisible(s, 1<<20); got != want {
			t.Errorf("LineVisible(%q) visible = %v, want %v", s, got, want)
		}
	}
}

// TestLineVisible: LineVisible is LineLimit, and visible only when what it
// shows keeps a character Visible counts: text past the cap, or cut for
// the Ellipsis, does not count.
func TestLineVisible(t *testing.T) {
	for _, tc := range []struct {
		in      string
		max     int
		visible bool
	}{
		{"/x", 512, true},
		{"\x1b[1m", 512, false},
		{strings.Repeat("\u202e", 60) + "/hidden", 512, false}, // only marks, then the Ellipsis
		{strings.Repeat("\u202e", 10) + "/shown", 512, true},
		{"abcdef", 4, true},       // "abc…" keeps a, b, c
		{" \n abc", 5, false},     // " ␤ …": the a does not fit
		{" \n abc", 6, false},     // " ␤ a" fits, then " …": the a is cut for the Ellipsis
		{" \U0001F600", 4, false}, // " …": the emoji does not fit, though the Ellipsis would
		{"", 512, false},
		{"/x", 0, false},
	} {
		out, vis := LineVisible(tc.in, tc.max)
		if out != LineLimit(tc.in, tc.max) || vis != tc.visible {
			t.Errorf("LineVisible(%q, %d) = %q, %v; want %q, %v", tc.in, tc.max, out, vis, LineLimit(tc.in, tc.max), tc.visible)
		}
	}
}
