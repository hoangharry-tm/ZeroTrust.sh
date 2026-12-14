package sanitize

import (
	"strings"
	"testing"
)

// TestQuoted pins Quoted: Go quoting with every control and non-ASCII rune
// escaped, capped at MaxQuoted (64) bytes, and QuotedName's lowercasing.
func TestQuoted(t *testing.T) {
	if MaxQuoted != 64 {
		t.Fatalf("MaxQuoted = %d, want 64", MaxQuoted)
	}
	for in, want := range map[string]string{
		"confirmed":      `"confirmed"`,
		"":               `""`,
		"\xc3\xa9":       `"\u00e9"`,
		"a\x1b[31mb\nc":  `"a\x1b[31mb\nc"`,
		"x\xe2\x80\xaey": `"x\u202ey"`,
		"\xff":           `"\xff"`,
	} {
		if got := Quoted(in); got != want {
			t.Errorf("Quoted(%q) = %s, want %s", in, got, want)
		}
	}
	long := Quoted(strings.Repeat("a", 1000))
	if len(long) > 64 || len(long) < 60 || !strings.HasPrefix(long, `"aaaa`) || !strings.HasSuffix(long, Ellipsis) {
		t.Errorf("Quoted of 1000 bytes = %q (%d bytes), want a cut at 64 bytes", long, len(long))
	}
	for _, r := range Quoted("\xc3\xa9\xe2\x80\xae\x00") {
		if r > 0x7e || r < 0x20 {
			t.Errorf("Quoted left a non-ASCII or control rune %q", r)
		}
	}
	if got := QuotedName("CONFIRMED\xe2\x80\xae"); got != `"confirmed\u202e"` {
		t.Errorf("QuotedName = %s", got)
	}
}
