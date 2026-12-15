// Package sanitize makes untrusted text safe to print to a terminal.
//
// Everything the application layer displays that a target or a model could
// have influenced (HTTP response bodies, tool output, agent-written titles,
// routes) must pass through Text or Line first. The threat is terminal escape
// injection (CWE-150): a response body that carries ESC [2J clears the
// analyst's screen, OSC 0 rewrites the window title, OSC 8 shows one link and
// opens another, OSC 52 writes the clipboard, a lone CR overwrites a line
// ("unconfirmed\rconfirmed  "), and bidi overrides reorder what is shown.
//
// The policy, in order:
//
//  1. Invalid UTF-8 becomes U+FFFD.
//  2. Complete escape sequences are removed. CSI sequences (ESC [ or 8-bit
//     U+009B) and the short ESC sequences (ESC 7, ESC c, ESC ( B, ...) are
//     dropped silently: they are mostly colour codes in tool output. String
//     sequences (OSC, DCS, SOS, PM, APC — via ESC or the 8-bit introducer)
//     have no business in displayed data and carry the dangerous payloads
//     (title, hyperlink, clipboard), so each is replaced by a short visible
//     marker such as ⟦OSC⟧; the payload itself is not shown.
//  3. Whatever control characters remain — a lone or malformed ESC, BEL, BS,
//     NUL, a lone CR, DEL, any other C0 except \n and \t, every C1 code
//     point, and the bidi controls — are REPLACED with something visible
//     rather than deleted, so the analyst can see that an injection was
//     attempted: C0 and DEL become their Unicode Control Pictures (ESC → ␛,
//     BEL → ␇, CR → ␍, NUL → ␀, DEL → ␡); C1 code points, every Unicode
//     format character (category Cf: bidi controls, zero-width joiners and
//     spaces, BOM, soft hyphen, tag characters …), the Hangul fillers and
//     the line/paragraph separators become ⟦U+XXXX⟧, so "ad<ZWJ>min" can
//     never pass for "admin".
//
// U+FE0F (variation selector-16, emoji presentation) is dropped silently: it
// is invisible, and terminals disagree on whether it widens the character
// before it, so keeping it would make measured and displayed widths differ.
//
// CR LF is folded to LF (a CR directly before LF cannot overwrite anything);
// only a lone CR is shown as ␍. An unterminated or malformed sequence is not
// stripped: its introducer is shown as ␛ (or ⟦U+009B⟧) and the rest is
// treated as ordinary text, so an attacker cannot hide the remainder of a
// response behind an unclosed OSC.
//
// The output is valid UTF-8 and contains no C0 control except \n and \t
// (none at all from Line), no DEL, no C1 code point and no invisible format
// character (see IsUnsafe).
// Sanitising is idempotent: Text(Text(s)) == Text(s).
package sanitize

import (
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Ellipsis marks output cut short by TextLimit or LineLimit.
const Ellipsis = "…"

// MaxSequenceBytes bounds how far past its introducer an escape sequence is
// scanned for its terminator. A longer CSI or control string is treated as
// unterminated: its introducer is shown and the rest printed as text.
const MaxSequenceBytes = 4 << 10

// Text returns s made safe for display in a terminal, keeping \n and \t.
func Text(s string) string { return sanitize(s, false, -1) }

// TextLimit is Text with the output capped at maxBytes bytes. When the
// sanitised text does not fit, it is cut at a character (or marker) boundary
// and Ellipsis is appended within the cap. maxBytes <= 0 yields "". Scanning
// stops as soon as the output is full, and no escape sequence is ever scanned
// more than MaxSequenceBytes ahead, so an unterminated sequence cannot drag
// the scan to the end of a large body. (Input that sanitises to nothing, such
// as a run of complete colour codes, is still consumed until output fills.)
func TextLimit(s string, maxBytes int) string {
	if maxBytes <= 0 {
		return ""
	}
	return sanitize(s, false, maxBytes)
}

// Line is Text for a single-line cell: \n (and CR LF) is shown as ␤ and \t
// as one space, so the result never contains a line break or tab.
func Line(s string) string { return sanitize(s, true, -1) }

// LineLimit is Line with the output capped at maxBytes bytes, as TextLimit.
func LineLimit(s string, maxBytes int) string {
	if maxBytes <= 0 {
		return ""
	}
	return sanitize(s, true, maxBytes)
}

// LineVisible is LineLimit(s, maxBytes) and whether what it shows holds
// anything but whitespace and the marks sanitising puts in place of what
// it does not show as is: a stripped escape sequence, a control picture
// (␤ ␍ ␛ …), a ⟦…⟧ marker for a format character or a control string. A
// field made only of those names nothing a reader could act on, so a
// caller may treat it as absent. Characters that are text in s count as
// they are, a literal "␤" included. Only what the output keeps counts:
// text the cap or its Ellipsis cuts off does not, so a field whose first
// maxBytes are all marks is not visible however much text follows.
func LineVisible(s string, maxBytes int) (string, bool) {
	if maxBytes <= 0 {
		return "", false
	}
	w := writer{limit: maxBytes}
	scan(&w, s, true)
	visible := w.firstEnd > 0 && (!w.full || w.firstEnd <= w.cut)
	return w.String(), visible
}

// Control characters the scanner treats specially.
const (
	vs16 = 0xfe0f // variation selector-16, dropped

	bel = 0x07
	can = 0x18
	sub = 0x1a
	esc = 0x1b
	del = 0x7f

	c1DCS = 0x90
	c1SOS = 0x98
	c1CSI = 0x9b
	c1ST  = 0x9c
	c1OSC = 0x9d
	c1PM  = 0x9e
	c1APC = 0x9f
)

// sanitize is the single pass behind Text, TextLimit, Line and LineLimit.
// limit < 0 means unlimited.
func sanitize(s string, line bool, limit int) string {
	w := writer{limit: limit}
	if limit < 0 || limit > len(s) {
		w.b.Grow(len(s))
	} else {
		w.b.Grow(limit)
	}
	scan(&w, s, line)
	return w.String()
}

// examinedHook, when a test sets it, is told how many bytes each part of
// the scan examined: scan's own advance through the input once per call,
// and every sequence scan (escSequence, csiBody, stringBody) the bytes it
// read, the byte it stopped on included. It lets a test count the work
// done and assert it linear, which a wall-clock ratio cannot do reliably.
// It is nil in production, and noting costs one nil check per call, not
// per byte.
var examinedHook func(n int)

// examined reports n bytes examined to examinedHook, if one is set.
func examined(n int) {
	if examinedHook != nil {
		examinedHook(n)
	}
}

// scan is the pass itself.
func scan(w *writer, s string, line bool) {
	i := 0
	for i < len(s) && !w.full {
		r, n := utf8.DecodeRuneInString(s[i:]) // invalid byte → (U+FFFD, 1)
		switch {
		case r == esc:
			if end, mark, ok := escSequence(s, i+n); ok {
				w.put(mark)
				i = end
				continue
			}
			w.put(controlPicture(r))
		case r >= 0x80 && r <= 0x9f:
			if end, mark, ok := c1Sequence(r, s, i+n); ok {
				w.put(mark)
				i = end
				continue
			}
			w.put(codepointMarker(r))
		case r == '\r':
			if i+n < len(s) && s[i+n] == '\n' {
				i += n // CR LF → LF; the LF is emitted on the next iteration
				continue
			}
			w.put(controlPicture(r))
		case r == '\n':
			if line {
				w.put("␤")
			} else {
				w.put("\n")
			}
		case r == '\t':
			if line {
				w.put(" ")
			} else {
				w.put("\t")
			}
		case r < 0x20 || r == del:
			w.put(controlPicture(r))
		case r == vs16:
			// dropped: see the package doc
		case needsMarker(r):
			w.put(codepointMarker(r))
		default:
			before := w.b.Len()
			w.putRune(r)
			if w.b.Len() > before && !unicode.IsSpace(r) {
				if w.firstEnd == 0 {
					w.firstEnd = w.b.Len()
				}
			}
		}
		i += n
	}
	examined(i)
}

// escSequence recognises a complete escape sequence whose ESC has already
// been consumed; j indexes the byte after ESC. It returns the index after the
// sequence and the marker to print in its place ("" for a silent strip).
func escSequence(s string, j int) (end int, mark string, ok bool) {
	if j >= len(s) {
		return 0, "", false
	}
	switch s[j] {
	case '[':
		end, ok = csiBody(s, j+1)
		return end, "", ok
	case ']':
		return stringBody(s, j+1, "⟦OSC⟧")
	case 'P':
		return stringBody(s, j+1, "⟦DCS⟧")
	case 'X':
		return stringBody(s, j+1, "⟦SOS⟧")
	case '^':
		return stringBody(s, j+1, "⟦PM⟧")
	case '_':
		return stringBody(s, j+1, "⟦APC⟧")
	}
	// nF / Fp / Fe / Fs: intermediates 0x20–0x2F, then one final 0x30–0x7E
	// (ESC 7, ESC c, ESC ( B, ESC # 8, ESC \ ...).
	k := j
	for k < len(s) && s[k] >= 0x20 && s[k] <= 0x2f {
		k++
	}
	examined(k - j + 1)
	if k < len(s) && s[k] >= 0x30 && s[k] <= 0x7e {
		return k + 1, "", true
	}
	return 0, "", false
}

// c1Sequence recognises a complete sequence opened by an 8-bit C1 introducer
// (already consumed; j indexes the byte after it).
func c1Sequence(r rune, s string, j int) (end int, mark string, ok bool) {
	switch r {
	case c1CSI:
		end, ok = csiBody(s, j)
		return end, "", ok
	case c1OSC:
		return stringBody(s, j, "⟦OSC⟧")
	case c1DCS:
		return stringBody(s, j, "⟦DCS⟧")
	case c1SOS:
		return stringBody(s, j, "⟦SOS⟧")
	case c1PM:
		return stringBody(s, j, "⟦PM⟧")
	case c1APC:
		return stringBody(s, j, "⟦APC⟧")
	}
	return 0, "", false
}

// csiBody scans CSI parameter bytes (0x30–0x3F), intermediate bytes
// (0x20–0x2F) and the final byte (0x40–0x7E). Any other byte, the end of the
// input, or MaxSequenceBytes without a final byte makes the sequence
// malformed.
func csiBody(s string, k int) (end int, ok bool) {
	start, stop := k, scanStop(s, k)
	for k < stop && s[k] >= 0x30 && s[k] <= 0x3f {
		k++
	}
	for k < stop && s[k] >= 0x20 && s[k] <= 0x2f {
		k++
	}
	examined(k - start + 1)
	if k < stop && s[k] >= 0x40 && s[k] <= 0x7e {
		return k + 1, true
	}
	return 0, false
}

// stringBody scans a control string (OSC, DCS, SOS, PM, APC) to its
// terminator: BEL, ESC \ or the 8-bit ST. ESC followed by anything else, CAN,
// SUB or any other C1 code point aborts it, as do the end of the input and
// MaxSequenceBytes without a terminator. The scan therefore never passes an
// ESC or C1 and never runs past the cap, which keeps the whole sanitiser
// linear: a malformed body is re-read as plain text containing neither.
func stringBody(s string, k int, mark string) (end int, m string, ok bool) {
	start, stop := k, scanStop(s, k)
	for k < stop {
		r, n := utf8.DecodeRuneInString(s[k:])
		switch {
		case r == bel || r == c1ST:
			examined(k - start + n)
			return k + n, mark, true
		case r == esc:
			examined(k - start + n)
			if k+n < len(s) && s[k+n] == '\\' {
				return k + n + 1, mark, true
			}
			return 0, "", false
		case r == can || r == sub || (r >= 0x80 && r <= 0x9f):
			examined(k - start + n)
			return 0, "", false
		}
		k += n
	}
	examined(k - start)
	return 0, "", false
}

// scanStop is the index a sequence scan starting at k must not reach.
func scanStop(s string, k int) int {
	return min(len(s), k+MaxSequenceBytes)
}

// controlPicture maps a C0 control or DEL to its Unicode Control Picture
// (U+2400 block): NUL → ␀ … US → ␟, DEL → ␡.
func controlPicture(r rune) string {
	if r == del {
		return "␡"
	}
	return string(rune(0x2400) + r)
}

// codepointMarker renders r as a visible ⟦U+XXXX⟧ marker.
func codepointMarker(r rune) string {
	hex := strings.ToUpper(strconv.FormatInt(int64(r), 16))
	for len(hex) < 4 {
		hex = "0" + hex
	}
	return "⟦U+" + hex + "⟧"
}

// needsMarker reports code points above C1 that are invisible or blank and
// that an attacker can use to disguise text:
//   - every format character (Unicode category Cf). This includes the bidi
//     embeddings, overrides and isolates (Trojan Source, CVE-2021-42574), LRM,
//     RLM and ALM, zero-width space/joiner/non-joiner, word joiner, BOM, soft
//     hyphen, interlinear annotation marks U+FFF9–U+FFFB, the deprecated
//     U+206A–U+206F and the Unicode tag characters (invisible text used to
//     smuggle instructions past a human reader);
//   - the rest of the tag block U+E0000–U+E007F, whatever its category;
//   - the Hangul fillers U+115F, U+1160, U+3164 and U+FFA0, which render
//     blank but are letters, so look-alike names can hide them;
//   - the line and paragraph separators U+2028/U+2029, which some renderers
//     treat as line breaks.
//
// Marking ZWJ also marks it inside emoji sequences; that is the accepted
// price of never letting "ad<ZWJ>min" display as "admin".
func needsMarker(r rune) bool {
	switch {
	case r < 0xa0:
		return false
	case r >= 0xe0000 && r <= 0xe007f,
		r == 0x115f, r == 0x1160, r == 0x3164, r == 0xffa0,
		r == 0x2028, r == 0x2029:
		return true
	}
	return unicode.Is(unicode.Cf, r)
}

// IsUnsafe reports whether r must never appear in sanitised output: any C0
// control other than \n and \t, DEL, any C1 code point, or a code point
// needsMarker covers, or U+FE0F (which is dropped). Tests and callers that build their own output can use
// it as the invariant.
func IsUnsafe(r rune) bool {
	switch {
	case r == '\n' || r == '\t':
		return false
	case r < 0x20, r == del, r >= 0x80 && r <= 0x9f, r == vs16:
		return true
	}
	return needsMarker(r)
}

// writer accumulates output, enforcing the byte cap at piece boundaries so a
// marker is never cut in half.
type writer struct {
	b     strings.Builder
	limit int  // < 0: unlimited
	cut   int  // output length at the last boundary that still leaves room for Ellipsis
	full  bool // a piece did not fit: the output is truncated
	// firstEnd is the output length just after the first character shown
	// as itself that is not whitespace, 0 if none: LineVisible counts it
	// only if the Ellipsis cut keeps it.
	firstEnd int
}

func (w *writer) put(p string) {
	if p == "" {
		return
	}
	if w.limit >= 0 && w.b.Len()+len(p) > w.limit {
		w.full = true
		return
	}
	w.b.WriteString(p)
	w.mark()
}

func (w *writer) putRune(r rune) {
	if w.limit >= 0 && w.b.Len()+utf8.RuneLen(r) > w.limit {
		w.full = true
		return
	}
	w.b.WriteRune(r)
	w.mark()
}

func (w *writer) mark() {
	if w.limit >= 0 && w.b.Len()+len(Ellipsis) <= w.limit {
		w.cut = w.b.Len()
	}
}

func (w *writer) String() string {
	s := w.b.String()
	if !w.full || w.limit < len(Ellipsis) {
		return s
	}
	return s[:w.cut] + Ellipsis
}
