package sanitize

import "strconv"

// MaxQuoted caps a Quoted value, in bytes of output.
const MaxQuoted = 64

// Quoted is a raw value shown quoted, such as a verdict no view knows: Go
// quoting with every control and non-ASCII rune escaped
// (strconv.QuoteToASCII), so the value reads the same in every view, then
// LineLimit'd to MaxQuoted bytes. Only a bounded prefix of s is quoted.
func Quoted(s string) string {
	if len(s) > 4*MaxQuoted {
		s = s[:4*MaxQuoted]
	}
	return LineLimit(strconv.QuoteToASCII(s), MaxQuoted)
}
