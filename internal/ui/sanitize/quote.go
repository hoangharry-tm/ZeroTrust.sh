package sanitize

import (
	"strconv"
	"strings"
)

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

// QuotedName is how a view shows a name it does not know where it would show
// one of the engine's own (a stage, a status, a scanner): lowercased, then
// Quoted. Lowercasing first means no such name can spell a verdict word in
// upper case, such as CONFIRMED, wherever a view uppercases or styles a
// known name.
func QuotedName(s string) string {
	if len(s) > 4*MaxQuoted {
		s = s[:4*MaxQuoted]
	}
	return Quoted(strings.ToLower(s))
}
