package sanitize

import "strconv"

// MaxUSD bounds a believable dollar figure. A run's estimated cost, budget or price
// above it is corrupt data, and printed in full it would run to hundreds of
// digits.
const MaxUSD = 1e9

// ValidUSD reports whether v is a dollar figure a run could report: finite,
// not negative and at most MaxUSD. Every renderer shows anything else as
// "invalid", never as a number, so a corrupt run.json or events.jsonl
// cannot pass for a real cost or break a layout.
func ValidUSD(v float64) bool {
	return v >= 0 && v <= MaxUSD // NaN fails both comparisons, ±Inf one
}

// USDText is how every view shows a run's estimated cost and its budget
// as run.json and events.jsonl record them: "$0" for zero, four decimals
// under a dollar, two from a dollar on, "<$0.0001" for an amount above zero
// that four decimals would show as zero, and "invalid" for a value no run
// reports (ValidUSD). An amount above zero never reads as "$0.0000".
func USDText(v float64) string {
	switch {
	case !ValidUSD(v):
		return "invalid"
	case v == 0:
		return "$0"
	case v < 1:
		s := strconv.FormatFloat(v, 'f', 4, 64)
		if s == "0.0000" {
			return "<$0.0001"
		}
		// An amount that four decimals round up to a whole dollar is a
		// dollar: two decimals, as from a dollar on.
		if s != "1.0000" {
			return "$" + s
		}
	}
	return "$" + strconv.FormatFloat(v, 'f', 2, 64)
}
