package sanitize

// MaxUSD bounds a believable dollar figure. A run's spend, budget or price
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
