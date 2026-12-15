//go:build timing

package sanitize

import (
	"strings"
	"testing"
	"time"
)

// TestLinearTiming is an opt-in smoke test of the same property as
// TestWorkIsLinear, in wall-clock time: go test -tags timing. It is not
// part of the default suite because a clock on a shared runner is noisy;
// TestWorkIsLinear is the gate. Sixteen times the input may take at most
// sixty-four times as long (linear is about sixteen, quadratic about
// two hundred and fifty-six). Small and large runs are interleaved, each
// sample takes at least 5 ms, and the minimum of seven is used.
func TestLinearTiming(t *testing.T) {
	if raceEnabled {
		t.Skip("timing is meaningless under -race")
	}
	const (
		smallBytes = 64 << 10
		samples    = 7
		minRun     = 5 * time.Millisecond
	)
	// sample is the time of one call of Text on in, averaged over enough
	// calls to take at least minRun.
	sample := func(in string) time.Duration {
		calls := 1
		for {
			start := time.Now()
			for range calls {
				_ = Text(in)
			}
			if d := time.Since(start); d >= minRun {
				return d / time.Duration(calls)
			}
			calls *= 2
		}
	}
	for _, unit := range adversarialUnits {
		n := max(1, smallBytes/len(unit))
		small, large := strings.Repeat(unit, n), strings.Repeat(unit, 16*n)
		bestSmall, bestLarge := time.Duration(1<<62), time.Duration(1<<62)
		for range samples {
			bestSmall = min(bestSmall, sample(small))
			bestLarge = min(bestLarge, sample(large))
		}
		if ratio := float64(bestLarge) / float64(max(bestSmall, time.Microsecond)); ratio > 64 {
			t.Errorf("unit %.20q: 16x input took %.1fx as long (%v vs %v): superlinear", unit, ratio, bestLarge, bestSmall)
		}
	}
}
