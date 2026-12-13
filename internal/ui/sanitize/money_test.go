package sanitize

import (
	"math"
	"testing"
)

func TestValidUSD(t *testing.T) {
	for v, want := range map[float64]bool{
		0: true, 0.0001: true, 12.5: true, MaxUSD: true,
		math.Nextafter(MaxUSD, math.Inf(1)): false, 1e308: false, math.Inf(1): false,
		-0.01: false, -1e308: false, math.Inf(-1): false,
	} {
		if got := ValidUSD(v); got != want {
			t.Errorf("ValidUSD(%v) = %v, want %v", v, got, want)
		}
	}
	if ValidUSD(math.NaN()) {
		t.Error("ValidUSD(NaN) = true")
	}
}
