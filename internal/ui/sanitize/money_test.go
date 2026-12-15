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

// TestUSDText: the one format every view gives an estimated cost and a
// budget, never "$0.0000" for an amount above zero.
func TestUSDText(t *testing.T) {
	for v, want := range map[float64]string{
		0: "$0", 0.00004: "<$0.0001", 0.00005: "$0.0001", 0.0123: "$0.0123", 0.25: "$0.2500", 0.5: "$0.5000",
		1: "$1.00", 2.5: "$2.50", MaxUSD: "$1000000000.00", -0.01: "invalid", MaxUSD * 2: "invalid",
		math.NaN(): "invalid", math.Inf(1): "invalid",
		// Four decimals that round up to a whole dollar are a dollar.
		0.99995: "$1.00", 0.999949: "$0.9999", 0.99999: "$1.00",
	} {
		if got := USDText(v); got != want {
			t.Errorf("USDText(%v) = %q, want %q", v, got, want)
		}
	}
}
