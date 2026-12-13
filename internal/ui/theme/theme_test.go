package theme

import "testing"

// The verdict contract other packages rely on: four words, only CONFIRMED
// carries the alarm colour and the row rule, and the column fits every word.
func TestVerdicts(t *testing.T) {
	want := map[string]string{
		"confirmed":     "CONFIRMED",
		"error":         "ERROR",
		"unconfirmed":   "UNCONFIRMED",
		"not_evaluated": "NOT EVALUATED",
	}
	if len(Verdicts) != len(want) {
		t.Fatalf("got %d verdicts, want %d", len(Verdicts), len(want))
	}
	for key, word := range want {
		v, ok := Verdicts[key]
		if !ok || v.Word != word {
			t.Errorf("Verdicts[%q] = %+v, want word %q", key, v, word)
		}
		if len(v.Word) > VerdictWidth {
			t.Errorf("%q wider than VerdictWidth %d", v.Word, VerdictWidth)
		}
		if confirmed := key == "confirmed"; v.Rule != confirmed {
			t.Errorf("%s: Rule = %t, want %t", key, v.Rule, confirmed)
		}
		if key != "confirmed" && (v.Dark == Dark.Alarm || v.ANSI == ANSI.Alarm) {
			t.Errorf("%s uses the alarm colour, which is reserved for CONFIRMED", key)
		}
	}
	if Verdicts["confirmed"].Dark != Dark.Alarm || Verdicts["confirmed"].Light != Light.Alarm {
		t.Error("CONFIRMED must use the alarm role")
	}
}
