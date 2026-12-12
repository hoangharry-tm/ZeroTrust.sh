package pipeline

import (
	"context"
	"strings"
	"testing"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/core"
	"github.com/hoangharry-tm/ZeroTrust.sh/internal/oracle"
)

// specWith builds a parsed harness with one file canary in service "web" and,
// optionally, a victim seeded in service "db".
func specWith(t *testing.T, canary, victim bool, notes ...string) parsedHarness {
	t.Helper()
	ph := parsedHarness{notes: notes}
	if canary {
		ph.canaries = []oracle.CanaryPlant{oracle.FileCanary("web", "/srv/flag.txt")}
	}
	if victim {
		v, err := oracle.NewVictim("victim",
			&oracle.VictimSeed{Service: "db", Argv: []string{"seed-user", "{{username}}"}},
			core.HTTPRequest{Method: "POST", URL: "/login", Body: []byte("u={{username}}&p={{password}}")},
			oracle.VictimCheck(core.HTTPRequest{Method: "GET", URL: "/me"}))
		if err != nil {
			t.Fatal(err)
		}
		ph.victim = v
	}
	return ph
}

func TestBuildOraclesWiresEveryOracle(t *testing.T) {
	h := newFakeHarness()
	o, err := buildOracles(context.Background(), oracleDeps{sink: h, host: h, harness: h}, specWith(t, true, true))
	if err != nil {
		t.Fatalf("buildOracles: %v", err)
	}
	for _, kind := range []core.OracleKind{core.OracleOOB, core.OracleBrowser, core.OracleCanary} {
		c, ok := o.Confirmers[kind]
		if !ok {
			t.Errorf("no %s confirmer", kind)
			continue
		}
		if _, replay := c.(*oracle.ReplayOracle); !replay {
			t.Errorf("%s confirmer is %T, want replay-wrapped", kind, c)
		}
	}
	if o.OOB == nil || o.Browser == nil {
		t.Error("the agent-facing OOB listener and victim browser must be wired")
	}
	if o.Partial || len(o.Notes) != 0 {
		t.Errorf("fully specified harness should not be partial: %v", o.Notes)
	}
	if len(o.Canaries) != 1 || o.Canaries[0].Token == "" {
		t.Errorf("canaries = %+v, want the seeded file canary", o.Canaries)
	}
	// Seeding went through the oracle harness: the canary plant and the
	// victim seed, once each.
	_, execs := h.counts()
	if execs["web"] != 1 || execs["db"] != 1 {
		t.Errorf("seed execs = %v, want web=1 (canary) db=1 (victim)", execs)
	}
}

func TestBuildOraclesDegradations(t *testing.T) {
	h := newFakeHarness()
	note := "victim login unverified: the harness spec's victim has no check request"
	o, err := buildOracles(context.Background(), oracleDeps{sink: h, host: h, harness: h}, specWith(t, false, false, note))
	if err != nil {
		t.Fatalf("buildOracles: %v", err)
	}
	if _, ok := o.Confirmers[core.OracleCanary]; ok {
		t.Error("no canary confirmer may be wired without canaries")
	}
	if !o.Partial {
		t.Error("missing canaries and an unverified victim must make the oracle stage partial")
	}
	joined := strings.Join(o.Notes, "; ")
	if !strings.Contains(joined, "victim login unverified") || !strings.Contains(joined, "no canaries configured") {
		t.Errorf("notes = %v", o.Notes)
	}
}

func TestBuildOraclesFailsLoudlyWithoutSink(t *testing.T) {
	h := newFakeHarness()
	h.oobBase = "" // a sandbox that is not booted advertises no callback base
	if _, err := buildOracles(context.Background(), oracleDeps{sink: h, host: h, harness: h}, specWith(t, true, false)); err == nil {
		t.Error("an OOB listener that cannot start must fail the oracle stage")
	}
}

// TestReplayReseedsEachOracleOnce pins the confirmation reseed path: one
// Reset, then every oracle re-seeded exactly once (no stacked hooks).
func TestReplayReseedsEachOracleOnce(t *testing.T) {
	ctx := context.Background()
	h := newFakeHarness()
	o, err := buildOracles(ctx, oracleDeps{sink: h, host: h, harness: h}, specWith(t, true, true))
	if err != nil {
		t.Fatalf("buildOracles: %v", err)
	}

	t.Run("oob", func(t *testing.T) {
		tok, err := o.OOB.NewToken(ctx)
		if err != nil {
			t.Fatal(err)
		}
		resets0, execs0 := h.counts()
		poc := core.PoC{
			Requests: []core.HTTPRequest{{Method: "GET", URL: "/fetch?url=" + tok.Where}},
			Expect:   []string{tok.Token},
		}
		conf, err := o.Confirmers[core.OracleOOB].Confirm(ctx, h, poc)
		if err != nil {
			t.Fatalf("Confirm: %v", err)
		}
		if conf.Verdict != core.VerdictConfirmed {
			t.Fatalf("verdict = %s, want confirmed: %+v", conf.Verdict, conf.Evidence)
		}
		resets, execs := h.counts()
		if resets-resets0 != 1 {
			t.Errorf("resets = %d, want 1", resets-resets0)
		}
		if execs["web"]-execs0["web"] != 1 || execs["db"]-execs0["db"] != 1 {
			t.Errorf("re-seed execs web=%d db=%d, want 1 each",
				execs["web"]-execs0["web"], execs["db"]-execs0["db"])
		}
	})

	t.Run("canary", func(t *testing.T) {
		resets0, execs0 := h.counts()
		poc := core.PoC{Requests: []core.HTTPRequest{{Method: "GET", URL: "/x"}}}
		if _, err := o.Confirmers[core.OracleCanary].Confirm(ctx, h, poc); err != nil {
			t.Fatalf("Confirm: %v", err)
		}
		resets, execs := h.counts()
		if resets-resets0 != 1 {
			t.Errorf("resets = %d, want 1", resets-resets0)
		}
		// web: the re-seed plant plus the confirm-time plant; db: the victim
		// re-seed.
		if execs["web"]-execs0["web"] != 2 || execs["db"]-execs0["db"] != 1 {
			t.Errorf("execs web=%d db=%d, want 2 and 1",
				execs["web"]-execs0["web"], execs["db"]-execs0["db"])
		}
	})
}
