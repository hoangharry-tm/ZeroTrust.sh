package tui

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/core"
	"github.com/hoangharry-tm/ZeroTrust.sh/internal/ui/events"
	"github.com/hoangharry-tm/ZeroTrust.sh/internal/ui/runfs"
)

// TestLongMethodKeepsTheRoute: a 600-byte method is cut at
// runfs.MaxMethodBytes wherever a view shows one, so the route or URL
// after it stays visible: report.html's trace rows for a tool call and a
// candidate, the TUI's call row and its REQUEST head, and the evidence
// REQUEST head.
func TestLongMethodKeepsTheRoute(t *testing.T) {
	t0 := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	const id = "20261212-120000-cafe-001"
	long := strings.Repeat("M", 600)
	tooLong := strings.Repeat("M", runfs.MaxMethodBytes+1)
	dir := t.TempDir()
	confirmedRun(t, dir, id)
	f := pocFinding(id, "/poc-url", core.Evidence{Kind: core.OracleCanary,
		Request: &core.HTTPRequest{Method: long, URL: "http://zt-target/evidence-url"}})
	writeJSON(t, filepath.Join(dir, "pocs", id+".json"), f)
	v := replayAll(t, dir, []events.Event{
		{Seq: 1, Kind: events.EventStageStarted, Time: t0, Stage: "attack"},
		{Seq: 2, Kind: events.EventToolCalled, Time: t0, Stage: "attack", Agent: "x", Tool: "http_request", Method: long, Route: "/tool-route"},
		{Seq: 3, Kind: events.EventToolReturned, Time: t0.Add(time.Second), Stage: "attack", Agent: "x", Tool: "http_request", Method: long, Route: "/tool-route", HTTPStatus: 200},
		{Seq: 4, Kind: events.EventCandidateSubmitted, Time: t0.Add(2 * time.Second), Stage: "attack", CandidateID: id, Class: "injection", Method: long, Route: "/cand-route"},
		{Seq: 5, Kind: events.EventOracleVerdict, Time: t0.Add(3 * time.Second), Stage: "confirm", CandidateID: id, Verdict: "confirmed"},
	}, nil)

	// report.html: each trace row keeps its route.
	i := strings.Index(v.page, `id="trace"`)
	if i < 0 {
		t.Fatal("report.html has no Trace section")
	}
	trace := v.page[i:]
	trace = trace[:strings.Index(trace, "</section>")]
	for _, r := range []string{"/tool-route", "/cand-route"} {
		if !strings.Contains(trace, tooLong[:runfs.MaxMethodBytes-3]) || !strings.Contains(trace, r) {
			t.Errorf("report.html's trace lacks the method or the route %q", r)
		}
	}
	if strings.Contains(trace, tooLong) {
		t.Error("report.html's trace shows a method past runfs.MaxMethodBytes")
	}

	// TUI: the call row and the call's REQUEST head.
	k := v.m.st.agents[0].Calls[0]
	if row := lineText(v.m.callCells(leftRow{call: k}, 80)); !strings.Contains(row, "/tool-route") {
		t.Errorf("the call row lost its route: %q", row)
	}
	if x := callExchange(k, v.m.arts); !strings.HasSuffix(x.ReqHead, " /tool-route") || strings.Contains(x.ReqHead, tooLong) {
		t.Errorf("the call's REQUEST head = %q", x.ReqHead)
	}

	// TUI: the evidence REQUEST head keeps the URL on its first line.
	x := v.m.arts.evidence[key(id)]
	if x == nil {
		t.Fatal("no evidence exchange")
	}
	if first, _, _ := strings.Cut(x.ReqHead, "\n"); !strings.HasSuffix(first, " /evidence-url") || strings.Contains(first, tooLong) {
		t.Errorf("the evidence REQUEST head starts %q", first)
	}
}

// TestOneMethodCap: every view shows a method of runfs.MaxMethodBytes
// whole, and cuts one byte more: report.html's request pane, the TUI's
// evidence REQUEST head.
func TestOneMethodCap(t *testing.T) {
	t0 := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	const id = "20261212-120000-cafe-001"
	for _, n := range []int{runfs.MaxMethodBytes, runfs.MaxMethodBytes + 1} {
		method := strings.Repeat("M", n)
		dir := t.TempDir()
		confirmedRun(t, dir, id)
		writeJSON(t, filepath.Join(dir, "pocs", id+".json"), pocFinding(id, "/poc-url", core.Evidence{Kind: core.OracleCanary,
			Request: &core.HTTPRequest{Method: method, URL: "http://zt-target/evidence-url"}}))
		v := replayAll(t, dir, []events.Event{
			{Seq: 1, Kind: events.EventCandidateSubmitted, Time: t0, Stage: "attack", CandidateID: id, Class: "injection"},
			{Seq: 2, Kind: events.EventOracleVerdict, Time: t0.Add(time.Second), Stage: "confirm", CandidateID: id, Verdict: "confirmed"},
		}, nil)
		whole := n <= runfs.MaxMethodBytes
		if strings.Contains(v.page, method+" http://zt-target/evidence-url") != whole {
			t.Errorf("%d-byte method: report.html shows it whole: %v, want %v", n, !whole, whole)
		}
		x := v.m.arts.evidence[key(id)]
		if x == nil {
			t.Fatal("no evidence exchange")
		}
		if strings.HasPrefix(x.ReqHead, method+" /evidence-url") != whole {
			t.Errorf("%d-byte method: the TUI shows it whole: %v, want %v", n, !whole, whole)
		}
	}
}
