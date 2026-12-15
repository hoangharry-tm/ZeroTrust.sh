package tui

import (
	"bytes"
	"html"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	plainui "github.com/hoangharry-tm/ZeroTrust.sh/internal/ui/plain"
)

// copyRunDir copies a run directory into a temp dir, so report.html is
// never written into testdata.
func copyRunDir(t *testing.T, src string) string {
	t.Helper()
	dst := t.TempDir()
	err := filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(src, p)
		if d.IsDir() {
			return os.MkdirAll(filepath.Join(dst, rel), 0o755)
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		return os.WriteFile(filepath.Join(dst, rel), b, 0o644)
	})
	if err != nil {
		t.Fatal(err)
	}
	return dst
}

// plainGroupReplay is a plain replay of dir as `zerotrust view --ui plain`
// writes it.
func plainGroupReplay(t *testing.T, dir, name string) string {
	t.Helper()
	j, err := plainui.LoadRunJSON(dir)
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	r := plainui.New(&buf, false)
	r.UsePoCKinds(plainui.LoadPoCKinds(dir))
	r.UseRunJSON(j)
	for _, e := range groupEvents(t, name) {
		r.Handle(e)
	}
	r.Close()
	return buf.String()
}

var (
	htmlGroupRe   = regexp.MustCompile(`(?s)<dt class="lab">Class</dt><dd>(.*?)</dd></div><div><dt class="lab">Route</dt><dd>(.*?)</dd>.*?<ul class="plain mono small">(.*?)</ul>`)
	htmlSummaryRe = regexp.MustCompile(`<p class="sub">([^<]*distinct by class and route)</p>`)
	plainSummary  = regexp.MustCompile(`(?m)^ +grouped +(.*)$`)
	htmlRefusedRe = regexp.MustCompile(`<p class="sub">([^<]*counted on their own[^<]*)</p>`)
	plainRefused  = regexp.MustCompile(`(?m)^ +grouped +(.*counted on their own.*)$`)
	plainGroupRe  = regexp.MustCompile(`^ +group +(.*)$`)
	plainMemberRe = regexp.MustCompile(`^ +member +\S+ +(.*)$`)
)

// pageGroups is report.html's groups in groupLine's terms, and its
// summary line.
func pageGroups(page string) (groups []string, summary string) {
	for _, m := range htmlGroupRe.FindAllStringSubmatch(page, -1) {
		var members []string
		for _, li := range htmlLiRe.FindAllStringSubmatch(m[3], -1) {
			members = append(members, html.UnescapeString(li[1]))
		}
		groups = append(groups, groupLine(html.UnescapeString(m[1]), html.UnescapeString(m[2]), members))
	}
	if m := htmlSummaryRe.FindStringSubmatch(page); m != nil {
		summary = html.UnescapeString(m[1])
	}
	return groups, summary
}

// plainGroups is a plain replay's groups in groupLine's terms, and its
// summary line. A group line is "class  route  N candidates", a member
// line "oracle  ID  class  route".
func plainGroups(out string) (groups []string, summary string) {
	if m := plainSummary.FindStringSubmatch(out); m != nil {
		summary = m[1]
	}
	var cur []string
	var ids []string
	flush := func() {
		if cur != nil {
			groups = append(groups, groupLine(cur[0], cur[1], ids))
		}
		cur, ids = nil, nil
	}
	for _, l := range strings.Split(out, "\n") {
		if m := plainGroupRe.FindStringSubmatch(l); m != nil {
			flush()
			cur = strings.Split(m[1], "  ")
			continue
		}
		if m := plainMemberRe.FindStringSubmatch(l); m != nil && cur != nil {
			ids = append(ids, strings.Join(strings.SplitN(m[1], "  ", 3), " · "))
			continue
		}
		flush()
	}
	flush()
	return groups, summary
}

// TestGroupParity holds the TUI, report.html and a plain replay to the
// same groups, the same members in the same order and the same summary
// line, for every group fixture.
func TestGroupParity(t *testing.T) {
	want := map[string]int{"mixed": 6, "hostile": 1, "many": 1, "noevents": 1, "none": 0}
	for name, n := range want {
		t.Run(name, func(t *testing.T) {
			dir := copyRunDir(t, groupDir(name))
			m := groupModel(t, name, 120, 44)
			tg, ts := tuiGroups(m)
			pg, ps := pageGroups(reportPage(t, dir))
			lg, ls := plainGroups(plainGroupReplay(t, dir, name))
			if len(tg) != n {
				t.Fatalf("TUI: %d groups, want %d: %q", len(tg), n, tg)
			}
			if !slices.Equal(tg, pg) {
				t.Errorf("TUI and report.html groups differ:\n%q\n%q", tg, pg)
			}
			if !slices.Equal(tg, lg) {
				t.Errorf("TUI and plain groups differ:\n%q\n%q", tg, lg)
			}
			if ts != ps || ts != ls {
				t.Errorf("summaries differ: TUI %q, report.html %q, plain %q", ts, ps, ls)
			}
			if (ts == "") != (n == 0) {
				t.Errorf("summary %q with %d groups", ts, n)
			}
			// The same note on the confirmed candidates refused grouping,
			// or none in every view.
			var tr string
			m.eachNote(func(n note) {
				if strings.Contains(n.Text, "counted on their own") {
					tr = n.Text
				}
			})
			var pr, lr string
			if mm := htmlRefusedRe.FindStringSubmatch(reportPage(t, dir)); mm != nil {
				pr = html.UnescapeString(mm[1])
			}
			if mm := plainRefused.FindStringSubmatch(plainGroupReplay(t, dir, name)); mm != nil {
				lr = mm[1]
			}
			if tr != pr || tr != lr || (tr != "") != (name == "hostile") {
				t.Errorf("refused notes differ: TUI %q, report.html %q, plain %q", tr, pr, lr)
			}
			// The TUI's title shows the summary, as the others do.
			if ts != "" && !strings.Contains(plain(m.render()), ts) {
				t.Errorf("TUI frame lacks the summary %q", ts)
			}
		})
	}
}
