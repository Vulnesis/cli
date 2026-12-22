package report

import (
	"strings"
	"testing"

	"github.com/vulnesis/cli/internal/display"
)

// At 80 columns, the default terminal, every command under NEXT says what it
// is for: beside it when that fits, on the line below when it does not.
func TestNextRowsKeepTheirReasonAt80(t *testing.T) {
	secrets := RenderCode(secretsFixture(), Options{Command: "secrets", Now: kindsNow}, plainTerm(80, true))
	iac := RenderCode(iacFixture(), Options{Command: "iac", Now: kindsNow}, plainTerm(80, true))
	for name, out := range map[string]string{"secrets": secrets, "iac": iac} {
		_, next, ok := strings.Cut(out, " NEXT ")
		if !ok {
			t.Fatalf("%s: no NEXT block in\n%s", name, out)
		}
		rows := 0
		lines := strings.Split(next, "\n")
		for i, line := range lines {
			if w := display.Width(line); w >= 80 {
				t.Errorf("%s: line is %d columns: %q", name, w, line)
			}
			cmd := strings.TrimSpace(line)
			if !strings.HasPrefix(cmd, "vulnesis ") {
				continue
			}
			rows++
			if !strings.Contains(cmd, "  ") && !strings.HasPrefix(lines[i+1], "     ") {
				t.Errorf("%s: %q has no reason", name, cmd)
			}
		}
		if rows < 3 {
			t.Errorf("%s: %d rows under NEXT, want at least 3", name, rows)
		}
	}
}

func TestReachedFromWrapsInsteadOfOverflowing(t *testing.T) {
	p := Package{Name: "minimist", Version: "0.0.8", Severity: "critical", Advisories: []Advisory{{
		ID: "CVE-2021-44906", ReachAt: "pnpm-clean/index.js",
		Signals: []Signal{{"weaponized", true}, {"referenced", false}, {"PoC exploit", true}},
	}}}
	for width, wantLines := range map[int]int{80: 2, 100: 1} {
		s := NewStyle(plainTerm(width, true), Options{})
		out := strings.TrimRight(advisorySummary(p, Options{}, s, tierOf(width), strings.Repeat(" ", 13)), "\n")
		lines := strings.Split(out, "\n")
		if len(lines) != wantLines {
			t.Errorf("width %d: %d lines, want %d:\n%s", width, len(lines), wantLines, out)
		}
		if !strings.Contains(out, "pnpm-clean/index.js") {
			t.Errorf("width %d: the place is missing:\n%s", width, out)
		}
		for _, l := range lines {
			if display.Width(l) >= width {
				t.Errorf("width %d: line is %d columns: %q", width, display.Width(l), l)
			}
		}
	}
}
