package display

import (
	"strings"
	"testing"

	"github.com/muesli/termenv"
)

// A row that wraps cannot be redrawn in place, so no state of it may be as wide
// as the terminal.
func TestProgressRowFitsTheTerminal(t *testing.T) {
	for _, width := range []int{30, 44, 60, 80, 140} {
		for _, title := range []string{"Scan", "Authentication healthcheck"} {
			p := &Progress{enabled: true, interactive: true, term: &Terminal{Width: width, ColorProfile: termenv.Ascii},
				title: title, stage: "authentication healthcheck complete", done: 3, total: 6}
			for _, finished := range []bool{false, true} {
				p.finished = finished
				line := p.line("*")
				if title == "Scan" || width >= 44 {
					if w := Width(line); w >= width {
						t.Errorf("width %d: row is %d columns: %q", width, w, line)
					}
				}
				if !strings.Contains(line, "3 of 6") {
					t.Errorf("width %d: count missing: %q", width, line)
				}
			}
		}
	}
}

func TestTableFitsTheTerminal(t *testing.T) {
	cols := []Column{{Header: "File", MinWidth: 15}, {Header: "Package", MinWidth: 14}, {Header: "Version", MinWidth: 8},
		{Header: "Ecosystem", MinWidth: 6}, {Header: "License", MinWidth: 8}, {Header: "Category", MinWidth: 10}, {Header: "Source", MinWidth: 6}}
	rows := [][]string{{"services/api/requirements.txt", "org.apache.logging.log4j:log4j-core", "2.14.1", "rubygems", "Apache-2.0", "strong copyleft", "registry"}}
	for _, width := range []int{60, 80, 140} {
		for _, l := range strings.Split(Table(&Terminal{Width: width}, cols, rows), "\n") {
			if Width(l) > width {
				t.Errorf("width %d: line is %d columns: %q", width, Width(l), l)
			}
		}
	}
}

func TestTimelineDatesAndGrouping(t *testing.T) {
	ev := func(ms float64, kind, desc string) any {
		return map[string]any{"time": ms, "type": kind, "description": desc}
	}
	out := RenderTimeline(map[string]any{
		"identifier": "CVE-2021-44228",
		"events": []any{
			ev(0, "source", "Vulnerability officially disclosed"),
			ev(1639094400000, "exploit", "Proof-of-concept exploit published"),
			ev(1639094400000, "exploit", "Proof-of-concept exploit published"),
		},
		"sources": map[string]any{"kev": map[string]any{"cisa": nil}, "adp": nil},
	}, &Context{Term: &Terminal{Width: 80}})
	for _, want := range []string{"2021-12-10", "×2", "no date", "Sources"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in\n%s", want, out)
		}
	}
	for _, bad := range []string{"map[", "<nil>", "adp"} {
		if strings.Contains(out, bad) {
			t.Errorf("%q in\n%s", bad, out)
		}
	}
	if n := strings.Count(out, "Proof-of-concept"); n != 1 {
		t.Errorf("the repeated event is on %d rows, want 1", n)
	}
}
