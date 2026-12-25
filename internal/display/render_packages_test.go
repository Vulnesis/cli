package display

import (
	"strings"
	"testing"

	"github.com/charmbracelet/lipgloss"
	"github.com/muesli/termenv"
)

func TestPackagesSearchSaysWhatTheNumbersMean(t *testing.T) {
	pkg := func(name string, more map[string]any) map[string]any {
		p := map[string]any{"packageName": name, "ecosystems": []any{"first", "second"}, "vulnCount": 3, "versionCount": 7}
		for k, v := range more {
			p[k] = v
		}
		return p
	}
	ctx := &Context{Term: &Terminal{Width: 120}}
	data := map[string]any{"total": 4, "packages": []any{
		pkg("plain", nil),
		pkg("named", map[string]any{"isMalware": true}),
		pkg("clear", map[string]any{"isMalware": false}),
		pkg("empty", map[string]any{"isMalware": nil, "vulnCount": nil, "versionCount": 0, "versionsNote": "We hold no versions."}),
	}}

	out := RenderPackagesSearch(data, ctx)
	for want, n := range map[string]int{
		"first": 4, "second": 0, "known malware": 0,
		"named: there are malware records for this package. Check which versions they name before you install it.": 1,
		"empty: malware records: not checked": 1, "malware records": 2,
		"empty: We hold no versions.": 1, "?": 1,
	} {
		if got := strings.Count(out, want); got != n {
			t.Errorf("%q is there %d times, want %d:\n%s", want, got, n, out)
		}
	}

	data["ecosystem"] = "second"
	if out := RenderPackagesSearch(data, ctx); strings.Contains(out, "first") || strings.Count(out, "second") != 4 {
		t.Errorf("the registry that was asked for is not shown:\n%s", out)
	}
}

// A count is red when there is something to look at; an unknown one is not.
func TestPackagesSearchUnknownCountIsNotRed(t *testing.T) {
	old := lipgloss.ColorProfile()
	lipgloss.SetColorProfile(termenv.TrueColor)
	t.Cleanup(func() { lipgloss.SetColorProfile(old) })
	term := &Terminal{Width: 120, ColorProfile: termenv.TrueColor}
	start, _, _ := strings.Cut(ErrorStyle(term, "x"), "x")
	for count, red := range map[any]bool{nil: false, 0: false, 41: true} {
		out := RenderPackagesSearch(map[string]any{"packages": []any{map[string]any{"packageName": "p", "vulnCount": count}}}, &Context{Term: term})
		if got := strings.Contains(out, start); got != red {
			t.Errorf("%v: red = %v, want %v:\n%q", count, got, red, out)
		}
	}
}
