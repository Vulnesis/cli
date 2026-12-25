package display

import (
	"strings"
	"testing"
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
	data := map[string]any{"total": 3, "packages": []any{
		pkg("plain", nil),
		pkg("bad", map[string]any{"isMalware": true}),
		pkg("empty", map[string]any{"isMalware": nil, "vulnCount": nil, "versionCount": 0, "versionsNote": "We hold no versions."}),
	}}

	out := RenderPackagesSearch(data, ctx)
	for want, n := range map[string]int{"first": 3, "second": 0, "bad: known malware": 1, "known malware": 1, "empty: We hold no versions.": 1, "?": 1} {
		if got := strings.Count(out, want); got != n {
			t.Errorf("%q is there %d times, want %d:\n%s", want, got, n, out)
		}
	}

	data["ecosystem"] = "second"
	if out := RenderPackagesSearch(data, ctx); strings.Contains(out, "first") || strings.Count(out, "second") != 3 {
		t.Errorf("the registry that was asked for is not shown:\n%s", out)
	}
}
