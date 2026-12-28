package report

import (
	"strings"
	"testing"

	"github.com/vulnesis/cli/internal/scan"
)

// Advisories the lookup left out are a note in every view. The package was compared with the rest,
// so the scan is neither incomplete nor short of a package.
func TestEveryViewSaysWhichAdvisoriesWereLeftOut(t *testing.T) {
	const linux, note = "pkg:deb/debian/linux@6.1.176-1?distro=debian-12", "5 advisories of 1 package not compared (it has more than one lookup takes)"
	clean := Report{Meta: Meta{ScannedPackages: 2, LeftOut: map[string]int{linux: 5}}}
	found := clean
	found.Packages = []Package{{Name: "linux", Version: "6.1.176-1", Group: GroupUnverified,
		Advisories: []Advisory{{ID: "CVE-2026-1", Verdict: scan.VerdictResult{Verdict: scan.VerdictUnverified}}}}}

	for name, r := range map[string]Report{"clean": clean, "found": found} {
		js, err := RenderJSON(r)
		if err != nil || !strings.Contains(string(js), `"uncheckedAdvisories"`) || !strings.Contains(string(js), linux) {
			t.Errorf("%s, JSON: %v\n%s", name, err, js)
		}
		if s := strings.Join(lookupNotifications(r.Meta), "\n"); s != note+": "+linux {
			t.Errorf("%s, SARIF: %s", name, s)
		}
		for view, text := range map[string]string{
			"plain": RenderPlain(r, Options{Command: "sca"}, nil), "summary": StepSummary(r),
			"header": renderHeader(r, r.Counts(), plainStyle(nil, Options{})),
		} {
			text = strings.Join(strings.Fields(text), " ")
			if strings.Count(text, note) != 1 || strings.Contains(text, "INCOMPLETE") {
				t.Errorf("%s, %s:\n%s", name, view, text)
			}
			if name == "clean" && view != "summary" && !strings.Contains(text, "2 packages") {
				t.Errorf("%s: the package no longer counts as checked:\n%s", view, text)
			}
		}
	}
	if got := LeftOutText(map[string]int{"a": 1, "b": 1}); got != "2 advisories of 2 packages not compared (they have more than one lookup takes)" {
		t.Error(got)
	}
	if LeftOutText(nil) != "" {
		t.Error("a note with nothing left out")
	}
}
