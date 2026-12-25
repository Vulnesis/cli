package report

import (
	"strings"
	"testing"

	"github.com/vulnesis/cli/internal/scan"
)

// A package that no advisory was compared with is never part of a clean result,
// and every view says why.
func TestNotComparedPackagesAreNeverReportedClean(t *testing.T) {
	os := NotCompared{Purl: "pkg:deb/openssl@3.0.7-1", Reason: "unknown_distribution"}
	failed := NotCompared{Purl: "pkg:deb/debian/curl@8.1-1?distro=debian-12", Reason: "lookup_failed"}
	const all, some = "not compared: 1 package (1 without a known distribution)",
		"ot compared: 2 packages (1 without a known distribution, 1 lookup failed, run the scan again)"

	views := func(m Meta) map[string]string {
		r := Report{Meta: m}
		js, err := RenderJSON(r)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(js), `"notCompared"`) || !strings.Contains(string(js), os.Purl) || !strings.Contains(string(js), os.Reason) {
			t.Errorf("JSON does not name the package and the reason:\n%s", js)
		}
		sarif := strings.Join(lookupNotifications(m), "\n")
		if !strings.Contains(sarif, os.Purl) {
			t.Errorf("SARIF does not name the package: %s", sarif)
		}
		return map[string]string{
			"plain": RenderPlain(r, Options{Command: "sca"}, nil), "summary": StepSummary(r),
			"header": renderHeader(r, r.Counts(), plainStyle(nil, Options{})),
		}
	}
	for view, text := range views(Meta{ScannedPackages: 1, NotCompared: []NotCompared{os}}) {
		if low := strings.ToLower(text); strings.Contains(low, "clean") || strings.Contains(low, "no vulnerabilities") ||
			!strings.Contains(low, "not checked") || !strings.Contains(strings.Join(strings.Fields(text), " "), all) {
			t.Errorf("%s, nothing compared:\n%s", view, text)
		}
	}
	for view, text := range views(Meta{ScannedPackages: 5, NotCompared: []NotCompared{os, failed}}) {
		text = strings.Join(strings.Fields(text), " ")
		if !strings.Contains(text, "in 3 packages") || !strings.Contains(text, some) {
			t.Errorf("%s, two of five not compared:\n%s", view, text)
		}
	}
	if got := NotComparedText([]NotCompared{{Reason: "new_reason"}}); got != "1 package (1 for another reason)" {
		t.Error(got)
	}
}

// No gate reads these findings, so every summary counts them.
func TestSummariesCountWhatTheDistributionDidNotConfirm(t *testing.T) {
	open := Advisory{ID: "CVE-2026-1", Verdict: scan.VerdictResult{Verdict: scan.VerdictUnverified, Basis: scan.BasisDistroUnconfirmed}}
	other := open
	other.ID = "CVE-2026-2"
	r := Report{Packages: []Package{{Name: "curl", Version: "7.88.1-10", Group: GroupUnverified, Advisories: []Advisory{open, other}}}}
	for view, text := range map[string]string{
		"plain": RenderPlain(r, Options{Command: "sca"}, nil), "summary": StepSummary(r),
		"header": renderHeader(r, r.Counts(), plainStyle(nil, Options{})),
	} {
		if !strings.Contains(strings.Join(strings.Fields(text), " "), "2 not confirmed by the distribution") {
			t.Errorf("%s:\n%s", view, text)
		}
	}
	if tag := verdictTag(open, plainStyle(nil, Options{})); !strings.Contains(tag, "not confirmed by the distribution") {
		t.Errorf("tag %q", tag)
	}
}
