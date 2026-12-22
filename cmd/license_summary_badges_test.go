package cmd

import (
	"regexp"
	"strings"
	"testing"

	"github.com/vulnesis/cli/internal/display"
	"github.com/vulnesis/cli/internal/license"
)

func hasRow(out, label, n string) bool {
	return regexp.MustCompile(regexp.QuoteMeta(label) + ` +` + n + `\b`).MatchString(out)
}

// UAT scanners F6: "unknown: 42" (the category) beside "Unknown: 41" (no
// licence resolved) read as a miscount. The badge now says what it counts.
func TestLicenseUnresolvedBadgeIsNotCalledUnknown(t *testing.T) {
	out := licenseStatusBadges(display.NewTerminal(), license.AnalysisSummary{Unknown: 41})
	if strings.Contains(strings.ToLower(out), "unknown") || !hasRow(out, "no licence found", "41") {
		t.Errorf("badge = %q", out)
	}
}

// #428: a licence the lookups could not check is not "no licence found".
func TestLicenseUncheckedBadge(t *testing.T) {
	out := licenseStatusBadges(display.NewTerminal(), license.AnalysisSummary{Unknown: 41, Unchecked: 36})
	if !hasRow(out, "no licence found", "5") || !hasRow(out, "licence not checked", "36") {
		t.Errorf("badge = %q", out)
	}
}

func licenseFinding(name, sev, cat string) license.Finding {
	return license.Finding{ID: "LICENSE-" + name, Title: cat + " " + name, Severity: sev, Category: cat,
		Package: license.PackageLicense{PackageName: name, PackageVersion: "1.0", LicenseSpdxID: "GPL-3.0"}}
}

func TestLicenseSummaryGroupsFindingsAndKeepsTheAuditTrail(t *testing.T) {
	exempt := licenseFinding("legacy", "high", "not-in-allowlist")
	exempt.Exempted, exempt.ExemptionLabel, exempt.ExemptionReason = true, "EX-1, approved by legal", "vendored"
	res := &license.AnalysisResult{
		Summary: license.AnalysisSummary{TotalPackages: 9, Exempted: 1, ExpiredExceptions: 1,
			CategoryCounts: map[license.Category]int{license.CategoryPermissive: 5}},
		Findings: []license.Finding{
			licenseFinding("a", "low", "deprecated-license"),
			licenseFinding("b", "high", "not-in-allowlist"),
			licenseFinding("c", "high", "not-in-allowlist"),
			licenseFinding("d", "medium", "unknown-license"),
			licenseFinding("e", "medium", "unknown-license"),
			licenseFinding("f", "medium", "a-rule-with-no-label"),
			exempt,
		},
	}
	term := &display.Terminal{Width: 80}
	out := renderLicenseSummary(term, res, false, false)
	for _, want := range []string{
		"7 findings in 9 packages", "1 exempted", "1 licence exception expired",
		"b 1.0", "c 1.0", "2 packages  d, e", "a-rule-with-no-label f",
		"(exempted)", "legacy: EX-1, approved by legal · vendored",
		"vulnesis license exceptions check",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("summary is missing %q:\n%s", want, out)
		}
	}
	for _, line := range strings.Split(out, "\n") {
		if display.Width(line) > 80 {
			t.Errorf("line is wider than 80 columns: %q", line)
		}
	}
	if full := renderLicenseSummary(term, res, false, true); !strings.Contains(full, "LICENSE-b") {
		t.Errorf("-v must list each finding with its id:\n%s", full)
	}
}
