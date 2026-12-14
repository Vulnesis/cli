package cmd

import (
	"strings"
	"testing"

	"github.com/vulnesis/cli/internal/display"
	"github.com/vulnesis/cli/internal/license"
)

// UAT scanners F6: "unknown: 42" (the category) beside "Unknown: 41" (no
// licence resolved) read as a miscount. The badge now says what it counts.
func TestLicenseUnresolvedBadgeIsNotCalledUnknown(t *testing.T) {
	out := licenseStatusBadges(display.NewTerminal(), license.AnalysisSummary{Unknown: 41})
	if strings.Contains(out, "Unknown:") || !strings.Contains(out, "No licence found: 41") {
		t.Errorf("badge = %q", out)
	}
}

// #428: a licence the lookups could not check is not "no licence found".
func TestLicenseUncheckedBadge(t *testing.T) {
	out := licenseStatusBadges(display.NewTerminal(), license.AnalysisSummary{Unknown: 41, Unchecked: 36})
	if !strings.Contains(out, "No licence found: 5") || !strings.Contains(out, "Licence not checked: 36") {
		t.Errorf("badge = %q", out)
	}
}
