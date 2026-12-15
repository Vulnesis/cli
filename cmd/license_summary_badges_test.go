package cmd

import (
	"strings"
	"testing"

	"github.com/vulnetix/cli/v4/internal/display"
	"github.com/vulnetix/cli/v4/internal/license"
)

// UAT scanners F6: "unknown: 42" (the category) beside "Unknown: 41" (no
// licence resolved) read as a miscount. The badge now says what it counts.
func TestLicenseUnresolvedBadgeIsNotCalledUnknown(t *testing.T) {
	out := licenseStatusBadges(display.NewTerminal(), license.AnalysisSummary{Unknown: 41})
	if strings.Contains(out, "Unknown:") || !strings.Contains(out, "No licence found: 41") {
		t.Errorf("badge = %q", out)
	}
}
