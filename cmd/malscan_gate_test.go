package cmd

import (
	"strings"
	"testing"

	"github.com/vulnesis/cli/internal/display"
	"github.com/vulnesis/cli/internal/report"
	"github.com/vulnesis/malscan-engine/detect"
)

// --block-malware follows the verdict on the whole package, also where no finding is evidence
// alone.
func TestGateFollowsThePackageVerdict(t *testing.T) {
	finding := func(id string, class detect.Class) malscanFinding {
		f := detect.Finding{ID: id, Class: class, Description: id}
		return malscanFinding{RuleID: id, Ecosystem: "npm", File: "p/package.json", Class: string(class), Fingerprint: id, detected: &f}
	}
	payload := finding(detect.EntropyTriggerID, detect.ClassTrigger)
	owner := finding(detect.TriggerNewMaintainer, detect.ClassTrigger)
	elsewhere := owner
	elsewhere.File = "q/package.json"

	for _, tc := range []struct {
		name     string
		findings []malscanFinding
		want     string
	}{
		{"evidence", []malscanFinding{finding("P-CURL-PIPE", detect.ClassEvidence)}, "p/package.json"},
		{"malware by its findings together", []malscanFinding{payload, owner}, "p/package.json"},
		{"findings of two packages", []malscanFinding{payload, elsewhere}, ""},
		{"one finding that is no proof", []malscanFinding{payload}, ""},
		{"evidence beside a harmless package", []malscanFinding{finding("P-CURL-PIPE", detect.ClassEvidence), elsewhere}, "p/package.json"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("HOME", t.TempDir())
			res, labels := finishMalscanForGate(t.TempDir(), nil, &malscanResult{Malicious: true, Findings: tc.findings}, nil)
			shown := report.RenderMalscan(malscanReportFrom(res), report.Options{Command: "malscan"}, display.NewTerminal())
			if strings.Contains(shown, "none proven") != (tc.want == "") {
				t.Errorf("the report disagrees with the gate (%q):\n%s", tc.want, shown)
			}
			if got := strings.Join(labels, ","); got != tc.want {
				t.Errorf("blocked on %q, want %q", got, tc.want)
			}
			if breach := malscanGateBreach(true, labels); (breach != nil) != (tc.want != "") {
				t.Errorf("breach = %+v", breach)
			}
		})
	}
}
