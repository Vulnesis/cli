package report

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestBuildSARIFForSCA(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "package.json"),
		[]byte("{\n  \"dependencies\": {\n    \"lodash\": \"4.17.20\"\n  }\n}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	pkg := func(version string) Report {
		return Report{Packages: []Package{{
			Name: "lodash", Version: version, Ecosystem: "npm", Source: "package.json", Direct: true,
			Advisories: []Advisory{{ID: "CVE-2021-23337", Severity: "high", CVSS: 7.2}},
			Fix:        Fix{Target: "4.17.21"},
		}}}
	}
	log := BuildSARIF(pkg("4.17.20"), dir, "test")
	run := log.Runs[0]
	if run.AutomationDetails == nil || run.AutomationDetails.ID != "vulnetix/sca/" {
		t.Fatalf("category %+v", run.AutomationDetails)
	}
	if len(run.Tool.Driver.Rules) != 1 || run.Tool.Driver.Rules[0].Properties["security-severity"] != "7.2" {
		t.Fatalf("rules %+v", run.Tool.Driver.Rules)
	}
	res := run.Results[0]
	if res.Locations[0].PhysicalLocation.Region.StartLine != 3 {
		t.Fatalf("line %d, want the declaring line 3", res.Locations[0].PhysicalLocation.Region.StartLine)
	}
	fp := res.PartialFingerprints["primaryLocationLineHash"]
	if fp == "" {
		t.Fatal("no fingerprint")
	}
	// A version bump that leaves the advisory open is the same alert.
	if again := BuildSARIF(pkg("4.17.19"), dir, "test").Runs[0].Results[0].PartialFingerprints["primaryLocationLineHash"]; again != fp {
		t.Fatalf("fingerprint changed with the version: %s vs %s", fp, again)
	}

	empty := BuildSARIF(Report{}, dir, "test")
	if len(empty.Runs) != 1 || empty.Runs[0].Results == nil {
		t.Fatal("a clean report must still be a run with an empty result list")
	}
}

// TestSARIFNamesUnresolvedPackages: an SCA SARIF with no results and no word
// about the packages it never asked about reads as clean in code scanning.
func TestSARIFNamesUnresolvedPackages(t *testing.T) {
	log := BuildSARIF(Report{Meta: Meta{ScannedPackages: 2, Unresolved: []string{"fmt@>=11.0.2", "spdlog"}}}, t.TempDir(), "test")
	invs := log.Runs[0].Invocations
	if len(invs) != 1 || len(invs[0].ToolExecutionNotifications) != 1 {
		t.Fatalf("want one execution notification, got %+v", invs)
	}
	msg := invs[0].ToolExecutionNotifications[0].Message.Text
	for _, want := range []string{"fmt@>=11.0.2", "spdlog", "no resolved version"} {
		if !strings.Contains(msg, want) {
			t.Errorf("notification %q should name %q", msg, want)
		}
	}
	if got := BuildSARIF(Report{}, t.TempDir(), "test").Runs[0].Invocations; len(got) != 0 {
		t.Errorf("a fully checked run carries no notification: %+v", got)
	}
}

// TestStepSummaryIsNeverCleanOverUnresolved: the step summary said "No
// vulnerabilities found." for a scan that checked nothing.
func TestStepSummaryIsNeverCleanOverUnresolved(t *testing.T) {
	none := StepSummary(Report{Meta: Meta{ScannedPackages: 2, Unresolved: []string{"fmt", "spdlog"}}})
	if !strings.Contains(none, "NOT CHECKED") || strings.Contains(none, "No vulnerabilities found") {
		t.Errorf("nothing checked must read NOT CHECKED:\n%s", none)
	}
	some := StepSummary(Report{Meta: Meta{ScannedPackages: 5, Unresolved: []string{"fmt", "spdlog"}}})
	if !strings.Contains(some, "2 not checked (no resolved version)") || !strings.Contains(some, "3 packages") {
		t.Errorf("a partial check must say how many were not checked:\n%s", some)
	}
	if got := StepSummary(Report{Meta: Meta{ScannedPackages: 5}}); !strings.Contains(got, "No vulnerabilities found") {
		t.Errorf("a fully checked clean run is clean:\n%s", got)
	}
}
