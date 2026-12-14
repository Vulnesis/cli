package license

import (
	"os"
	"path/filepath"
	"testing"
)

func TestBuildLog(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "package.json"),
		[]byte("{\n  \"dependencies\": {\n    \"gpl-lib\": \"1.0.0\"\n  }\n}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	pkg := PackageLicense{PackageName: "gpl-lib", PackageVersion: "1.0.0", Ecosystem: "npm", SourceFile: "package.json"}
	res := &AnalysisResult{
		Packages: []PackageLicense{pkg},
		Findings: []Finding{{ID: "f1", Title: "Strong copyleft", Description: "gpl-lib is GPL-3.0", Severity: "high", Package: pkg, Category: "copyleft"}},
	}
	log := BuildLog(res, dir, "test")
	run := log.Runs[0]
	if run.AutomationDetails == nil || run.AutomationDetails.ID != "vulnetix/license/" {
		t.Fatalf("category %+v", run.AutomationDetails)
	}
	if run.Tool.Driver.Rules[0].Properties["security-severity"] != "8.0" {
		t.Fatalf("rule %+v", run.Tool.Driver.Rules[0])
	}
	r := run.Results[0]
	if len(r.Locations) != 1 || r.Locations[0].PhysicalLocation.ArtifactLocation.URI != "package.json" || r.Locations[0].PhysicalLocation.Region.StartLine != 3 {
		t.Fatalf("location %+v", r.Locations)
	}
	if r.PartialFingerprints["primaryLocationLineHash"] == "" {
		t.Fatal("no fingerprint")
	}
}

// TestExemptedFindingsAreSuppressedInSARIF covers #420. An exempted finding
// stays in the SARIF (exemptions are retained, never dropped) but carries an
// external suppression, so GitHub code scanning closes the alert, with the
// exception's reason, approver and expiry as the justification. An expired
// exception exempts nothing and suppresses nothing.
func TestExemptedFindingsAreSuppressedInSARIF(t *testing.T) {
	pkg := PackageLicense{PackageName: "gpl-lib", PackageVersion: "1.0.0", Ecosystem: "npm", SourceFile: "package.json"}
	tests := []struct {
		name     string
		finding  Finding
		wantSupp bool
		wantJust string
	}{
		{"live", Finding{ID: "live"}, false, ""},
		{"exempted", Finding{ID: "exempt", Exempted: true, ExemptionReason: "vendored, unmodified", ExemptionLabel: "package exception, LIC-1, approved by legal@example.com, expires 2027-06-30"},
			true, "vendored, unmodified (package exception, LIC-1, approved by legal@example.com, expires 2027-06-30)"},
		{"expired", Finding{ID: "expired", ExemptionExpired: true, ExemptionReason: "old", ExemptionLabel: "package exception, LIC-2 — EXPIRED"}, false, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := tc.finding
			f.Title, f.Description, f.Severity, f.Package, f.Category = "Strong copyleft", "gpl-lib is GPL-3.0", "high", pkg, "copyleft"
			res := &AnalysisResult{Packages: []PackageLicense{pkg}, Findings: []Finding{f}}

			findings, _ := BuildSARIFFromAnalysis(res)
			if len(findings) != 1 {
				t.Fatalf("findings = %d, want 1 (an exempted finding is kept)", len(findings))
			}
			if findings[0].Suppressed != tc.wantSupp || findings[0].SuppressionJustification != tc.wantJust {
				t.Errorf("finding suppressed=%v %q, want %v %q", findings[0].Suppressed, findings[0].SuppressionJustification, tc.wantSupp, tc.wantJust)
			}

			results := BuildLog(res, t.TempDir(), "test").Runs[0].Results
			if len(results) != 1 {
				t.Fatalf("results = %d, want 1", len(results))
			}
			supp := results[0].Suppressions
			if !tc.wantSupp {
				if len(supp) != 0 {
					t.Errorf("unexpected suppressions %+v", supp)
				}
				return
			}
			if len(supp) != 1 || supp[0].Kind != "external" || supp[0].State != "accepted" || supp[0].Justification != tc.wantJust {
				t.Errorf("suppressions = %+v", supp)
			}
		})
	}
}
