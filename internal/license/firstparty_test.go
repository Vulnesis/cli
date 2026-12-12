package license

import "testing"

func TestIsThirdParty(t *testing.T) {
	for _, tt := range []struct {
		name, eco string
		want      bool
	}{
		{"$/sbom", "github-actions", false},
		{"$/sca/go", "github-actions", false},
		{"./setup", "github-actions", false},
		{"Vulnesis/cli/secrets", "github-actions", false},
		{"vulnesis/CLI", "github-actions", false},
		{"actions/checkout", "github-actions", true},
		{"Vulnesis/belai", "github-actions", true},
		{"<your registry>/vulnesis-sensor", "oci", false},
		{"github.com/Vulnetix/vdb-cyclonedx", "golang", true},
		{"{{IMAGE}}", "oci", false},
		{"github.com/hashicorp/golang-lru/v2", "golang", true},
		{"", "npm", false},
	} {
		got := IsThirdParty(PackageLicense{PackageName: tt.name, Ecosystem: tt.eco}, "Vulnesis/cli")
		if got != tt.want {
			t.Errorf("IsThirdParty(%q, %s) = %v, want %v", tt.name, tt.eco, got, tt.want)
		}
	}
}

func TestEvaluateSkipsFirstPartyActions(t *testing.T) {
	pkgs := []PackageLicense{
		{PackageName: "$/sbom", Ecosystem: "github-actions", LicenseSpdxID: "UNKNOWN"},
		{PackageName: "left-pad", PackageVersion: "1.0.0", Ecosystem: "npm", LicenseSpdxID: "UNKNOWN"},
	}
	res := Evaluate(pkgs, EvalConfig{SelfRepo: "Vulnesis/cli"})
	if len(res.Findings) != 1 || res.Findings[0].Package.PackageName != "left-pad" {
		t.Fatalf("findings: %+v", res.Findings)
	}
}
