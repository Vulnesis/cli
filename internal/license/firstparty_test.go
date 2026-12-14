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
		// #422: a Terraform module sourced from a local path is this
		// repository's own code; a registry module or provider is not.
		{"../..", "terraform", false},
		{"./modules/vpc", "terraform", false},
		{"/opt/modules/vpc", "terraform", false},
		{"terraform-aws-modules/vpc/aws", "terraform", true},
		{"hashicorp/aws", "terraform", true},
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

// A local module path is never sent to the Terraform registry or GitHub.
func TestTerraformLocalModuleIsNotResolved(t *testing.T) {
	for _, src := range []string{"../..", "./modules/vpc", "/opt/modules/vpc", "."} {
		if !isLocalModuleSource(src) {
			t.Errorf("isLocalModuleSource(%q) = false", src)
		}
		if got := resolveTerraformLicense(src); got != "" {
			t.Errorf("resolveTerraformLicense(%q) = %q, want no lookup", src, got)
		}
	}
	for _, src := range []string{"hashicorp/aws", "terraform-aws-modules/vpc/aws", "git::https://github.com/x/y.git"} {
		if isLocalModuleSource(src) {
			t.Errorf("isLocalModuleSource(%q) = true", src)
		}
	}
}
