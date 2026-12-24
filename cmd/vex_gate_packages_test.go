package cmd

import (
	"slices"
	"testing"

	"github.com/vulnesis/cli/internal/cdx"
	"github.com/vulnesis/cli/internal/scan"
	"github.com/vulnesis/cli/internal/vex"
)

// One entry of a document made elsewhere can name several packages. A statement about one
// of them closes that one's finding in the gates, not the first package's.
func TestFilterVEXSuppressedClosesTheMatchedPackageOnly(t *testing.T) {
	bom := &cdx.BOM{
		Components: []cdx.Component{
			{BOMRef: "a", Name: "alpha", Version: "1.0.0", Purl: "pkg:npm/alpha@1.0.0"},
			{BOMRef: "b", Name: "beta", Version: "2.0.0", Purl: "pkg:npm/beta@2.0.0"},
		},
		Vulnerabilities: []cdx.Vulnerability{{ID: "CVE-2024-1", Affects: []cdx.Affect{{Ref: "a"}, {Ref: "b"}}}},
	}
	doc := &vex.Document{Format: vex.FormatOpenVEX, Path: "vendor.openvex.json", Statements: []vex.Statement{{
		VulnID: "CVE-2024-1", Status: vex.StatusNotAffected, Justification: "component_not_present",
		Products: []vex.Product{{Purl: "pkg:npm/beta@2.0.0"}},
	}}}
	res := vex.Apply(bom, vex.NewSet([]*vex.Document{doc}))

	var found []scan.EnrichedVuln
	for _, p := range [][2]string{{"alpha", "1.0.0"}, {"beta", "2.0.0"}} {
		var v scan.EnrichedVuln
		v.CveID, v.PackageName, v.PackageVer, v.Ecosystem = "CVE-2024-1", p[0], p[1], "npm"
		found = append(found, v)
	}
	var left []string
	for _, v := range filterVEXSuppressed(found, &VEXPassResult{Result: res}) {
		left = append(left, v.PackageName)
	}
	if !slices.Equal(left, []string{"alpha"}) {
		t.Errorf("left in the gates: %v, want alpha only (applied: %+v)", left, res.Applied)
	}
}
