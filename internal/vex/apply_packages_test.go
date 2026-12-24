package vex

import (
	"slices"
	"strings"
	"testing"

	"github.com/vulnesis/cli/internal/cdx"
)

func twoPackageBOM() *cdx.BOM {
	return &cdx.BOM{
		Components: []cdx.Component{
			{BOMRef: "a", Name: "alpha", Version: "1.0.0", Purl: "pkg:npm/alpha@1.0.0"},
			{BOMRef: "b", Name: "beta", Version: "2.0.0", Purl: "pkg:npm/beta@2.0.0"},
			{BOMRef: "c", Name: "gamma", Version: "3.0.0"},
		},
		Vulnerabilities: []cdx.Vulnerability{{
			ID: "CVE-2024-1", BOMRef: "v1", Affects: []cdx.Affect{{Ref: "a"}, {Ref: "b"}, {Ref: "c"}},
			Properties: []cdx.Property{{Name: "made", Value: "elsewhere"}},
		}},
	}
}

func about(status Status, products ...Product) *Document {
	return localDoc(Statement{VulnID: "CVE-2024-1", Status: status, Justification: "component_not_present", Products: products})
}

// answers renders each entry as its refs and its state.
func answers(bom *cdx.BOM) []string {
	var out []string
	for _, v := range bom.Vulnerabilities {
		var refs []string
		for _, a := range v.Affects {
			refs = append(refs, a.Ref)
		}
		state := "open"
		if v.Analysis != nil {
			state = v.Analysis.State
		}
		out = append(out, strings.Join(refs, "+")+" "+state)
	}
	return out
}

// An entry has one analysis for all it affects. A statement about one of its packages is
// written on that package only.
func TestApplySplitsAnEntryByPackage(t *testing.T) {
	cases := []struct {
		name string
		docs []*Document
		want []string
	}{
		{"the second package", []*Document{about(StatusNotAffected, Product{Purl: "pkg:npm/beta@2.0.0"})}, []string{"a+c open", "b not_affected"}},
		{"a package known by name only", []*Document{about(StatusNotAffected, Product{ID: "gamma"})}, []string{"a+b open", "c not_affected"}},
		{"two answers", []*Document{about(StatusNotAffected, Product{Purl: "pkg:npm/alpha@1.0.0"}), about(StatusAffected, Product{Purl: "pkg:npm/beta@2.0.0"})},
			[]string{"a not_affected", "b exploitable", "c open"}},
		{"the whole document", []*Document{about(StatusNotAffected)}, []string{"a+b+c not_affected"}},
		{"none of them", []*Document{about(StatusNotAffected, Product{Purl: "pkg:npm/delta@1.0.0"})}, []string{"a+b+c open"}},
	}
	for _, tc := range cases {
		bom := twoPackageBOM()
		res := Apply(bom, NewSet(tc.docs))
		if got := answers(bom); !slices.Equal(got, tc.want) {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
		}
		if res.Total != len(bom.Vulnerabilities) || res.Suppressed+res.Effective != res.Total {
			t.Errorf("%s: counts %+v", tc.name, res)
		}
		refs := map[string]bool{}
		for _, v := range bom.Vulnerabilities {
			if refs[v.BOMRef] {
				t.Errorf("%s: bom-ref %q is used twice", tc.name, v.BOMRef)
			}
			refs[v.BOMRef] = true
			if v.Analysis == nil && len(v.Properties) != 1 {
				t.Errorf("%s: an open entry got properties: %+v", tc.name, v.Properties)
			}
		}

		// Merged into one document first, the same statements give the same answer.
		merged := twoPackageBOM()
		Apply(merged, NewSet([]*Document{localDoc(Merge(tc.docs)...)}))
		if got := answers(merged); !slices.Equal(got, tc.want) {
			t.Errorf("%s, merged: %v, want %v", tc.name, got, tc.want)
		}
		// And applying them again changes nothing.
		Apply(bom, NewSet(tc.docs))
		if got := answers(bom); !slices.Equal(got, tc.want) {
			t.Errorf("%s, applied twice: %v, want %v", tc.name, got, tc.want)
		}
	}
}

// The report names the package a statement reached, not the entry's first.
func TestApplyReportsTheMatchedPackages(t *testing.T) {
	res := Apply(twoPackageBOM(), NewSet([]*Document{about(StatusNotAffected, Product{Purl: "pkg:npm/beta@2.0.0"})}))
	if len(res.Applied) != 1 || res.Applied[0].Purl != "pkg:npm/beta@2.0.0" || len(res.Applied[0].Packages) != 1 {
		t.Fatalf("applied = %+v", res.Applied)
	}
	res = Apply(twoPackageBOM(), NewSet([]*Document{about(StatusNotAffected)}))
	if len(res.Applied) != 1 || len(res.Applied[0].Packages) != 3 {
		t.Fatalf("applied = %+v", res.Applied)
	}
}
