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

// A second run with other statements splits the parts of the first one again. No
// two entries may end up with the same bom-ref.
func TestApplyAgainGivesEveryPartItsOwnRef(t *testing.T) {
	bom := twoPackageBOM()
	Apply(bom, NewSet([]*Document{about(StatusNotAffected, Product{Purl: "pkg:npm/beta@2.0.0"})}))
	Apply(bom, NewSet([]*Document{about(StatusFixed, Product{Purl: "pkg:npm/alpha@1.0.0"})}))
	refs := map[string]bool{}
	for _, v := range bom.Vulnerabilities {
		if refs[v.BOMRef] {
			t.Errorf("bom-ref %s twice", v.BOMRef)
		}
		refs[v.BOMRef] = true
	}
	if len(refs) != 3 {
		t.Errorf("entries = %v", answers(bom))
	}
}

// Two statements about one image, each with its own reason for its own package.
func TestEachPackageKeepsItsOwnReason(t *testing.T) {
	statement := func(sub, impact string) Statement {
		return Statement{VulnID: "CVE-2024-1", Status: StatusNotAffected, ImpactStatement: impact,
			Products: []Product{{Purl: "pkg:oci/app", Subcomponents: []string{sub}}}}
	}
	bom := twoPackageBOM()
	res := Apply(bom, NewSet([]*Document{localDoc(
		statement("pkg:npm/alpha@1.0.0", "alpha is not loaded"),
		statement("pkg:npm/beta@2.0.0", "beta is not built"),
		statement("pkg:npm/delta@4.0.0", "delta is not there"),
	)}))
	reasons := map[string]string{}
	for _, v := range bom.Vulnerabilities {
		for _, a := range v.Affects {
			if v.Analysis != nil {
				reasons[a.Ref] = v.Analysis.Detail
			}
		}
	}
	if reasons["a"] != "alpha is not loaded" || reasons["b"] != "beta is not built" || reasons["c"] != "" {
		t.Errorf("reasons = %v", reasons)
	}
	if res.Unmatched != 1 {
		t.Errorf("unmatched = %d, want the one about delta", res.Unmatched)
	}
}

func TestAnImageAloneMatchesNoFinding(t *testing.T) {
	res := Apply(twoPackageBOM(), NewSet([]*Document{about(StatusNotAffected, Product{Purl: "pkg:oci/app"})}))
	if res.Suppressed != 0 || res.Unmatched != 1 || res.UnmatchedImages != 1 {
		t.Errorf("result = %+v", res)
	}
}

// A CycloneDX statement that lists versions is about those versions. One whose list
// cannot be read closes nothing, and says so.
func TestCycloneDXVersionsLimitAStatement(t *testing.T) {
	for _, c := range []struct {
		name, versions string
		closed         bool
		problems       int
	}{
		{"no list", `[]`, true, 0},
		{"this version", `[{"version":"1.0.0"}]`, true, 0},
		{"another version", `[{"version":"2.0.0","status":"unaffected"}]`, false, 0},
		{"a range", `[{"range":"vers:npm/>=1.0.0"}]`, false, 1},
		{"this version and a range", `[{"version":"1.0.0"},{"range":"vers:npm/>=2.0.0"}]`, true, 1},
		{"the versions that are affected", `[{"version":"1.0.0","status":"affected"}]`, false, 1},
	} {
		doc, err := parseCDXVEX([]byte(`{"bomFormat":"CycloneDX","specVersion":"1.7",
			"components":[{"type":"library","bom-ref":"a","name":"alpha","version":"1.0.0","purl":"pkg:npm/alpha@1.0.0"}],
			"vulnerabilities":[{"id":"CVE-2024-1","analysis":{"state":"not_affected","detail":"not built in"},
			"affects":[{"ref":"a","versions":`+c.versions+`}]}]}`), "vendor.json")
		if err != nil {
			t.Fatal(err)
		}
		res := Apply(twoPackageBOM(), NewSet([]*Document{doc}))
		if got := res.Suppressed == 1; got != c.closed {
			t.Errorf("%s: closed = %v, want %v", c.name, got, c.closed)
		}
		if res.Suppressed == 1 && len(res.Applied[0].Packages) != 1 {
			t.Errorf("%s: reached %v", c.name, res.Applied[0].Packages)
		}
		if got := len(doc.Validate()); got != c.problems {
			t.Errorf("%s: %d problems, want %d: %v", c.name, got, c.problems, doc.Validate())
		}
	}
}

// A statement that names a package of the document and does not apply says why.
func TestWhyAStatementDidNotApply(t *testing.T) {
	for name, c := range map[string]struct {
		product         Product
		details, ranges int
	}{
		"a detail":                {Product{Purl: "pkg:deb/debian/curl@8.0-1?arch=amd64"}, 1, 0},
		"a detail, subcomponent":  {Product{Purl: "pkg:oci/app", Subcomponents: []string{"pkg:deb/debian/curl@8.0-1?arch=amd64"}}, 1, 0},
		"a range":                 {Product{Purl: "pkg:deb/debian/curl", Versions: []string{"<9"}}, 0, 1},
		"another version":         {Product{Purl: "pkg:deb/debian/curl@7.0-1"}, 0, 0},
		"another package":         {Product{Purl: "pkg:deb/debian/wget@8.0-1?arch=amd64"}, 0, 0},
		"a range that is outside": {Product{Purl: "pkg:npm/a", Versions: []string{"<1"}}, 0, 0},
	} {
		bom := &cdx.BOM{Vulnerabilities: []cdx.Vulnerability{{ID: "CVE-2024-1", Affects: []cdx.Affect{
			{Ref: "pkg:deb/debian/curl@8.0-1"}, {Ref: "pkg:npm/a@1.0.0"},
		}}}}
		res := Apply(bom, NewSet([]*Document{about(StatusNotAffected, c.product)}))
		if res.Suppressed != 0 || res.Unmatched != 1 || res.UnmatchedDetails != c.details || res.UnmatchedRanges != c.ranges {
			t.Errorf("%s: suppressed %d unmatched %d details %d ranges %d", name, res.Suppressed, res.Unmatched, res.UnmatchedDetails, res.UnmatchedRanges)
		}
	}
}
