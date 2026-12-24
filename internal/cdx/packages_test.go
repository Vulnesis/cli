package cdx

import "testing"

// A seed entry that names several packages is taken over once.
func TestSeedEntryWithSeveralPackagesIsTakenOnce(t *testing.T) {
	seed := &BOM{BOMFormat: "CycloneDX", SpecVersion: "1.7", Vulnerabilities: []Vulnerability{
		{ID: "CVE-1", Affects: []Affect{{Ref: "a"}, {Ref: "b"}}, Analysis: &Analysis{State: "not_affected"}},
		{ID: "CVE-1", Affects: []Affect{{Ref: "b"}, {Ref: "c"}}},
	}}
	got := BuildFromLocalScan(nil, "1.7", nil, seed).Vulnerabilities
	if len(got) != 2 || len(got[0].Affects) != 2 || len(got[1].Affects) != 1 || got[1].Affects[0].Ref != "c" || got[1].Analysis != nil {
		t.Errorf("entries = %+v", got)
	}
}

// An overlay that names a package is written on that package's entry.
func TestOverlayFindsTheEntryOfItsPackage(t *testing.T) {
	vulns := []Vulnerability{{ID: "CVE-1", Affects: []Affect{{Ref: "a"}}}, {ID: "CVE-1", Affects: []Affect{{Ref: "b"}}}}
	for ref, want := range map[string]int{"a": 0, "b": 1, "c": -1} {
		if got := findVulnerabilityIndex(vulns, Vulnerability{ID: "CVE-1", Affects: []Affect{{Ref: ref}}}); got != want {
			t.Errorf("%s: entry %d, want %d", ref, got, want)
		}
	}
	if got := findVulnerabilityIndex(vulns, Vulnerability{ID: "CVE-1"}); got != 0 {
		t.Errorf("without a package: entry %d, want the first", got)
	}
}
