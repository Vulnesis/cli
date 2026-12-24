package cdx

import (
	"strings"
	"testing"
)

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

func shape(vulns []Vulnerability) string {
	var out []string
	for _, v := range vulns {
		var refs []string
		for _, a := range v.Affects {
			refs = append(refs, a.Ref)
		}
		state := "open"
		if v.Analysis != nil {
			state = v.Analysis.State
		}
		out = append(out, v.BOMRef+"["+strings.Join(refs, "+")+"]"+state)
	}
	return strings.Join(out, " ")
}

// The file on disk holds the parts an earlier scan split an entry into. The whole
// entry, read again from the seed, adds only what the parts do not have.
func TestMergeRecognisesTheParts(t *testing.T) {
	onDisk := func() *BOM {
		return &BOM{Vulnerabilities: []Vulnerability{
			{ID: "CVE-1", BOMRef: "v1", Affects: []Affect{{Ref: "a"}}},
			{ID: "CVE-1", BOMRef: "v1#vex-2", Affects: []Affect{{Ref: "b"}}, Analysis: &Analysis{State: "not_affected"}},
		}}
	}
	for _, c := range []struct {
		incoming Vulnerability
		want     string
	}{
		{Vulnerability{ID: "CVE-1", BOMRef: "v1", Affects: []Affect{{Ref: "a"}, {Ref: "b"}}}, "v1[a]open v1#vex-2[b]not_affected"},
		{Vulnerability{ID: "CVE-1", BOMRef: "v1", Affects: []Affect{{Ref: "b"}, {Ref: "c"}}}, "v1[a]open v1#vex-2[b]not_affected v1#vex-3[c]open"},
		{Vulnerability{ID: "CVE-1", BOMRef: "other", Affects: []Affect{{Ref: "a"}}}, "v1[a]open v1#vex-2[b]not_affected other[a]open"},
		{Vulnerability{ID: "CVE-2", BOMRef: "v1", Affects: []Affect{{Ref: "a"}}}, "v1[a]open v1#vex-2[b]not_affected v1[a]open"},
	} {
		got := MergeBOMs(onDisk(), &BOM{Vulnerabilities: []Vulnerability{c.incoming}})
		if s := shape(got.Vulnerabilities); s != c.want {
			t.Errorf("merged %+v:\n got %s\nwant %s", c.incoming, s, c.want)
		}
	}
}

// An overlay's analysis reaches the packages the overlay names, in whichever entry
// they are, and no others.
func TestOverlayAnalysisStaysOnItsPackages(t *testing.T) {
	doc := func() *BOM {
		return &BOM{SpecVersion: "1.7", Vulnerabilities: []Vulnerability{
			{ID: "CVE-1", BOMRef: "v1", Affects: []Affect{{Ref: "a"}, {Ref: "b"}}},
			{ID: "CVE-1", BOMRef: "v1#vex-2", Affects: []Affect{{Ref: "c"}}},
		}}
	}
	for refs, want := range map[string]string{
		"a":     "v1[a]not_affected v1#vex-2[c]open v1#vex-3[b]open",
		"a b":   "v1[a+b]not_affected v1#vex-2[c]open",
		"b c":   "v1[b]not_affected v1#vex-2[c]not_affected v1#vex-3[a]open",
		"a b d": "v1[a+b]not_affected v1#vex-2[c]open [d]not_affected",
	} {
		target := Vulnerability{ID: "CVE-1", Analysis: &Analysis{State: "not_affected"}}
		for _, r := range strings.Fields(refs) {
			target.Affects = append(target.Affects, Affect{Ref: r})
		}
		b := doc()
		if err := ApplyOverlay(b, Overlay{Path: "o.json", BOM: &BOM{SpecVersion: "1.7", Vulnerabilities: []Vulnerability{target}}}); err != nil {
			t.Fatal(err)
		}
		if got := shape(b.Vulnerabilities); got != want {
			t.Errorf("overlay for %s:\n got %s\nwant %s", refs, got, want)
		}
	}
}
