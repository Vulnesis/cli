package cmd

import "testing"

// UAT: malscan -o json showed Title "pkgbuild", the detection's category.
func TestMalscanJSONTitleIsTheFindingNotItsCategory(t *testing.T) {
	res := &malscanResult{Findings: []malscanFinding{{
		RuleID: "MAL-1", Title: "pkgbuild", Category: "pkgbuild",
		Description: "Download-and-execute in build script\nmore detail",
	}}}
	got := malscanJSONView(res)["findings"].([]malscanFinding)
	if got[0].Title != "Download-and-execute in build script" {
		t.Errorf("Title = %q", got[0].Title)
	}
	if got[0].Category != "pkgbuild" || res.Findings[0].Title != "pkgbuild" {
		t.Error("category lost, or the result was mutated")
	}
}
