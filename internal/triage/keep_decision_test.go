package triage

import (
	"testing"

	"github.com/vulnesis/cli/internal/memory"
)

func TestKeepDecision(t *testing.T) {
	accepted := &memory.Decision{Choice: "[GH] Dismiss: Tolerable Risk", Reason: "only used in the build"}
	for _, c := range []struct {
		name       string
		was, now   string // status
		decision   *memory.Decision
		keep       bool
		wantStatus string
	}{
		{"accepted, still affected", "affected", "affected", accepted, true, "affected"},
		{"accepted, version data unclear", "affected", "under_investigation", accepted, true, "affected"},
		{"looked into, now affected", "under_investigation", "affected", accepted, true, "affected"},
		{"accepted, now cleared by its version", "affected", "not_affected", accepted, false, "not_affected"},
		{"a false positive stays one", "not_affected", "affected", accepted, true, "not_affected"},
		{"said fixed, still affected", "fixed", "affected", &memory.Decision{Choice: "[VEX] Fixed", Reason: "updated"}, false, "affected"},
		{"accepted, gone from one scan, back again", "fixed", "affected", accepted, false, "affected"},
		{"said fixed, version data unclear", "fixed", "under_investigation", &memory.Decision{Choice: "[VEX] Fixed", Reason: "updated"}, true, "fixed"},
		{"no decision", "affected", "affected", nil, false, "affected"},
		{"our own: not affected", "not_affected", "affected", &memory.Decision{Choice: "not-affected", Reason: "determined vulnerable_code_not_present by vulnetix provider"}, false, "affected"},
		{"our own: fixed", "fixed", "affected", &memory.Decision{Choice: "fix-applied", Reason: "fix applied"}, false, "affected"},
		{"our own: later", "affected", "affected", &memory.Decision{Choice: "deferred", Reason: "fix available will apply later"}, false, "affected"},
		{"a person's later", "affected", "affected", &memory.Decision{Choice: "deferred", Reason: "after the release"}, true, "affected"},
	} {
		f := &TriageFinding{Status: c.now, ActionResponse: "will_fix"}
		got := keepDecision(f, &memory.FindingRecord{Status: c.was, ActionResponse: "tolerable", Decision: c.decision})
		action := "will_fix"
		if c.keep {
			action = "tolerable"
		}
		if got != c.keep || f.Status != c.wantStatus || f.ActionResponse != action || (f.Decision != nil) != c.keep {
			t.Errorf("%s: kept %v, %+v", c.name, got, f)
		}
	}
	if keepDecision(&TriageFinding{}, nil) {
		t.Error("kept a decision of a finding never seen")
	}
}
