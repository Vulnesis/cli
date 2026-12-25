package cmd

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/vulnesis/cli/internal/gitctx"
)

// What `vulnesis triage` decided by itself up to 0.6 is not sent with a scan, a person's
// decision is, also when the choice has the same name.
func TestScanSendsNoDecisionNobodyMade(t *testing.T) {
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, ".vulnesis"), 0o755); err != nil {
		t.Fatal(err)
	}
	const file = `version: "1"
findings:
  CVE-2099-0001:
    package: lodash
    status: affected
    action_response: will_not_fix
    decision: {choice: risk-accepted, reason: "no fix available, risk accepted by default", date: "2026-11-20T00:00:00Z"}
  CVE-2099-0002:
    package: lodash
    status: affected
    action_response: will_not_fix
    decision: {choice: risk-accepted, reason: "only used in the build", date: "2026-11-20T00:00:00Z"}
`
	if err := os.WriteFile(filepath.Join(root, ".vulnesis", "memory.yaml"), []byte(file), 0o600); err != nil {
		t.Fatal(err)
	}
	git := &gitctx.GitContext{RepoRootPath: root}
	sca, sarif := loadMemoryRecords(git), loadMemoryRecordsForSARIF(git)
	for id, want := range map[string]string{"CVE-2099-0001": "", "CVE-2099-0002": "will_not_fix"} {
		for _, hit := range []memoryHit{memoryMatchForFinding(sca, "lodash", id), memHitForRule(sarif, id)} {
			if hit.Status != "affected" || hit.ActionResponse != want {
				t.Errorf("%s: %+v, want %q", id, hit, want)
			}
		}
		if kept := sca[id].Decision != nil; kept != (want != "") {
			t.Errorf("%s: decision %+v", id, sca[id].Decision)
		}
	}
}
