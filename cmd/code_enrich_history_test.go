package cmd

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/vulnesis/cli/internal/report"
)

// A folder of the project can have the name that the history scan writes before a commit.
func TestAFolderNamedLikeHistoryIsNotACommit(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is not installed")
	}
	root := t.TempDir()
	git := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false"}, args...)...)
		cmd.Dir = root
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v: %s", args, err, out)
		}
	}
	git("init", "-q")
	git("commit", "-q", "--allow-empty", "-m", "one")

	cr := &report.CodeReport{}
	cr.Findings = append(cr.Findings, report.CodeFinding{Path: historyPrefix + "--output=written/a.txt", Line: 1})
	blameSecrets(cr, root)
	if f := cr.Findings[0]; f.InHistory || f.Commit != "" || f.Path != historyPrefix+"--output=written/a.txt" {
		t.Errorf("read as a commit: %+v", f)
	}
	if _, err := os.Stat(filepath.Join(root, "written")); err == nil {
		t.Error("the name reached git as an option")
	}
}
