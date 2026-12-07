package ghainit

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRenderUsesVulnesisNames(t *testing.T) {
	out := Render(DefaultPolicy(), &Signals{}, Options{})
	if !strings.Contains(out, "\nname: Vulnesis Security\n") {
		t.Error("workflow is not named Vulnesis Security")
	}
	if strings.Contains(out, "Vulnetix/") || strings.Contains(out, "name: Vulnetix") {
		t.Error("workflow names a Vulnetix action or title")
	}
	if WorkflowPath != ".github/workflows/vulnesis.yml" {
		t.Errorf("WorkflowPath = %s", WorkflowPath)
	}
}

func TestRemoveLegacy(t *testing.T) {
	for name, tc := range map[string]struct {
		content string
		removed bool
	}{
		"old binary":   {"# Managed by `vulnetix gha init`. Edit .vulnetix/workflow.yaml and re-run it.\nname: Vulnetix Security\n", true},
		"old policy":   {"# Managed by `vulnesis gha init`. Edit .vulnetix/workflow.yaml and re-run it.\nname: Vulnetix Security\n", true},
		"hand-written": {"name: Vulnetix Security\n", false},
		"absent":       {"", false},
	} {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			path := filepath.Join(root, LegacyWorkflowPath)
			if tc.content != "" {
				if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte(tc.content), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			removed, err := RemoveLegacy(root)
			if err != nil || removed != tc.removed {
				t.Fatalf("RemoveLegacy = %v, %v; want %v", removed, err, tc.removed)
			}
			_, err = os.Stat(path)
			if exists := err == nil; exists != (tc.content != "" && !tc.removed) {
				t.Errorf("legacy file exists = %v", exists)
			}
		})
	}
}
