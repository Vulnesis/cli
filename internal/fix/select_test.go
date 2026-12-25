package fix

import (
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulnesis/cli/internal/scan"
)

func TestSelectManifestsTakesOneFile(t *testing.T) {
	root := t.TempDir()
	sub, other := filepath.Join("a", "package.json"), filepath.Join("b", "package.json")
	nested := filepath.Join("x", "a", "package.json")
	for name, c := range map[string]struct {
		manifest string
		scanned  []string // files without a plan
		plans    []string
		want     string
		err      string
	}{
		"path":                        {"a/package.json", nil, []string{sub, other, nested}, sub, ""},
		"path with a dot":             {"./a/package.json", nil, []string{sub, other}, sub, ""},
		"plan with a dot":             {"package.json", nil, []string{"./package.json", other}, "./package.json", ""},
		"absolute path":               {filepath.Join(root, "b", "package.json"), nil, []string{sub, other}, other, ""},
		"absolute path elsewhere":     {filepath.Join(filepath.Dir(root), "b", "package.json"), nil, []string{sub, other}, "", "did not match"},
		"the root file, also bare":    {"package.json", nil, []string{"package.json", sub}, "package.json", ""},
		"bare, one file":              {"package.json", []string{"go.mod"}, []string{sub}, sub, ""},
		"bare, several files":         {"package.json", nil, []string{sub, other}, "", "a" + string(filepath.Separator) + "package.json, b"},
		"bare, one without a finding": {"package.json", []string{other}, []string{sub}, "", "matches several files"},
		"the root has no finding":     {"package.json", []string{"package.json"}, []string{sub}, "", "did not match any fixable finding"},
		"root path is not bare":       {"./package.json", nil, []string{sub}, "", "did not match any fixable finding"},
		"no such file":                {"go.mod", nil, []string{sub}, "", "did not match any fixable finding"},
	} {
		var plans []FixCandidate
		for _, f := range c.plans {
			plans = append(plans, FixCandidate{SourceFile: f}, FixCandidate{SourceFile: f})
		}
		got, err := SelectManifests(plans, c.manifest, root, c.scanned)
		if c.err != "" {
			require.ErrorContains(t, err, c.err, name)
			continue
		}
		require.NoError(t, err, name)
		require.Len(t, got, 2, name)
		require.Equal(t, c.want, got[0].SourceFile, name)
	}
	got, err := SelectManifests([]FixCandidate{{SourceFile: sub}, {SourceFile: other}}, "", root, nil)
	require.NoError(t, err)
	require.Len(t, got, 2)
}

// BuildPlans keeps the plans of every file, so that SelectManifests knows them all.
func TestBuildPlansKeepsEveryManifest(t *testing.T) {
	vuln := func(file string) scan.EnrichedVuln {
		return scan.EnrichedVuln{VulnFinding: scan.VulnFinding{CveID: "CVE-1", PackageName: "foo", PackageVer: "1.0.0", Ecosystem: "npm", SourceFile: file},
			Remediation: &scan.RemediationInfo{FixVersion: "1.0.1"}}
	}
	batch := BuildPlans([]scan.EnrichedVuln{vuln("a/package.json"), vuln("b/package.json")}, nil, nil, nil, Options{Manifest: "package.json"})
	require.Len(t, batch.Plans, 2)
}
