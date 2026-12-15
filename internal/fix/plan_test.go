package fix

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/vulnetix/cli/v4/internal/scan"
)

func TestEditableManifestForMapsLockToSiblingManifest(t *testing.T) {
	groups := []scan.ManifestGroup{{Files: []string{"package.json", "package-lock.json"}}}
	require.Equal(t, "package.json", editableManifestFor("package-lock.json", groups))
	require.Equal(t, "package.json", editableManifestFor("package.json", groups))
}

func TestEditableManifestForLeavesLockWhenNoManifest(t *testing.T) {
	groups := []scan.ManifestGroup{{Files: []string{"package-lock.json"}}}
	// No sibling manifest to retarget to: keep the original.
	require.Equal(t, "package-lock.json", editableManifestFor("package-lock.json", groups))
}

func TestIsLockfile(t *testing.T) {
	require.True(t, isLockfile("package-lock.json"))
	require.True(t, isLockfile("a/b/yarn.lock"))
	require.False(t, isLockfile("package.json"))
	require.False(t, isLockfile("pom.xml"))
}

func TestBuildPlansFallsBackToLegacyRemediationFixVersion(t *testing.T) {
	batch := BuildPlans([]scan.EnrichedVuln{{
		VulnFinding: scan.VulnFinding{
			CveID:       "CVE-2024-0001",
			PackageName: "lodash",
			PackageVer:  "4.17.20",
			Ecosystem:   "npm",
			SourceFile:  "package.json",
		},
		Remediation: &scan.RemediationInfo{FixVersion: "4.17.21"},
	}}, []scan.ScopedPackage{{
		Name:       "lodash",
		Version:    "4.17.20",
		Ecosystem:  "npm",
		SourceFile: "package.json",
		IsDirect:   true,
	}}, nil, nil, Options{Strategy: StrategySafest, MaxMajorBump: 0})

	require.Len(t, batch.Plans, 1)
	require.False(t, batch.Plans[0].Skipped)
	require.Equal(t, "4.17.21", batch.Plans[0].TargetVer)
	require.Contains(t, batch.Plans[0].Reason, "legacy remediation")
}

// TestBuildPlansUsesTheAdvisoryRangeFix is the UAT finding F21: the
// advisories carried an affected range but no recommendation, sca and report
// printed "lodash -> 4.18.0", and fix said "no Safe-Harbour fix version
// available". The planner reads the range the way the report does, and takes
// the version that clears every advisory, not the lowest.
func TestBuildPlansUsesTheAdvisoryRangeFix(t *testing.T) {
	vuln := func(id, rng string) scan.EnrichedVuln {
		return scan.EnrichedVuln{VulnFinding: scan.VulnFinding{
			CveID: id, PackageName: "axios", PackageVer: "1.7.7", Ecosystem: "npm",
			SourceFile: "package-lock.json",
		}, AffectedRange: rng, VersionStatus: "affected", Confirmed: true}
	}
	batch := BuildPlans([]scan.EnrichedVuln{
		vuln("CVE-A", ">=1.0.0, <1.8.2"),
		vuln("CVE-B", ">=1.0.0, <1.12.0"),
	}, []scan.ScopedPackage{{
		Name: "axios", Version: "1.7.7", Ecosystem: "npm", SourceFile: "package-lock.json", IsDirect: true,
	}}, []scan.ManifestGroup{{Files: []string{"package.json", "package-lock.json"}}}, nil,
		Options{Strategy: StrategyStable, MaxMajorBump: 0})

	require.Len(t, batch.Plans, 1)
	require.False(t, batch.Plans[0].Skipped, batch.Plans[0].SkipReason)
	require.Equal(t, "1.12.0", batch.Plans[0].TargetVer)
}

func TestRemediationFallbackTargetPicksTheVersionThatClearsMost(t *testing.T) {
	target, decision := remediationFallbackTarget("1.7.7", []string{"1.8.2", "1.20.0", "1.12.0", "2.0.0"}, 0)
	require.False(t, decision.Skipped)
	require.Equal(t, "1.20.0", target)
}

// TestBuildPlansNeverInstallsFromAnSBOM is the UAT finding F22: a directory
// holding only sbom.spdx.json got "pip3 install -r sbom.spdx.json" planned.
func TestBuildPlansNeverInstallsFromAnSBOM(t *testing.T) {
	for _, file := range []string{"sbom.spdx.json", "app/bom.cdx.json"} {
		batch := BuildPlans([]scan.EnrichedVuln{{
			VulnFinding: scan.VulnFinding{CveID: "CVE-1", PackageName: "requests", PackageVer: "2.32.3", Ecosystem: "pypi", SourceFile: file},
			Remediation: &scan.RemediationInfo{FixVersion: "2.33.0"},
		}}, []scan.ScopedPackage{{Name: "requests", Version: "2.32.3", Ecosystem: "pypi", SourceFile: file}},
			nil, nil, Options{Strategy: StrategyStable, MaxMajorBump: 0})
		require.Len(t, batch.Plans, 1, file)
		p := batch.Plans[0]
		require.True(t, p.Skipped, file)
		require.Empty(t, p.Command, file)
		require.Contains(t, p.SkipReason, "not a package manifest", file)
	}
	require.True(t, IsInstallableManifest("requirements.txt"))
	require.True(t, IsInstallableManifest("web/package.json"))
	require.False(t, IsInstallableManifest("sbom.spdx.json"))
}

func TestRemediationFallbackTargetHonorsMajorGuardrail(t *testing.T) {
	target, decision := remediationFallbackTarget("1.0.0", []string{"2.0.0"}, 0)

	require.Empty(t, target)
	require.True(t, decision.Skipped)
}

func TestValidateStrategyAcceptsEveryListedStrategy(t *testing.T) {
	require.Equal(t, []string{"safest", "stable", "latest", "rolling"}, ValidStrategies())
	for _, name := range ValidStrategies() {
		got, err := ValidateStrategy(" " + strings.ToUpper(name) + " ")
		require.NoError(t, err, name)
		require.Equal(t, Strategy(name), got)
	}
	got, err := ValidateStrategy("")
	require.NoError(t, err)
	require.Equal(t, StrategyStable, got)
}

func TestValidateStrategyRejectsUnknownAndListsAllFour(t *testing.T) {
	_, err := ValidateStrategy("closest")
	require.Error(t, err)
	for _, name := range ValidStrategies() {
		require.Contains(t, err.Error(), name)
	}
	require.Equal(t, "safest, stable, latest or rolling", StrategyList())
}
