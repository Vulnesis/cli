package fix

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/vulnesis/cli/internal/cdx"
	"github.com/vulnesis/cli/internal/scan"
	"github.com/vulnesis/cli/pkg/vdb"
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
	target, decision := remediationFallbackTarget("1.7.7", []string{"1.8.2", "1.20.0", "1.12.0", "2.0.0"}, 0,
		map[string][]string{"1.8.2": {"CVE-A"}, "1.20.0": {"CVE-B"}, "1.12.0": {"CVE-C"}, "2.0.0": {"CVE-D"}})
	require.False(t, decision.Skipped)
	require.Equal(t, "1.20.0", target)
	// 2.0.0 is beyond --max-major-bump 0: 1.20.0 is a partial fix, and the
	// advisory only 2.0.0 fixes is named as left open.
	require.Contains(t, decision.Note, "partial fix")
	require.Contains(t, decision.Note, "CVE-D")
	require.Contains(t, decision.Note, "2.0.0")
	require.NotContains(t, decision.Note, "CVE-B")

	// With no cap in the way the target is a complete fix and says nothing.
	target, decision = remediationFallbackTarget("1.7.7", []string{"1.8.2", "1.20.0"}, 0, map[string][]string{"1.8.2": {"CVE-A"}, "1.20.0": {"CVE-B"}})
	require.Equal(t, "1.20.0", target)
	require.Empty(t, decision.Note)
}

// A capped fallback plan carries the partial reason through BuildPlans.
func TestBuildPlansNamesTheAdvisoryAMajorCapLeavesOpen(t *testing.T) {
	root := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(root, "requirements.txt"), []byte("requests==1.7.7\n"), 0o644))
	pkg := scan.ScopedPackage{Name: "requests", Version: "1.7.7", Ecosystem: "pypi", SourceFile: "requirements.txt", IsDirect: true}
	vuln := func(id, fix string) scan.EnrichedVuln {
		return scan.EnrichedVuln{
			VulnFinding: scan.VulnFinding{CveID: id, PackageName: "requests", PackageVer: "1.7.7", Ecosystem: "pypi", SourceFile: "requirements.txt"},
			Remediation: &scan.RemediationInfo{FixVersion: fix},
		}
	}
	batch := BuildPlans([]scan.EnrichedVuln{vuln("CVE-B", "1.20.0"), vuln("CVE-D", "2.0.0")}, []scan.ScopedPackage{pkg},
		nil, nil, Options{Strategy: StrategyStable, MaxMajorBump: 0, Root: root})
	require.Len(t, batch.Plans, 1)
	p := batch.Plans[0]
	require.Equal(t, "1.20.0", p.TargetVer)
	require.Contains(t, p.Reason, "CVE-D")
	require.Contains(t, p.Reason, "partial fix")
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

// The manifest check was given the source file's base name, so it classified
// whatever file of that name the working directory held: a requirements file
// recognised by its content (deps/base.txt) was "not a package manifest" when
// fix ran from anywhere but the scan root. It is read at the scan root now.
func TestBuildPlansReadsTheManifestAtTheScanRoot(t *testing.T) {
	root := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(root, "deps"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(root, "deps", "base.txt"), []byte("requests==2.32.3\nflask==3.0.0\n"), 0o644))
	t.Chdir(t.TempDir()) // somewhere with no deps/base.txt

	plan := func(file string, opts Options) FixCandidate {
		batch := BuildPlans([]scan.EnrichedVuln{{
			VulnFinding: scan.VulnFinding{CveID: "CVE-1", PackageName: "requests", PackageVer: "2.32.3", Ecosystem: "pypi", SourceFile: file},
			Remediation: &scan.RemediationInfo{FixVersion: "2.33.0"},
		}}, []scan.ScopedPackage{{Name: "requests", Version: "2.32.3", Ecosystem: "pypi", SourceFile: file, IsDirect: true}},
			nil, nil, opts)
		require.Len(t, batch.Plans, 1)
		return batch.Plans[0]
	}
	p := plan("deps/base.txt", Options{Strategy: StrategyStable, Root: root})
	require.False(t, p.NotAManifest(), "deps/base.txt read from the working directory: %s", p.SkipReason)
	require.NotContains(t, p.SkipReason, "not a package manifest")

	// No file at all is no manifest, said without naming "." as the file.
	p = plan("", Options{Strategy: StrategyStable, Root: root})
	require.True(t, p.Skipped)
	require.True(t, p.NotAManifest())
	require.NotContains(t, p.SkipReason, ". is not")
	require.Contains(t, p.SkipReason, "no manifest is recorded")
}

func TestRemediationFallbackTargetHonorsMajorGuardrail(t *testing.T) {
	target, decision := remediationFallbackTarget("1.0.0", []string{"2.0.0"}, 0, nil)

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

func planLodash(s Strategy, direct bool, ins vdb.CliPackageInsight, more ...vdb.CliPackageInsight) FixCandidate {
	ins.Purl, ins.Name, ins.Ecosystem = "pkg:npm/lodash@4.17.20", "lodash", "npm"
	return BuildPlans([]scan.EnrichedVuln{{
		VulnFinding: scan.VulnFinding{CveID: "CVE-2024-0001", PackageName: "lodash", PackageVer: "4.17.20", Ecosystem: "npm", SourceFile: "package.json"},
		Remediation: &scan.RemediationInfo{FixVersion: "4.17.21"},
	}}, []scan.ScopedPackage{{Name: "lodash", Version: "4.17.20", Ecosystem: "npm", SourceFile: "package.json", IsDirect: direct}}, nil,
		append(more, ins), Options{Strategy: s, MaxMajorBump: 0}).Plans[0]
}

// The server could not check the package: "latest" plans nothing, and the other strategies still use
// the advisory's fix version and say so.
func TestBuildPlansOfAnUncheckedPackage(t *testing.T) {
	newest := []vdb.CliVersionStamp{{Version: "4.18.0"}}
	p := planLodash(StrategyLatest, true, vdb.CliPackageInsight{LatestVersions: newest, SafeHarbourUnavailable: "too-many-records"})
	require.True(t, p.Skipped)
	require.Empty(t, p.TargetVer)
	require.Equal(t, SkipUnavailable, p.SkipCause)
	require.Contains(t, p.SkipReason, "could not be checked")
	p = planLodash(StrategyLatest, true, vdb.CliPackageInsight{LatestVersions: newest})
	require.Equal(t, "4.18.0", p.TargetVer)
	require.Contains(t, p.SafetyNote, "no safety check was available for 4.18.0")
	p = planLodash(StrategyStable, true, vdb.CliPackageInsight{LatestVersions: newest, SafeHarbourUnavailable: "too-many-records"})
	require.Equal(t, "4.17.21", p.TargetVer)
	require.Contains(t, p.Reason, "legacy remediation")
	require.Equal(t, "no safety check was available for 4.17.21", p.SafetyNote)
	p = planLodash(StrategyStable, true, vdb.CliPackageInsight{SafeVersions: []vdb.CliSafeHarbourVersion{{Version: "4.17.20", VulnerabilityCount: 1}}})
	require.Equal(t, "4.17.21 is not among the versions that the server checked", p.SafetyNote)
}

func TestBuildPlansNeverTakesMalware(t *testing.T) {
	bad := func(v string) vdb.CliPackageInsight {
		return vdb.CliPackageInsight{LatestVersions: []vdb.CliVersionStamp{{Version: v}}, SafeVersions: []vdb.CliSafeHarbourVersion{{Version: v, IsMalware: true}}}
	}
	p := planLodash(StrategyLatest, true, bad("4.18.0"))
	require.True(t, p.Skipped)
	require.Empty(t, p.TargetVer, "neither the newest release nor the advisory's fix")
	require.Equal(t, SkipMalware, p.SkipCause)
	for _, s := range validStrategies {
		p = planLodash(s, true, bad("4.17.21")) // the advisory's fix version
		require.True(t, p.Skipped, string(s))
		require.Empty(t, p.TargetVer, string(s))
		require.Equal(t, SkipMalware, p.SkipCause, string(s))
	}

	// A command without a version would install the newest one: there is none to run by hand.
	for eco, command := range map[string]string{"npm": "npm", "golang": "go get", "cargo": "cargo update", "composer": "composer update", "rubygems": "bundle update", "pypi": "pip"} {
		file := map[string]string{"npm": "package.json", "golang": "go.mod", "cargo": "Cargo.toml", "composer": "composer.json", "rubygems": "Gemfile", "pypi": "requirements.txt"}[eco]
		plan := func(direct bool, safe ...vdb.CliSafeHarbourVersion) FixCandidate {
			return BuildPlans([]scan.EnrichedVuln{{VulnFinding: scan.VulnFinding{CveID: "CVE-2024-0001", PackageName: "acme", PackageVer: "1.0.0", Ecosystem: eco, SourceFile: file}}},
				[]scan.ScopedPackage{{Name: "acme", Version: "1.0.0", Ecosystem: eco, SourceFile: file, IsDirect: direct}}, nil,
				[]vdb.CliPackageInsight{{Purl: cdx.BuildLocalPurl("acme", "1.0.0", eco), Name: "acme", Ecosystem: eco, LatestVersions: []vdb.CliVersionStamp{{Version: "1.2.0"}}, SafeVersions: safe}},
				Options{Strategy: StrategyLatest, MaxMajorBump: 0}).Plans[0]
		}
		for _, direct := range []bool{true, false} {
			p := plan(direct, vdb.CliSafeHarbourVersion{Version: "1.2.0", IsMalware: true})
			require.Equal(t, SkipMalware, p.SkipCause, eco)
			require.Empty(t, p.Command, eco)
			require.True(t, p.NoCommand(), eco)
		}
		p := plan(true, vdb.CliSafeHarbourVersion{Version: "0.9.0", IsMalware: true}, vdb.CliSafeHarbourVersion{Version: "1.2.0"})
		require.Equal(t, "1.2.0", p.TargetVer, eco)
		require.Contains(t, p.Command, command, eco)
	}
	p = planLodash(StrategyStable, true, vdb.CliPackageInsight{SafeVersions: []vdb.CliSafeHarbourVersion{{Version: "4.18.0", IsMalware: true}, {Version: "4.17.21", VulnerabilityCount: 1}}})
	require.Equal(t, "4.17.21", p.TargetVer)
	require.Equal(t, "4.17.21 has 1 known vulnerability", p.SafetyNote)

	// A parent upgrade that would install a marked version, of the parent or of the package.
	fix := &vdb.CliTransitiveFix{Method: "parent-upgrade", ParentName: "app", ParentTarget: "3.0.1", ChildTarget: "4.17.21"}
	safe := vdb.CliPackageInsight{SafeVersions: []vdb.CliSafeHarbourVersion{{Version: "4.17.21"}}, TransitiveFix: fix}
	p = planLodash(StrategyStable, false, safe)
	require.Equal(t, "3.0.1", p.ParentTarget)
	parent := vdb.CliPackageInsight{Purl: "pkg:npm/app@3.0.0", Name: "app", Ecosystem: "npm", SafeVersions: []vdb.CliSafeHarbourVersion{{Version: "3.0.1", IsMalware: true}}}
	p = planLodash(StrategyStable, false, safe, parent)
	require.NotEqual(t, "3.0.1", p.ParentTarget)
	child := bad("4.17.21")
	child.TransitiveFix = fix
	p = planLodash(StrategyStable, false, child)
	require.True(t, p.Skipped)
	require.Empty(t, p.TargetVer)
}
