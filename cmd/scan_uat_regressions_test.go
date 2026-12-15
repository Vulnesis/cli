package cmd

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/vulnetix/cli/v4/internal/cdx"
	"github.com/vulnetix/cli/v4/internal/report"
	"github.com/vulnetix/cli/v4/internal/sast"
	"github.com/vulnetix/cli/v4/internal/scan"
)

// TestSCAWithOnlyUnresolvedVersionsMakesNoAPICall is the cpp-vcpkg UAT case:
// every dependency is a range, none is queried, and the empty round-trip came
// back as "cli.sca was unavailable (check credentials…)", exit 1. The API is a
// closed port, so an attempt to call it fails the test.
func TestSCAWithOnlyUnresolvedVersionsMakesNoAPICall(t *testing.T) {
	noAPICalls(t)
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "vcpkg.json"), []byte(`{
  "name": "demo", "version": "0.1.0",
  "dependencies": [ { "name": "fmt", "version>=": "11.0.2" }, { "name": "spdlog", "version>=": "1.14.1" } ]
}`), 0o644); err != nil {
		t.Fatal(err)
	}
	resetScanFamilyFlags(t, "sca")
	out, err := executeCommand(t, rootCmd, "sca", "--path", root, "--no-analytics", "--no-banner", "--no-progress")
	if err != nil {
		t.Fatalf("sca over only unresolved versions should succeed, got: %v\n%s", err, out)
	}
	if strings.Contains(out, "cli.sca was unavailable") || strings.Contains(out, "check credentials") {
		t.Errorf("no API call is warranted and none should be blamed:\n%s", out)
	}
	if !strings.Contains(out, "has a resolved version") {
		t.Errorf("the run should say why nothing was checked:\n%s", out)
	}
}

// TestScanFamilyRefusesAMissingPath: a typo in --path used to print CLEAN and
// exit 0, then fail writing .vulnetix/ under it.
func TestScanFamilyRefusesAMissingPath(t *testing.T) {
	noAPICalls(t)
	missing := filepath.Join(t.TempDir(), "nope")
	for _, name := range []string{"iac", "sast", "sca"} {
		resetScanFamilyFlags(t, name)
		out, err := executeCommand(t, rootCmd, name, "--path", missing, "--no-analytics", "--no-banner", "--no-progress")
		if err == nil || !strings.Contains(err.Error(), "no such file or directory") {
			t.Errorf("%s --path <missing>: want a no-such-path error, got %v\n%s", name, err, out)
		}
		if strings.Contains(out, "CLEAN") {
			t.Errorf("%s --path <missing> must not claim CLEAN:\n%s", name, out)
		}
	}
}

// TestUnknownRuleIDIsAnError: single-rule mode with no such rule ran nothing
// and said CLEAN.
func TestUnknownRuleIDIsAnError(t *testing.T) {
	noAPICalls(t)
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "main.go"), []byte("package main\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	resetScanFamilyFlags(t, "sast")
	t.Cleanup(func() { _ = sastCmd.Flags().Set("rule-id", "") })
	out, err := executeCommand(t, rootCmd, "sast", "--path", root, "--rule-id", "VNX-DOES-NOT-EXIST",
		"--no-analytics", "--no-banner", "--no-progress")
	if err == nil || !strings.Contains(err.Error(), "VNX-DOES-NOT-EXIST") {
		t.Fatalf("want an unknown-rule error, got %v\n%s", err, out)
	}
}

func TestOutputFileErrorNamesEveryKind(t *testing.T) {
	_, err := parseOutputFlags([]string{"e.json"})
	if err == nil {
		t.Fatal("e.json has no kind and must be refused")
	}
	for _, want := range []string{".cdx.json", ".sarif", ".report.json"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error should name %s: %v", want, err)
		}
	}
}

// TestViewJSONSelectsTheJSONReport: --view json was advertised and drew the
// text view.
func TestViewJSONSelectsTheJSONReport(t *testing.T) {
	cfg, _ := parseOutputFlags(nil)
	if err := applyJSONView(cfg, "json"); err != nil || cfg.stdoutFmt != "json-report" || cfg.prettyOnly {
		t.Fatalf("--view json should select json-report: %+v %v", cfg, err)
	}
	cfg, _ = parseOutputFlags([]string{"json-sarif"})
	if err := applyJSONView(cfg, "json"); err == nil {
		t.Fatal("--view json with another stdout format is a conflict")
	}
	cfg, _ = parseOutputFlags(nil)
	if err := applyJSONView(cfg, "plain"); err != nil || cfg.stdoutFmt != "" {
		t.Fatalf("another view changes nothing: %+v %v", cfg, err)
	}
}

// TestRunSARIFCarriesEveryScanner: -o out.sarif on sca wrote nothing and
// -o json-sarif printed zero results, because only the rule engine's findings
// were written.
func TestRunSARIFCarriesEveryScanner(t *testing.T) {
	scaLog := sast.BuildSARIF(nil, nil, "test")
	scaLog.Runs[0].Results = append(scaLog.Runs[0].Results, sast.SARIFResult{RuleID: "CVE-2025-0001"})
	sast.SetCategory(scaLog, "sca")

	if got := runSARIF(scaLog, nil, t.TempDir()); len(got.Runs) != 1 || len(got.Runs[0].Results) != 1 {
		t.Fatalf("an sca run's SARIF should carry its findings: %+v", got.Runs)
	}
	code := &sast.SASTReport{Findings: []sast.Finding{{RuleID: "VNX-1", ArtifactURI: "a.go", StartLine: 1, Severity: "high"}}}
	got := runSARIF(scaLog, code, t.TempDir())
	if len(got.Runs) != 2 {
		t.Fatalf("a scan should write one run per scanner, got %d", len(got.Runs))
	}
	if len(scaLog.Runs) != 1 {
		t.Fatal("runSARIF must not modify the SCA log it was given")
	}
}

// TestStoredReportReplaysTheScan is the npm-lock UAT case: the scan said
// 37 advisories, 2 need action (lodash weaponized); the replay of the BOM it
// wrote said 73 advisories, lodash CAN WAIT, and every package transitive,
// because the BOM kept no aliases, exploit intelligence or direct-ness.
func TestStoredReportReplaysTheScan(t *testing.T) {
	pkg := scan.ScopedPackage{Name: "lodash", Version: "4.17.21", Ecosystem: "npm", SourceFile: "package-lock.json", IsDirect: true}
	mk := func(id string, aliases ...string) (scan.VulnFinding, scan.EnrichedVuln) {
		v := scan.VulnFinding{CveID: id, PackageName: "lodash", PackageVer: "4.17.21", Ecosystem: "npm", SourceFile: "package-lock.json", Aliases: aliases}
		ev := scan.EnrichedVuln{VulnFinding: v, AffectedRange: ">=4.0.0, <4.17.23", VersionStatus: "affected", MaxSeverity: "critical",
			ExploitIntel: &scan.ExploitSummary{ExploitCount: 3, HasWeaponized: true, HighestMaturity: "weaponized"}}
		return v, ev
	}
	v1, e1 := mk("CVE-2025-13465", "GHSA-xxjr-mmjv-4gpg")
	v2, e2 := mk("GHSA-xxjr-mmjv-4gpg", "CVE-2025-13465")
	bom := cdx.BuildFromLocalScan([]cdx.LocalScanResult{{
		File:     scan.DetectedFile{RelPath: "package-lock.json"},
		Packages: []scan.ScopedPackage{pkg},
		Vulns:    []scan.VulnFinding{v1, v2}, EnrichedVulns: []scan.EnrichedVuln{e1, e2},
	}}, "1.7", nil, nil)

	// Through the file, as report reads it.
	data, err := json.Marshal(bom)
	if err != nil {
		t.Fatal(err)
	}
	var back cdx.BOM
	if err := json.Unmarshal(data, &back); err != nil {
		t.Fatal(err)
	}
	comps := map[string]cdx.Component{}
	for _, c := range back.Components {
		comps[c.BOMRef] = c
	}
	var vulns []scan.EnrichedVuln
	for i := range back.Vulnerabilities {
		if ev := cdxToEnrichedVuln(&back.Vulnerabilities[i], comps); ev != nil {
			vulns = append(vulns, *ev)
		}
	}
	rep := report.Build(report.Input{Vulns: vulns, Groups: buildGroupsFromMemory(vulns, comps)})
	if len(rep.Packages) != 1 {
		t.Fatalf("want one package, got %d", len(rep.Packages))
	}
	p := rep.Packages[0]
	if len(p.Advisories) != 1 {
		t.Errorf("the CVE and the GHSA naming each other should fold into one row, got %d", len(p.Advisories))
	}
	if !p.Direct {
		t.Error("a direct dependency should replay as direct")
	}
	if p.Group != report.GroupAction {
		t.Errorf("a weaponized, affected advisory needs action on replay too, got %v", p.Group)
	}
}
