package cmd

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/pflag"

	"github.com/vulnesis/cli/internal/cdx"
	"github.com/vulnesis/cli/internal/report"
	"github.com/vulnesis/cli/internal/scan"
	"github.com/vulnesis/cli/internal/scanopts"
)

// resetScanFlag puts one scan-family flag back to its default and unchanged,
// including a repeatable one, whose Set appends once it has been set.
func resetScanFlag(t *testing.T, name, flag string) {
	t.Helper()
	c, _, err := rootCmd.Find([]string{name})
	if err != nil {
		t.Fatal(err)
	}
	f := c.Flags().Lookup(flag)
	if f == nil {
		return
	}
	if sv, ok := f.Value.(pflag.SliceValue); ok {
		_ = sv.Replace(nil)
	} else if err := f.Value.Set(f.DefValue); err != nil {
		t.Fatalf("resetting %s --%s: %v", name, flag, err)
	}
	f.Changed = false
}

// TestExplainWithViewJSONStillFailsOnNothing: --view json switched stdout to
// the JSON report, which printed every finding and returned before the
// "nothing to explain" check, so an unknown target exited 0.
func TestExplainWithViewJSONStillFailsOnNothing(t *testing.T) {
	noAPICalls(t)
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "main.go"), []byte("package main\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	resetScanFamilyFlags(t, "sast")
	t.Cleanup(func() {
		resetScanFlag(t, "sast", "explain")
		resetScanFlag(t, "sast", "view")
	})
	out, err := executeCommand(t, rootCmd, "sast", "--path", root, "--explain", "NOPE", "--view", "json",
		"--no-analytics", "--no-banner", "--no-progress")
	if err == nil || !strings.Contains(err.Error(), "nothing to explain") {
		t.Fatalf("want 'nothing to explain', got %v\n%s", err, out)
	}
}

// TestUnresolvedDoesNotLeakIntoTheNextScan: lastSCAUnresolved was reset only
// inside the SCA branch, so a sast run after an sca run in one process (the
// language server, tests) reported the sca run's packages as not checked.
func TestUnresolvedDoesNotLeakIntoTheNextScan(t *testing.T) {
	noAPICalls(t)
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "vcpkg.json"), []byte(`{"name":"demo","version":"0.1.0","dependencies":[{"name":"fmt","version>=":"11.0.2"}]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "main.go"), []byte("package main\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	resetScanFamilyFlags(t, "sca")
	if out, err := executeCommand(t, rootCmd, "sca", "--path", root, "--no-analytics", "--no-banner", "--no-progress"); err != nil {
		t.Fatalf("sca: %v\n%s", err, out)
	}
	if len(lastSCAUnresolved) == 0 {
		t.Fatal("the sca run should have recorded fmt as unresolved")
	}
	resetScanFamilyFlags(t, "sast")
	t.Cleanup(func() { resetScanFlag(t, "sast", "view") })
	out, err := executeCommand(t, rootCmd, "sast", "--path", root, "--view", "json", "--no-analytics", "--no-banner", "--no-progress")
	if err != nil {
		t.Fatalf("sast: %v\n%s", err, out)
	}
	if len(lastSCAUnresolved) != 0 || len(lastSCAUnchecked) != 0 {
		t.Errorf("a sast run must not carry the sca run's packages: unresolved=%v unchecked=%v", lastSCAUnresolved, lastSCAUnchecked)
	}
	if strings.Contains(out, "\"unresolved\"") {
		t.Errorf("sast JSON must have no meta.unresolved:\n%s", out)
	}
}

func TestUnresolvedOnlyNoteCountsUniquePackages(t *testing.T) {
	pkgs := []scan.ScopedPackage{
		{Name: "fmt", Ecosystem: "conan", Version: ">=11", SourceFile: "vcpkg.json"},
		{Name: "fmt", Ecosystem: "conan", Version: ">=11", SourceFile: "sub/vcpkg.json"},
		{Name: "spdlog", Ecosystem: "conan", SourceFile: "vcpkg.json"},
	}
	note := unresolvedOnlyNote(pkgs)
	if !strings.Contains(note, "none of the 2 dependencies") || !strings.Contains(note, "lock file") {
		t.Errorf("note = %q", note)
	}
	if one := unresolvedOnlyNote(pkgs[2:]); !strings.Contains(one, "the 1 dependency ") {
		t.Errorf("one dependency is singular: %q", one)
	}
	ctr := unresolvedOnlyNote([]scan.ScopedPackage{
		{Name: "alpine", Ecosystem: "docker", Version: "latest", SourceFile: "Dockerfile"},
		{Name: "curl", Ecosystem: "apk", SourceFile: "Dockerfile"},
	})
	if strings.Contains(ctr, "lock file") || !strings.Contains(ctr, "image tags") {
		t.Errorf("a container-only run gets container advice: %q", ctr)
	}
}

// TestNothingCheckedIsNotPublishedToCodeScanning: an empty SCA SARIF upload
// closes every open dependency alert though no package was looked at.
func TestNothingCheckedIsNotPublishedToCodeScanning(t *testing.T) {
	kinds := []string{"sast", "sca"}
	var w bytes.Buffer
	none := report.Report{Meta: report.Meta{ScannedPackages: 2, Unresolved: []string{"fmt", "spdlog"}}}
	if got := scaPublishableKinds(kinds, none, &w); len(got) != 1 || got[0] != "sast" || !strings.Contains(w.String(), "not published") {
		t.Errorf("nothing checked: kinds=%v note=%q", got, w.String())
	}
	some := report.Report{Meta: report.Meta{ScannedPackages: 3, Unresolved: []string{"fmt"}}}
	if got := scaPublishableKinds(kinds, some, &w); len(got) != 2 {
		t.Errorf("a partial check still publishes: %v", got)
	}
	if got := scaPublishableKinds(kinds, report.Report{}, &w); len(got) != 2 {
		t.Errorf("no packages at all still publishes (it closes alerts on removed dependencies): %v", got)
	}
}

// TestReplayOfAStoredScan: --view json over a stored scan with no findings
// printed nothing to stdout, and the packages the scan never looked up were
// not stored, so the replay read clean.
func TestReplayOfAStoredScan(t *testing.T) {
	write := func(t *testing.T, bom *cdx.BOM) string {
		root := t.TempDir()
		if err := os.MkdirAll(filepath.Join(root, ".vulnetix"), 0o755); err != nil {
			t.Fatal(err)
		}
		data, _ := json.Marshal(bom)
		if err := os.WriteFile(filepath.Join(root, ".vulnetix", "sbom.cdx.json"), data, 0o644); err != nil {
			t.Fatal(err)
		}
		return root
	}
	saved := activeSurface
	t.Cleanup(func() { activeSurface = saved })

	bom := &cdx.BOM{BOMFormat: "CycloneDX", SpecVersion: "1.6", Version: 1,
		Components: []cdx.Component{{Type: "library", BOMRef: "pkg:npm/a@1.0.0", Name: "a", Version: "1.0.0", Purl: "pkg:npm/a@1.0.0"}}}
	root := write(t, bom)
	activeSurface = scanopts.Surface{}
	activeSurface.Display.View = report.ViewJSON
	out := captureStdout(t, func() {
		if err := LoadFromMemory(root, false, false, false); err != nil {
			t.Fatal(err)
		}
	})
	var doc map[string]any
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatalf("--view json must print one JSON document, got %q: %v", out, err)
	}

	stampUnresolved(bom, []string{"fmt@>=11,<12"})
	if got := storedUnresolved(bom); len(got) != 1 || got[0] != "fmt@>=11,<12" {
		t.Fatalf("round trip: %v", got)
	}
	stampUnresolved(bom, []string{"fmt@>=11,<12", "spdlog"})
	n := 0
	for _, p := range bom.Metadata.Properties {
		if p.Name == unresolvedProperty {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("a rescan replaces the property, got %d", n)
	}
	root = write(t, bom)
	out = captureStdout(t, func() {
		if err := LoadFromMemory(root, false, false, false); err != nil {
			t.Fatal(err)
		}
	})
	if !strings.Contains(out, "spdlog") || !strings.Contains(out, "unresolved") {
		t.Errorf("the replay must carry meta.unresolved:\n%s", out)
	}
	activeSurface.Display.View = report.ViewPlain
	out = captureStdout(t, func() {
		if err := LoadFromMemory(root, false, false, false); err != nil {
			t.Fatal(err)
		}
	})
	if strings.Contains(out, "CLEAN") || !strings.Contains(out, "NOT CHECKED") {
		t.Errorf("a replay over unresolved packages is not clean:\n%s", out)
	}
	stampUnresolved(bom, nil)
	if storedUnresolved(bom) != nil {
		t.Error("no unresolved packages removes the property")
	}
}
