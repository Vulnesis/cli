package cmd

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/vulnetix/cli/v4/internal/scanopts"
)

// UAT regressions for cdx, bom, vex and report (the sbom report, F2-F24).

func resetCDXDepth(t *testing.T) {
	t.Helper()
	t.Cleanup(func() {
		_ = cdxCmd.Flags().Set("depth", "25")
		resetSBOMFlags(t)
	})
}

// F5: a nonexistent path was created, with .vulnetix/sbom.cdx.json inside it,
// and reported as an empty project with exit 0.
func TestCDXRefusesAPathThatDoesNotExist(t *testing.T) {
	resetSBOMFlags(t)
	resetCDXDepth(t)
	typo := filepath.Join(t.TempDir(), "typo-dir")
	_, err := executeCommand(t, rootCmd, "cdx", "--path", typo, "--no-aibom", "--no-cbom", "--no-analytics", "--no-banner")
	if err == nil || !strings.Contains(err.Error(), "does not exist") {
		t.Errorf("err = %v, want 'does not exist'", err)
	}
	if _, statErr := os.Stat(typo); !os.IsNotExist(statErr) {
		t.Errorf("cdx created the mistyped directory %s", typo)
	}

	file := filepath.Join(t.TempDir(), "package.json")
	if err := os.WriteFile(file, []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}
	resetSBOMFlags(t)
	if _, err := executeCommand(t, rootCmd, "cdx", "--path", file, "--no-aibom", "--no-cbom", "--no-analytics", "--no-banner"); err == nil ||
		!strings.Contains(err.Error(), "not a directory") {
		t.Errorf("file as path: err = %v, want 'not a directory'", err)
	}

	resetSBOMFlags(t)
	if _, err := executeCommand(t, rootCmd, "cdx", "--path", t.TempDir(), "--container-rootfs", typo,
		"--no-aibom", "--no-cbom", "--no-analytics", "--no-banner"); err == nil || !strings.Contains(err.Error(), "--container-rootfs") {
		t.Errorf("missing --container-rootfs: err = %v", err)
	}
}

// F6: --depth 0 and --depth -1 silently produced an empty SBOM.
func TestCDXRejectsADepthThatReadsNothing(t *testing.T) {
	for _, d := range []string{"0", "-1"} {
		resetSBOMFlags(t)
		resetCDXDepth(t)
		_, err := executeCommand(t, rootCmd, "cdx", "--path", t.TempDir(), "--depth", d,
			"--no-aibom", "--no-cbom", "--no-analytics", "--no-banner")
		if err == nil || !strings.Contains(err.Error(), "--depth") {
			t.Errorf("--depth %s: err = %v, want a refusal", d, err)
		}
	}
}

// F2/F3: scoped npm purls lost their %40 and Go module paths were escaped
// into one name (github.com%2Fgin-gonic%2Fgin).
func TestCDXWritesCanonicalPurls(t *testing.T) {
	resetSBOMFlags(t)
	resetCDXDepth(t)
	root := t.TempDir()
	files := map[string]string{
		"package.json": `{"name":"demo","version":"1.0.0","dependencies":{"@babel/core":"7.0.0"}}`,
		"go.mod":       "module example.com/demo\n\ngo 1.22\n\nrequire github.com/gin-gonic/gin v1.6.0\n",
	}
	for rel, body := range files {
		if err := os.WriteFile(filepath.Join(root, rel), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	out := filepath.Join(root, "out.cdx.json")
	if _, err := executeCommand(t, rootCmd, "cdx", "--path", root, "--output-file", out,
		"--no-aibom", "--no-cbom", "--no-licenses", "--no-analytics", "--no-banner"); err != nil {
		t.Fatalf("cdx: %v", err)
	}
	doc := readSBOM(t, out)
	var purls []string
	for _, c := range doc.Components {
		purls = append(purls, c.Purl)
	}
	joined := strings.Join(purls, " ")
	if !strings.Contains(joined, "pkg:npm/%40babel/core@7.0.0") {
		t.Errorf("scoped npm purl missing its %%40: %v", purls)
	}
	if !strings.Contains(joined, "pkg:golang/github.com/gin-gonic/gin@") {
		t.Errorf("golang purl not canonical: %v", purls)
	}
	if strings.Contains(joined, "%2F") || strings.Contains(joined, "pkg:npm/babel/") {
		t.Errorf("non-canonical purl written: %v", purls)
	}
}

// F12: bom merge -o json without --out printed a summary with written:"" and
// lost the merged document.
func TestBOMMergeJSONWithoutOutPrintsTheDocument(t *testing.T) {
	dir := t.TempDir()
	doc := func(name, purl string) string {
		p := filepath.Join(dir, name)
		body := `{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"components":[{"type":"library","bom-ref":"` + purl + `","name":"` + name + `","purl":"` + purl + `"}]}`
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}
	a, b := doc("a.cdx.json", "pkg:npm/a@1.0.0"), doc("b.cdx.json", "pkg:npm/b@1.0.0")
	t.Cleanup(func() {
		_ = bomMergeCmd.Flags().Set("output", "pretty")
		_ = bomMergeCmd.Flags().Set("out", "")
	})
	out, err := executeCommand(t, rootCmd, "bom", "merge", a, b, "-o", "json")
	if err != nil {
		t.Fatalf("merge: %v", err)
	}
	start := strings.Index(out, "{")
	if start < 0 {
		t.Fatalf("no JSON on stdout: %q", out)
	}
	var merged struct {
		BOMFormat  string                  `json:"bomFormat"`
		Components []struct{ Purl string } `json:"components"`
	}
	if err := json.Unmarshal([]byte(out[start:]), &merged); err != nil {
		t.Fatalf("stdout is not the merged document: %v\n%s", err, out)
	}
	if merged.BOMFormat != "CycloneDX" || len(merged.Components) != 2 {
		t.Errorf("merged = %+v", merged)
	}
}

// F14: vex ls --status bogus answered "No statements matched" with exit 0.
func TestVEXLsRejectsAnUnknownStatus(t *testing.T) {
	t.Cleanup(func() { _ = vexLsCmd.Flags().Set("status", "") })
	_, err := executeCommand(t, rootCmd, "vex", "ls", "--vex", t.TempDir(), "--status", "bogus")
	if err == nil || !strings.Contains(err.Error(), "not a VEX status") {
		t.Errorf("err = %v, want a refusal naming the vocabulary", err)
	}
}

// F19: report --explain for an unknown target printed nothing and exited 0.
func TestReportExplainOfAnUnknownTargetFails(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, ".vulnetix"), 0o755); err != nil {
		t.Fatal(err)
	}
	sbom := `{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,
"components":[{"type":"library","bom-ref":"pkg:npm/lodash@4.17.20","name":"lodash","version":"4.17.20","purl":"pkg:npm/lodash@4.17.20"}],
"vulnerabilities":[{"id":"CVE-2021-23337","affects":[{"ref":"pkg:npm/lodash@4.17.20"}],"ratings":[{"severity":"high"}]}]}`
	if err := os.WriteFile(filepath.Join(root, ".vulnetix", "sbom.cdx.json"), []byte(sbom), 0o644); err != nil {
		t.Fatal(err)
	}
	saved := activeSurface
	t.Cleanup(func() { activeSurface = saved })
	activeSurface = scanopts.Surface{Explain: "CVE-0000-0000"}
	err := LoadFromMemory(root, false, false, false)
	if err == nil || !strings.Contains(err.Error(), "nothing to explain") {
		t.Errorf("err = %v, want 'nothing to explain'", err)
	}
}
