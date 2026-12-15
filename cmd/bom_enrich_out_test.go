package cmd

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestBOMEnrichRefusesToOverwriteItsInput is the UAT finding: --out set to the
// input replaced an SPDX file with CycloneDX and exited 0.
func TestBOMEnrichRefusesToOverwriteItsInput(t *testing.T) {
	dir := t.TempDir()
	in := filepath.Join(dir, "in.spdx.json")
	if err := os.WriteFile(in, []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link.json")
	if err := os.Symlink(in, link); err != nil {
		t.Fatal(err)
	}
	t.Chdir(dir)
	for _, out := range []string{in, "in.spdx.json", "./in.spdx.json", link} {
		err := refuseOverwritingInput(in, out)
		if err == nil || !strings.Contains(err.Error(), "is the input document") {
			t.Errorf("--out %q: err = %v, want a refusal", out, err)
		}
	}
	for _, out := range []string{filepath.Join(dir, "out.cdx.json"), "other.json"} {
		if err := refuseOverwritingInput(in, out); err != nil {
			t.Errorf("--out %q refused: %v", out, err)
		}
	}
	if err := refuseOverwritingInput("-", "-"); err != nil {
		t.Errorf("stdin input refused: %v", err)
	}

	// The whole pass refuses before it reads, writes or contacts anything.
	_, err := runBOMEnrichPass(nil, BOMEnrichOptions{InputPath: in, OutPath: in, NoVulns: true})
	if err == nil {
		t.Fatal("runBOMEnrichPass overwrote its input")
	}
	if b, _ := os.ReadFile(in); string(b) != "{}" {
		t.Errorf("input changed: %q", b)
	}
}
