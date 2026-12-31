package cmd

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/vulnesis/cli/internal/pipeline"
)

// TestManifestWithoutALockIsListedNotClean: a package.json (composer.json,
// mix.exs, Package.swift, …) with no lock file was dropped, so the scan said
// CLEAN over dependencies it never looked at. They are listed without a
// version, and the range is never asked about as if it were one.
func TestManifestWithoutALockIsListedNotClean(t *testing.T) {
	noAPICalls(t)
	for name, body := range map[string]string{
		"package.json":  `{"name":"demo","version":"1.0.0","dependencies":{"left-pad-demo":"^1.3.0"}}`,
		"composer.json": `{"name":"acme/demo","require":{"acme/left-pad-demo":"^1.3"}}`,
	} {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			if err := os.WriteFile(filepath.Join(root, name), []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
			resetScanFamilyFlags(t, "sca")
			out, err := executeCommand(t, rootCmd, "sca", "--path", root, "--no-analytics", "--no-banner", "--no-progress")
			if err != nil {
				t.Fatalf("a missing lock file is not a failure, got: %v\n%s", err, out)
			}
			if len(lastSCAUnresolved) != 1 || !strings.Contains(lastSCAUnresolved[0], "left-pad-demo") {
				t.Errorf("the dependency should be reported as not checked, got %v", lastSCAUnresolved)
			}
			bom, err := os.ReadFile(filepath.Join(root, ".vulnesis", "sbom.cdx.json"))
			if err != nil {
				t.Fatal(err)
			}
			for _, want := range []string{"left-pad-demo", "vulnetix:version-range", "^1.3"} {
				if !strings.Contains(string(bom), want) {
					t.Errorf("the SBOM should hold %q", want)
				}
			}
			if strings.Contains(string(bom), "left-pad-demo@") {
				t.Error("a range must not be written as a version")
			}
		})
	}
}

// TestRulesThatDoNotCompileFailTheScan: the scan warned and exited 0, so a
// pipeline passed though no rule ran.
func TestRulesThatDoNotCompileFailTheScan(t *testing.T) {
	noAPICalls(t)
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "Dockerfile"), []byte("FROM scratch\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	err := runLocalScan(context.Background(), pipeline.Options{
		RootPath: root, Depth: 1, NoSCA: true, NoLicenses: true,
		PreloadedModules: map[string]string{"rules/broken.rego": "package vulnetix.rules.broken\n\nimport rego.v1\n\n" +
			"metadata := {\"id\": \"VNX-TEST-1\", \"kind\": \"oci\"}\n\nfindings contains data.vulnetix.missing.f(1)\n"},
	}, &outputConfig{prettyOnly: true}, pipeline.Discard())
	if err == nil || !strings.Contains(err.Error(), "rules did not run") {
		t.Fatalf("want an incomplete-scan error, got %v", err)
	}
	if code := ExitCode(err); code != ExitFailure {
		t.Errorf("exit code = %d, want %d: exit 3 is one pipelines may ignore", code, ExitFailure)
	}
}
