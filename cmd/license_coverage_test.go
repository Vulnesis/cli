package cmd

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/vulnesis/cli/internal/gitctx"
	"github.com/vulnesis/cli/internal/license"
)

func TestLicenseCoverage(t *testing.T) {
	root := t.TempDir()
	sub := filepath.Join(root, "web")
	if err := os.MkdirAll(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{filepath.Join(root, "go.mod"), filepath.Join(sub, "package-lock.json")} {
		if err := os.WriteFile(f, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	git := &gitctx.GitContext{RepoRootPath: root}
	lodash := license.PackageLicense{PackageName: "lodash", PackageVersion: "4.17.21", Ecosystem: "npm", SourceFile: "./package-lock.json"}
	scoped := license.PackageLicense{PackageName: "@a/b", PackageVersion: "1.0.0", Ecosystem: "npm", SourceFile: filepath.Join(sub, "package-lock.json")}

	got := licenseCoverage([]license.PackageLicense{lodash, scoped, lodash}, sub, git)
	if got == nil || !slices.Equal(got.Manifests, []string{"web/package-lock.json"}) || !slices.Equal(got.Packages, []string{"pkg:npm/@a/b@1.0.0", "pkg:npm/lodash@4.17.21"}) {
		t.Errorf("a scan of a subfolder: %+v", got)
	}
	lost := lodash
	lost.SourceFile = "gone/package-lock.json"
	if got := licenseCoverage([]license.PackageLicense{lodash, lost}, sub, git); got != nil {
		t.Errorf("a file that cannot be found: %+v, want nothing", got)
	}
	outside := scoped
	outside.SourceFile = filepath.Join(root, "go.mod")
	if got := licenseCoverage([]license.PackageLicense{outside}, sub, &gitctx.GitContext{RepoRootPath: sub}); got != nil {
		t.Errorf("a file outside the repository: %+v, want nothing", got)
	}
	if got := licenseCoverage(nil, sub, git); got != nil {
		t.Errorf("no packages: %+v, want nothing", got)
	}
}
