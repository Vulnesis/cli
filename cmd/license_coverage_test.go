package cmd

import (
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"testing"

	"github.com/vulnesis/cli/internal/gitctx"
	"github.com/vulnesis/cli/internal/license"
	"github.com/vulnesis/cli/internal/scan"
	"github.com/vulnesis/cli/pkg/vdb"
)

func TestFoundFiles(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows makes no statement about files")
	}
	root := t.TempDir()
	write := func(path string) {
		t.Helper()
		path = filepath.Join(root, path)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("{}"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(".git/HEAD")
	write("package-lock.json")
	write("web/yarn.lock")
	git := &gitctx.GitContext{RepoRootPath: root}
	found := func(sub string, depth int, change func(*scan.WalkOptions), read ...string) *vdb.CliScanCoverage {
		t.Helper()
		o := scan.WalkOptions{RootPath: filepath.Join(root, sub), MaxDepth: depth, Report: &scan.WalkReport{}}
		if _, err := scan.WalkForScanFiles(o); err != nil {
			t.Fatal(err)
		}
		if change != nil {
			change(&o)
		}
		return withFoundFiles(nil, &o, read, git)
	}

	first := found("", 3, nil, "package-lock.json")
	if first == nil || len(first.Walk) != 64 || !slices.Equal(first.Found, []string{"package-lock.json", "web/yarn.lock"}) {
		t.Fatalf("found %+v", first)
	}
	if sub := found("web", 3, nil); sub == nil || sub.Walk == first.Walk || !slices.Equal(sub.Found, []string{"web/yarn.lock"}) {
		t.Errorf("a scan of a subfolder: %+v", sub)
	}
	if deep := found("", 4, nil); deep == nil || deep.Walk == first.Walk {
		t.Errorf("another depth has the same walk: %+v", deep)
	}
	for name, got := range map[string]*vdb.CliScanCoverage{
		"a part could not be read":   found("", 3, func(o *scan.WalkOptions) { o.Report.Unreadable = true }),
		"ignored files are left out": found("", 3, func(o *scan.WalkOptions) { o.RespectGitignore = true }),
		"a file outside the walk":    found("", 3, nil, "node_modules/a/package.json"),
		"no walk":                    withFoundFiles(nil, nil, nil, git),
		"no repository":              withFoundFiles(nil, &scan.WalkOptions{RootPath: root, Report: &scan.WalkReport{Manifests: []string{filepath.Join(root, "go.mod")}}}, nil, nil),
	} {
		if got != nil {
			t.Errorf("%s: %+v, want nothing", name, got)
		}
	}
	if err := os.Remove(filepath.Join(root, "web", "yarn.lock")); err != nil {
		t.Fatal(err)
	}
	if later := found("", 3, nil, "package-lock.json"); later == nil || later.Walk != first.Walk || !slices.Equal(later.Found, []string{"package-lock.json"}) {
		t.Errorf("after a file was deleted: %+v", later)
	}
	write(".git/info/sparse-checkout")
	if got := found("", 3, nil); got != nil {
		t.Errorf("a sparse checkout: %+v, want nothing", got)
	}
	if err := os.Remove(filepath.Join(root, ".git/info/sparse-checkout")); err != nil {
		t.Fatal(err)
	}
	write(".gitmodules")
	if got := found("", 3, nil); got != nil {
		t.Errorf("a repository with submodules: %+v, want nothing", got)
	}
}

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
