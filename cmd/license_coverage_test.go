package cmd

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"os/exec"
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
	run := func(args ...string) {
		t.Helper()
		c := exec.Command("git", append([]string{"-C", root, "-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false"}, args...)...)
		c.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_SYSTEM=/dev/null")
		if out, err := c.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v %s", args, err, out)
		}
	}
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

	run("init", "-q")
	if got := found("", 3, nil); got != nil {
		t.Errorf("no commit: %+v, want nothing", got)
	}
	run("add", ".")
	run("commit", "-qm", "a")
	first := found("", 3, nil, "package-lock.json")
	if first == nil || len(first.Walk) != 64 || !slices.Equal(first.Found, []string{"package-lock.json", "web/yarn.lock"}) {
		t.Fatalf("found %+v", first)
	}
	if sub := found("web", 3, nil); sub == nil || sub.Walk == first.Walk || !slices.Equal(sub.Found, first.Found) {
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
	// Not in the working tree, but in the commit: nobody knows whether it is deleted.
	if err := os.RemoveAll(filepath.Join(root, "web")); err != nil {
		t.Fatal(err)
	}
	if got := found("", 3, nil, "package-lock.json"); got != nil {
		t.Errorf("a file of the commit is missing: %+v, want nothing", got)
	}
	run("update-index", "--skip-worktree", "web/yarn.lock")
	if got := found("", 3, nil, "package-lock.json"); got != nil {
		t.Errorf("a file of the commit is left out: %+v, want nothing", got)
	}
	run("update-index", "--no-skip-worktree", "web/yarn.lock")
	run("checkout", "-q", "--", ".")
	// Moved to where the scan does not look: it is still named.
	at := "web/yarn.lock"
	for _, to := range []string{"s/a/b/c/yarn.lock", "vendor/yarn.lock"} {
		if err := os.MkdirAll(filepath.Join(root, filepath.Dir(to)), 0o755); err != nil {
			t.Fatal(err)
		}
		run("mv", at, to)
		run("commit", "-qm", "moved")
		at = to
		if got := found("", 3, nil, "package-lock.json"); got == nil || got.Walk != first.Walk || !slices.Equal(got.Found, []string{"package-lock.json", to}) {
			t.Errorf("moved to %s: %+v", to, got)
		}
	}
	run("rm", "-q", at)
	run("commit", "-qm", "deleted")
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

// TestWalkVersion fails when the files change that say which manifests a scan finds. When a scan finds
// other files than before, raise walkVersion; then write the new sum here.
func TestWalkVersion(t *testing.T) {
	const version, want = 1, "8afbe1057bcfcdba"
	h := sha256.New()
	for _, f := range []string{"../internal/scan/detector.go", "../internal/scan/walker.go", "../internal/ecosystems/locations.go", "../internal/ignore/gitignore.go"} {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		h.Write(b)
	}
	if got := hex.EncodeToString(h.Sum(nil))[:16]; got != want || walkVersion != version {
		t.Errorf("sum %s with version %d, want %s with %d: does a scan find other files now? Then raise walkVersion", got, walkVersion, want, version)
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
