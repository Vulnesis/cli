package fix

import (
	"context"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulnesis/cli/internal/scan"
	"github.com/vulnesis/cli/pkg/vdb"
)

func TestPackageNamesOfEachRegistry(t *testing.T) {
	good := map[string][]string{
		"npm":      {"lodash", "@types/node", "JSONStream", "lodash.merge", "_", "@a-b/c_d"},
		"pypi":     {"requests", "Zope.Interface", "typing_extensions", "a"},
		"golang":   {"golang.org/x/net", "gopkg.in/yaml.v3", "github.com/A/b-c/v2", "stdlib"},
		"cargo":    {"serde_json", "tokio"},
		"rubygems": {"rails", "net-http", "ruby_parser"},
		"composer": {"symfony/http-kernel", "php"},
		"maven":    {"org.example:tool", "org.example/tool"},
		"nuget":    {"Newtonsoft.Json"},
	}
	for eco, names := range good {
		for _, n := range names {
			require.Empty(t, FixCandidate{PackageName: n, Ecosystem: eco, TargetVer: "1.2.3"}.CommandProblem(), "%s %s", eco, n)
		}
		for _, n := range []string{"two words", "-dash", "two\nlines", " a", "a,b"} {
			require.NotEmpty(t, FixCandidate{PackageName: n, Ecosystem: eco}.CommandProblem(), "%s %q", eco, n)
			require.NotEmpty(t, FixCandidate{PackageName: "a", ParentName: n, Ecosystem: eco}.CommandProblem(), "%s parent %q", eco, n)
		}
	}
	for _, n := range []string{"a/b", "../a", "."} {
		require.NotEmpty(t, FixCandidate{PackageName: n, Ecosystem: "NPM"}.CommandProblem(), n)
	}
	for _, v := range []string{"1.0.0-rc.1", "2.0.0+incompatible", "1!2.0", "v3", "4.1.0.Final", "0.0.0-20260928144638-8216e699c2b6"} {
		require.Empty(t, FixCandidate{PackageName: "a", Ecosystem: "npm", TargetVer: v}.CommandProblem(), v)
	}
	for _, v := range []string{"-1", "1 2", ">=1.0", "<safe-version>"} {
		require.NotEmpty(t, FixCandidate{PackageName: "a", Ecosystem: "npm", TargetVer: v}.CommandProblem(), v)
		require.NotEmpty(t, FixCandidate{PackageName: "a", Ecosystem: "npm", ParentTarget: v}.CommandProblem(), v)
	}
	for file, ok := range map[string]bool{"requirements.txt": true, "a b/requirements-dev.txt": true, "abhängig.txt": true, "-requirements.txt": false, "my requirements.txt": false} {
		require.Equal(t, ok, FixCandidate{PackageName: "a", Ecosystem: "pypi", SourceFile: file}.CommandProblem() == "", file)
	}
}

// Every command that is written for a plan can be split into programs and arguments.
func TestCommandsHaveSteps(t *testing.T) {
	for _, eco := range []string{"npm", "pypi", "golang", "cargo", "rubygems", "composer", "maven"} {
		for _, m := range []FixMethod{MethodDirectBump, MethodOverride, MethodParentUpdate, MethodParentUpgrade} {
			c := FixCandidate{PackageName: "child", ParentName: "parent", ParentTarget: "2.0.0", TargetVer: "1.2.3", Ecosystem: eco, SourceFile: "requirements.txt", Method: m}
			_, err := commandSteps(commandFor(c, c.TargetVer))
			require.NoError(t, err, "%s %s", eco, m)
		}
	}
	steps, err := commandSteps("go get example.org/a@v1.0.0 example.org/b@v2.0.0 && go mod tidy")
	require.NoError(t, err)
	require.Equal(t, [][]string{{"go", "get", "example.org/a@v1.0.0", "example.org/b@v2.0.0"}, {"go", "mod", "tidy"}}, steps)
	for _, c := range []string{"", "tool@1.0.0", "make all", "go version > out.txt", "npm install a@<safe-version>", overrideInstallNote} {
		_, err := commandSteps(c)
		require.Error(t, err, c)
	}
}

func TestRunInstallStartsNoShell(t *testing.T) {
	dir := t.TempDir()
	batch := func(name, command string) []FixBatch {
		return []FixBatch{{Dir: dir, Ecosystem: "cargo", Plans: []FixCandidate{{PackageName: name, Ecosystem: "cargo", TargetVer: "1.0.0", Command: command}}}}
	}
	require.NoError(t, RunInstall(context.Background(), batch("a", "go version && go env GOOS"), false, io.Discard))
	require.Error(t, RunInstall(context.Background(), batch("a", "go version > out.txt"), false, io.Discard))
	_, err := os.Stat(filepath.Join(dir, "out.txt"))
	require.True(t, os.IsNotExist(err))
	// The second check: a plan whose name was not checked before runs nothing.
	require.ErrorContains(t, RunInstall(context.Background(), batch("two words", "go version"), false, io.Discard), "not a valid cargo package name")
	require.ErrorContains(t, RunInstall(context.Background(), batch("a", "go no-such-command"), false, io.Discard), "no-such-command")
}

// The project cannot choose the program: one that is found in its folder is refused.
func TestProgramIsNotTakenFromTheProject(t *testing.T) {
	real, err := exec.LookPath("go")
	require.NoError(t, err)
	dir := t.TempDir()
	bin := filepath.Join(dir, "node_modules", ".bin")
	require.NoError(t, os.MkdirAll(bin, 0o755))
	for _, d := range []string{dir, bin} {
		if err := os.Symlink(real, filepath.Join(d, filepath.Base(real))); err != nil {
			t.Skip("no symbolic links here:", err)
		}
	}
	t.Chdir(dir)
	path := os.Getenv("PATH")
	for _, entry := range []string{".", filepath.Join("node_modules", ".bin")} {
		t.Setenv("PATH", entry+string(os.PathListSeparator)+path)
		require.ErrorIs(t, runSteps(context.Background(), dir, "go version"), exec.ErrDot, entry)
	}
}

func TestArgumentsAreTextForCmdExe(t *testing.T) {
	for _, c := range "%^&|<>()\"'!=,;`$*?\\{}#\n\t " {
		require.False(t, argument.MatchString("a"+string(c)+"b"), "%q", c)
	}
}

func TestPlansWithoutAValidNameAreManual(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "package.json"), []byte("{}"), 0o644))
	vuln := func(name string) scan.EnrichedVuln {
		v := scan.EnrichedVuln{Remediation: &scan.RemediationInfo{FixVersion: "1.2.3"}}
		v.CveID, v.PackageName, v.PackageVer, v.Ecosystem, v.SourceFile = "CVE-2026-0001", name, "1.0.0", "npm", "package.json"
		return v
	}
	for _, direct := range []bool{true, false} {
		batch := BuildPlans([]scan.EnrichedVuln{vuln("two words"), vuln("good")}, []scan.ScopedPackage{
			{Name: "two words", Version: "1.0.0", Ecosystem: "npm", SourceFile: "package.json", IsDirect: direct},
			{Name: "good", Version: "1.0.0", Ecosystem: "npm", SourceFile: "package.json", IsDirect: direct},
		}, nil, nil, Options{Strategy: StrategyStable, MaxMajorBump: 1, Root: dir})
		require.Len(t, batch.Plans, 2)
		require.False(t, batch.Plans[0].Skipped, batch.Plans[0].SkipReason)
		require.NotEmpty(t, batch.Plans[0].Command)
		require.True(t, batch.Plans[1].Skipped)
		require.Empty(t, batch.Plans[1].Command)
		require.Contains(t, batch.Plans[1].SkipReason, "not a valid npm package name")
	}
}

// A parent that no command can name is passed over: the child is pinned instead.
func TestParentWithoutAValidNameIsPassedOver(t *testing.T) {
	c := FixCandidate{PackageName: "child", Ecosystem: "npm", TargetVer: "1.2.3", SourceFile: "package.json"}
	require.False(t, applyTransitiveRecommendation(&c, &vdb.CliTransitiveFix{Method: "parent-upgrade", ParentName: "two words", ParentTarget: "2.0.0"}))
	require.False(t, applyTransitiveRecommendation(&c, &vdb.CliTransitiveFix{Method: "parent-upgrade", ParentName: "parent", ParentTarget: "2 0"}))
	resolveTransitive(&c, []scan.ManifestGroup{{Files: []string{"package.json"}, Graph: &scan.DepGraph{
		DirectDeps: map[string]scan.ScopedPackage{"two words": {Name: "two words"}}, Edges: map[string][]string{"two words": {"child"}},
		EdgeRanges: map[string]map[string]string{"two words": {"child": "^1.0.0"}},
	}}})
	require.Equal(t, MethodOverride, c.Method)
	require.Empty(t, c.ParentName)
}
