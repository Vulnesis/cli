package fix

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulnesis/cli/internal/scan"
)

// fakeInstall stands for a package manager: "go run fake.go <what>" rewrites files as one does.
const fakeInstall = `package main

import (
	"fmt"
	"os"
	"strings"
	"time"
)

func write(name, text string) {
	os.Remove(name)
	if err := os.WriteFile(name, []byte(text), 0o644); err != nil {
		panic(err)
	}
}

func main() {
	manifest, _ := os.ReadFile("package.json")
	switch what := os.Args[1]; what {
	case "ok", "fail":
		write("package-lock.json", "new lock")
		write("yarn.lock", "a second lock")
		write("package.json", string(manifest)+" ")
		if what == "fail" {
			fmt.Println("install failed")
			os.Exit(1)
		}
	case "member":
		write("../../package-lock.json", "new lock")
		write("../b/package.json", "{}")
		os.Exit(1)
	case "peer", "peer-fail":
		write("package-lock.json", "new lock")
		if what == "peer-fail" || !strings.Contains(string(manifest), "overrides") {
			fmt.Println("npm error code ERESOLVE")
			os.Exit(1)
		}
	case "slow":
		write("started", "")
		time.Sleep(3 * time.Second)
		write("package-lock.json", "too late")
	}
}
`

func project(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	files["fake.go"] = fakeInstall
	for rel, text := range files {
		path := filepath.Join(root, rel)
		require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o755))
		require.NoError(t, os.WriteFile(path, []byte(text), 0o600))
	}
	return root
}

func fileText(t *testing.T, path ...string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(path...))
	require.NoError(t, err)
	return string(data)
}

func npmPlan(name, file, command string) FixCandidate {
	return FixCandidate{PackageName: name, Ecosystem: "npm", SourceFile: file, TargetVer: "1.0.1", Method: MethodDirectBump, Command: command}
}

const fooManifest = `{"dependencies": {"foo": "^1.0.0"}}`

func TestRunPutsEveryFileBack(t *testing.T) {
	for name, c := range map[string]struct {
		what    string
		ctx     func() context.Context
		problem string
		removed bool
	}{
		"install fails":             {"fail", context.Background, "install failed", true},
		"retry with overrides":      {"peer-fail", context.Background, "after override retry", false},
		"cancelled before it began": {"ok", func() context.Context { ctx, cancel := context.WithCancel(context.Background()); cancel(); return ctx }, "interrupted", false},
	} {
		// The first folder succeeds, the second one fails: both go back.
		root := project(t, map[string]string{".git/HEAD": "", "a/package.json": fooManifest, "package.json": fooManifest, "package-lock.json": "old lock"})
		_, err := Run(c.ctx(), root, []FixCandidate{npmPlan("foo", "a/package.json", "go version"), npmPlan("foo", "package.json", "go run fake.go "+c.what)}, io.Discard)
		require.ErrorContains(t, err, c.problem, name)
		require.ErrorContains(t, err, "Put back: "+filepath.Join("a", "package.json")+", package", name)
		require.ErrorContains(t, err, "Installed packages", name)
		require.Equal(t, fooManifest, fileText(t, root, "a/package.json"), name)
		require.Equal(t, fooManifest, fileText(t, root, "package.json"), name)
		require.Equal(t, "old lock", fileText(t, root, "package-lock.json"), name)
		require.NoFileExists(t, filepath.Join(root, "yarn.lock"), name)
		if c.removed {
			require.ErrorContains(t, err, "Removed, because this run created it: yarn.lock", name)
		}
		if runtime.GOOS != "windows" {
			st, err := os.Stat(filepath.Join(root, "package.json"))
			require.NoError(t, err)
			require.Equal(t, os.FileMode(0o600), st.Mode().Perm(), name)
		}
	}
}

func TestRunKeepsWhatSucceeded(t *testing.T) {
	root := project(t, map[string]string{"package.json": fooManifest})
	plans, err := Run(context.Background(), root, []FixCandidate{npmPlan("foo", "package.json", "go run fake.go ok")}, io.Discard)
	require.NoError(t, err)
	require.False(t, plans[0].NotEdited)
	require.False(t, plans[0].Overridden)
	require.Contains(t, fileText(t, root, "package.json"), "^1.0.1")
	require.Equal(t, "new lock", fileText(t, root, "package-lock.json"))
}

func TestRunPutsTheWorkspaceBack(t *testing.T) {
	member := `{"name": "b"}`
	root := project(t, map[string]string{".git/HEAD": "", "package.json": `{"workspaces": ["packages/*"]}`, "package-lock.json": "old lock",
		"packages/a/package.json": fooManifest, "packages/b/package.json": member, "packages/a/fake.go": fakeInstall})
	_, err := Run(context.Background(), root, []FixCandidate{npmPlan("foo", "packages/a/package.json", "go run fake.go member")}, io.Discard)
	require.Error(t, err)
	require.Equal(t, "old lock", fileText(t, root, "package-lock.json"))
	require.Equal(t, fooManifest, fileText(t, root, "packages/a/package.json"))
	require.Equal(t, member, fileText(t, root, "packages/b/package.json"))
}

func TestPutBackNamesWhatItCannotRestore(t *testing.T) {
	root := project(t, map[string]string{"package.json": fooManifest})
	path := filepath.Join(root, "package.json")
	before, err := saveFiles([]string{path})
	require.NoError(t, err)
	require.Equal(t, "No manifest or lock file was changed.", before.putBack(root))
	require.NoError(t, os.Remove(path))
	require.NoError(t, os.Mkdir(path, 0o755))
	require.Contains(t, before.putBack(root), "COULD NOT be put back, copy the earlier text over it by hand: package.json")
}

// One edit that cannot be made stops all of them, before anything is written.
func TestApplyWritesAllEditsOrNone(t *testing.T) {
	foo := npmPlan("foo", "package.json", "")
	in := func(c FixCandidate, eco, file string, m FixMethod) FixCandidate {
		c.Ecosystem, c.SourceFile, c.Method = eco, file, m
		return c
	}
	parent := in(npmPlan("child", "", "npm install"), "npm", "package.json", MethodParentUpgrade)
	parent.ParentName, parent.ParentTarget = "parent", "2.0.0"
	for name, p := range map[string]FixCandidate{
		"direct":           npmPlan("bar", "package.json", ""),
		"parent":           parent,
		"override":         in(foo, "npm", "broken/package.json", MethodOverride),
		"pin":              in(foo, "maven", "pom.xml", MethodOverride),
		"pin in pyproject": in(foo, "pypi", "pyproject.toml", MethodOverride),
		"missing file":     npmPlan("foo", "gone/package.json", ""),
	} {
		root := project(t, map[string]string{"package.json": fooManifest, "broken/package.json": `{"overrides": 1}`, "pom.xml": "", "pyproject.toml": ""})
		require.Error(t, Apply(root, []FixCandidate{foo, p}), name)
		require.Equal(t, fooManifest, fileText(t, root, "package.json"), name)
	}

	root := project(t, map[string]string{"package.json": `{"dependencies": {"foo": "^1.0.0", "bar": "^1.0.0"}}`, "pyproject.toml": ""})
	poetry := in(foo, "pypi", "pyproject.toml", MethodOverride)
	poetry.Command = "poetry update foo"
	parent.Command = "npm install parent@2.0.0"
	require.NoError(t, Apply(root, []FixCandidate{foo, npmPlan("bar", "package.json", ""), poetry, parent}), "a command that names the package needs no edit")
	require.Equal(t, `{"dependencies": {"foo": "^1.0.1", "bar": "^1.0.1"}}`, fileText(t, root, "package.json"))
}

// A file that no writer edits is left to the user, with no command.
func TestPlansForFilesWithoutAWriterAreManual(t *testing.T) {
	for file, c := range map[string]struct {
		eco    string
		manual bool
	}{
		"app.csproj": {"nuget", true}, "build.gradle": {"maven", true}, "Pipfile": {"pypi", true}, "setup.py": {"pypi", true}, "setup.cfg": {"pypi", true},
		"requirements-dev.txt": {"pypi", true}, "package-lock.json": {"npm", true}, "pubspec.yaml": {"pub", true},
		"package.json": {"npm", false}, "requirements.txt": {"pypi", false}, "requirements.in": {"pypi", false}, "pyproject.toml": {"pypi", false}, "go.mod": {"golang", false},
		"Cargo.toml": {"cargo", false}, "pom.xml": {"maven", false}, "Gemfile": {"rubygems", false}, "composer.json": {"composer", false},
	} {
		for _, direct := range []bool{true, false} {
			v := scan.EnrichedVuln{VulnFinding: scan.VulnFinding{CveID: "CVE-1", PackageName: "foo", PackageVer: "1.0.0", Ecosystem: c.eco, SourceFile: file}, Remediation: &scan.RemediationInfo{FixVersion: "1.0.1"}}
			batch := BuildPlans([]scan.EnrichedVuln{v}, []scan.ScopedPackage{{Name: "foo", Version: "1.0.0", Ecosystem: c.eco, SourceFile: file, IsDirect: direct}}, nil, nil, Options{Strategy: StrategyStable})
			require.Len(t, batch.Plans, 1, file)
			p := batch.Plans[0]
			require.Equal(t, c.manual, p.Skipped, "%s: %s", file, p.SkipReason)
			if c.manual {
				require.Empty(t, p.Command, file)
				require.Contains(t, p.SkipReason, "set foo to 1.0.1 by hand", file)
			}
		}
	}
}

// The plans that Run returns say what was done.
func TestRunSaysWhatItDid(t *testing.T) {
	// An override is added only after the peer conflict.
	root := project(t, map[string]string{"package.json": fooManifest})
	plans, err := Run(context.Background(), root, []FixCandidate{npmPlan("foo", "package.json", "go run fake.go peer")}, io.Discard)
	require.NoError(t, err)
	require.True(t, plans[0].Overridden)
	require.Contains(t, fileText(t, root, "package.json"), "overrides")

	// Two plans that make the same edit have both edited; a declared target is no edit.
	child := npmPlan("child", "package.json", "go version")
	child.Method, child.ParentName, child.ParentTarget = MethodParentUpgrade, "foo", "1.0.1"
	root = project(t, map[string]string{"package.json": fooManifest, "b/package.json": `{"dependencies": {"foo": "^1.0.1"}}`})
	plans, err = Run(context.Background(), root, []FixCandidate{child, npmPlan("foo", "package.json", "go version"), npmPlan("foo", "b/package.json", "go version")}, io.Discard)
	require.NoError(t, err)
	edited := map[string]bool{}
	for _, p := range plans {
		edited[p.PackageName+" "+p.SourceFile] = !p.NotEdited
	}
	require.Equal(t, map[string]bool{"child package.json": true, "foo package.json": true, "foo b/package.json": false}, edited)
}

// A Go batch runs one command, and that is the one that its plans name.
func TestGoPlansNameTheCombinedCommand(t *testing.T) {
	batch := FixBatch{Ecosystem: "golang", Plans: []FixCandidate{
		{PackageName: "example.org/a", Ecosystem: "golang", TargetVer: "1.0.1", Command: "go get example.org/a@v1.0.1 && go mod tidy"},
		{PackageName: "example.org/b", Ecosystem: "golang", TargetVer: "1.0.2", Command: "go get example.org/b@v1.0.2 && go mod tidy"},
		{PackageName: "example.org/c", Ecosystem: "golang", Skipped: true, Command: "go get example.org/c && go mod tidy"},
	}}
	require.NoError(t, RunInstall(context.Background(), []FixBatch{batch}, true, io.Discard))
	for _, p := range batch.Plans[:2] {
		require.Equal(t, "go get example.org/a@v1.0.1 example.org/b@v1.0.2 && go mod tidy", p.Command)
	}
	require.Equal(t, "go get example.org/c && go mod tidy", batch.Plans[2].Command)
}
