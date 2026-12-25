package scan

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestBinaryVersionIsRememberedPerFile(t *testing.T) {
	binaryVersionDir = t.TempDir()
	t.Cleanup(func() { binaryVersionDir = "" })
	dir := t.TempDir()
	count := filepath.Join(dir, "count")
	tool := filepath.Join(dir, "tool")
	write := func(version string) {
		script := "#!/bin/sh\necho x >> " + count + "\necho tool " + version + "\n"
		if err := os.WriteFile(tool, []byte(script), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	runs := func() int {
		b, _ := os.ReadFile(count)
		n := 0
		for _, c := range b {
			if c == '\n' {
				n++
			}
		}
		return n
	}

	write("1.2.3")
	for i := 0; i < 3; i++ {
		if v := binaryVersion(tool, []string{"--version"}); v != "1.2.3" {
			t.Fatalf("version %q, want 1.2.3", v)
		}
	}
	if runs() != 1 {
		t.Fatalf("binary ran %d times for three lookups of the same file, want 1", runs())
	}

	// An upgrade is a different file: it is asked again.
	time.Sleep(10 * time.Millisecond)
	write("2.0.0")
	if v := binaryVersion(tool, []string{"--version"}); v != "2.0.0" {
		t.Fatalf("after an upgrade the stale version %q was reused", v)
	}
}

// TestVersionCallsDoNotSeeTheProject: many package managers load settings or plugins of the
// folder they start in, even for a version.
func TestVersionCallsDoNotSeeTheProject(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	bin, project := t.TempDir(), t.TempDir()
	var files []string
	for file := range manifestBinaries {
		files = append(files, file)
	}
	for tool := range binaryEcosystem {
		if err := os.Symlink(self, filepath.Join(bin, tool)); err != nil {
			t.Skip("no symlinks here:", err)
		}
	}
	if err := os.WriteFile(filepath.Join(project, "in-the-project"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin)
	t.Setenv("HOME", t.TempDir())
	t.Setenv("MAVEN_OPTS", "-Dx=y")
	t.Chdir(project)

	// The stand-in does tell the difference.
	if out, _ := exec.Command(filepath.Join(bin, "poetry"), "--version").Output(); !strings.Contains(string(out), "9.9.9") {
		t.Fatalf("the stand-in did not see the project: %q", out)
	}
	got := map[string]string{}
	for _, rb := range ResolvePackageManagerBinaries(files) {
		got[rb.Binary] = rb.Version
	}
	for _, tool := range []string{"yarn", "pnpm", "poetry", "pdm", "lein", "mvn", "bundle", "dotnet", "cargo", "go"} {
		if got[tool] != "1.2.3" {
			t.Errorf("%s answered %q, want 1.2.3: it saw the project or its settings", tool, got[tool])
		}
	}
}

func TestNoVersionCallsWhenHomeIsTheProject(t *testing.T) {
	home := t.TempDir()
	dir := filepath.Join(home, ".vulnesis", "cache", "empty")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if insideAProject(dir) {
		t.Skip("the temporary folder of this computer lies in a project")
	}
	if err := os.WriteFile(filepath.Join(home, "pyproject.toml"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if !insideAProject(dir) {
		t.Error("the project in the home folder was not seen")
	}
}

// standIn is what the symlinks of the test above run.
func standIn() {
	if _, err := os.Stat("in-the-project"); err == nil || os.Getenv("MAVEN_OPTS") != "" {
		os.Stdout.WriteString("tool 9.9.9\n")
	} else {
		os.Stdout.WriteString("tool 1.2.3\n")
	}
	os.Exit(0)
}

func TestMain(m *testing.M) {
	if _, ok := binaryEcosystem[filepath.Base(os.Args[0])]; ok {
		standIn()
	}
	// No test in this package may write the developer's real version store.
	binaryVersionDir = ""
	home, err := os.MkdirTemp("", "scan-home-")
	if err != nil {
		panic(err)
	}
	os.Setenv("HOME", home)
	code := m.Run()
	_ = os.RemoveAll(home)
	os.Exit(code)
}
