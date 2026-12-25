package hostexec

import (
	"context"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
)

func run(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false"}, args...)...)
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v: %s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

func write(t *testing.T, path, text string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}

// repository has two commits, and its own config names a program for each occasion. Each one
// leaves a mark in the returned folder.
func repository(t *testing.T) (dir, marks string) {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is not installed")
	}
	if runtime.GOOS == "windows" {
		t.Skip("the marks are written with sh")
	}
	t.Setenv("HOME", t.TempDir())
	t.Setenv("XDG_CONFIG_HOME", "")
	dir, marks = t.TempDir(), t.TempDir()
	run(t, dir, "init", "-q")
	write(t, filepath.Join(dir, ".gitattributes"), "*.txt filter=own diff=own\n")
	write(t, filepath.Join(dir, "a.txt"), "one\n")
	run(t, dir, "add", ".")
	run(t, dir, "commit", "-qm", "one")
	mark := func(name, then string) string { return "echo x >> '" + filepath.Join(marks, name) + "'; " + then }
	run(t, dir, "config", "core.fsmonitor", mark("fsmonitor", "false #"))
	run(t, dir, "config", "filter.own.clean", mark("clean", "cat"))
	run(t, dir, "config", "diff.own.textconv", mark("textconv", "cat"))
	run(t, dir, "config", "hook.own.command", mark("hook", "true #"))
	run(t, dir, "config", "hook.own.event", "post-index-change")
	write(t, filepath.Join(dir, "a.txt"), "two\n")
	return dir, marks
}

func marksIn(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
		if err := os.Remove(filepath.Join(dir, e.Name())); err != nil {
			t.Fatal(err)
		}
	}
	return names
}

func TestGitStartsNothingTheRepositoryNames(t *testing.T) {
	dir, marks := repository(t)
	for _, args := range [][]string{
		{"status", "--porcelain", "--untracked-files=normal"},
		{"blame", "--porcelain", "-L", "1,1", "--", "a.txt"},
		{"diff", "--name-only", "-z"},
		{"diff", "--cached", "--name-only", "-z"},
		{"show", "-s", "--format=%ct", "--end-of-options", "HEAD"},
		{"log", "-1", "--format=%cI", "HEAD"},
		{"cat-file", "blob", "HEAD:a.txt"},
		{"rev-parse", "--show-toplevel"},
		{"describe", "--tags", "--always", "--long"},
	} {
		if out, err := Git(context.Background(), dir, args...).Output(); err != nil {
			t.Errorf("git %v: %v: %s", args, err, out)
		}
		if got := marksIn(t, marks); len(got) > 0 {
			t.Errorf("git %v started %v", args, got)
		}
	}

	// Without the helper the same repository does start its programs.
	run(t, dir, "status", "--porcelain")
	run(t, dir, "blame", "--", "a.txt")
	got := strings.Join(marksIn(t, marks), " ")
	for _, want := range []string{"clean", "fsmonitor", "textconv"} {
		if !strings.Contains(got, want) {
			t.Errorf("the control run started %q, without %s", got, want)
		}
	}
}

func TestGitStatusStillSeesChanges(t *testing.T) {
	dir, _ := repository(t)
	status := func() string {
		out, err := Git(context.Background(), dir, "status", "--porcelain").Output()
		if err != nil {
			t.Fatal(err)
		}
		return string(out)
	}
	if got := status(); got != " M a.txt\n" {
		t.Errorf("status %q", got)
	}
	write(t, filepath.Join(dir, "a.txt"), "one\n")
	if got := status(); got != "" {
		t.Errorf("status of an unchanged file %q", got)
	}
}

func TestTheUsersOwnFilterStays(t *testing.T) {
	dir, marks := repository(t)
	value := run(t, dir, "config", "filter.own.clean")
	run(t, dir, "config", "--global", "filter.own.clean", value)
	run(t, dir, "config", "--unset", "filter.own.clean")
	if err := Git(context.Background(), dir, "status", "--porcelain").Run(); err != nil {
		t.Fatal(err)
	}
	if got := marksIn(t, marks); strings.Join(got, " ") != "clean" {
		t.Errorf("started %v, want the filter of the user's own config", got)
	}
}

func TestFilesThatLookLikeARepositoryAreNotOne(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is not installed")
	}
	dir := t.TempDir()
	run(t, dir, "init", "-q", "--bare")
	if out, err := Git(context.Background(), dir, "rev-parse", "--git-dir").Output(); err == nil {
		t.Errorf("read %s as a repository", out)
	}
}

func TestEnvironKeepsAbsoluteFoldersOnly(t *testing.T) {
	sep := string(os.PathListSeparator)
	abs := t.TempDir()
	t.Setenv("PATH", strings.Join([]string{".", abs, "", filepath.Join("node_modules", ".bin")}, sep))
	for _, kv := range Environ("") {
		if value, ok := strings.CutPrefix(kv, "PATH="); ok && value != abs {
			t.Errorf("PATH is %q, want %q", value, abs)
		}
	}
}

// startsItself are the files that start a program without this package, and why a project
// cannot decide what runs.
var startsItself = map[string]string{
	"internal/fix/install.go":                      "runs the package manager in the project on purpose; checked by CommandProblem, with Environ",
	"cmd/status_summary.go":                        "opens our own address in the browser",
	"cmd/vulnesis-sensor/selfupdate.go":            "runs the verified download by its absolute path",
	"cmd/vulnesis-sensor/provision_cmds.go":        "systemctl, set up by the administrator",
	"internal/managedfile/shell.go":                "setx with our own variables",
	"internal/sensor/execguard/execguard_linux.go": "runs the command that the administrator wrote",
}

func TestEveryProgramStartUsesThisPackage(t *testing.T) {
	root := filepath.Join("..", "..")
	starts := regexp.MustCompile(`\bexec(abs)?\.Command(Context)?\(|\bos\.StartProcess\(`)
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, path)
		rel = filepath.ToSlash(rel)
		if d.IsDir() {
			// tools are for our own development and not part of a release.
			if name := d.Name(); path != root && (strings.HasPrefix(name, ".") && name != "..") || name == "testdata" || name == "node_modules" || rel == "tools" || rel == "internal/hostexec" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(rel, ".go") || strings.HasSuffix(rel, "_test.go") || startsItself[rel] != "" {
			return nil
		}
		text, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if m := starts.Find(text); m != nil {
			t.Errorf("%s starts a program with %s...): use hostexec, or add the file to startsItself with the reason", rel, m)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
