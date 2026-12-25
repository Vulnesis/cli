package brand

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

var (
	formerURL = regexp.MustCompile(`(?i)https?://([\w-]+\.)*vulnetix\.(com|app)\b`)
	former    = regexp.MustCompile(`(?i)\bvulnetix\.(com|app)\b`)
	fetches   = regexp.MustCompile(`(?i)\b(curl|wget|iwr|irm|Invoke-WebRequest|Invoke-RestMethod)\b`)
	// A schema keeps its identifier, which nothing fetches.
	schemaID = regexp.MustCompile(`https://vulnetix\.com/schemas/`)
	skipped  = regexp.MustCompile(`(^|/)(testdata|node_modules|vendor|dist|bin)/`)
)

// Files that people copy or run name the current address. Go code may hold an earlier one,
// because URL maps it, but never in a command that fetches something.
func TestFilesNameTheCurrentAddress(t *testing.T) {
	root := filepath.Join("..", "..")
	if _, err := os.Stat(filepath.Join(root, "go.mod")); err != nil {
		t.Skip("needs the whole repository")
	}
	out, err := exec.Command("git", "-C", root, "ls-files", "-z").Output()
	if err != nil {
		t.Skipf("not a git checkout: %v", err)
	}
	seen := 0
	for _, f := range strings.Split(strings.TrimRight(string(out), "\x00"), "\x00") {
		if skipped.MatchString(f) {
			continue
		}
		path, name := filepath.Join(root, f), filepath.Base(f)
		ext := filepath.Ext(name)
		text := name == "justfile" || strings.HasPrefix(name, "Dockerfile")
		switch ext {
		case ".yml", ".yaml", ".sh", ".ps1", ".md", ".json", ".toml", ".tf", ".fish", ".nix":
			text = true
		}
		if !text && ext != ".go" || strings.HasSuffix(name, "_test.go") {
			continue
		}
		if info, err := os.Lstat(path); err != nil || !info.Mode().IsRegular() {
			continue
		}
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		seen++
		for i, line := range strings.Split(string(data), "\n") {
			if text && formerURL.MatchString(line) && !schemaID.MatchString(line) || fetches.MatchString(line) && former.MatchString(line) {
				t.Errorf("%s:%d names an earlier address: %s", f, i+1, strings.TrimSpace(line))
			}
		}
	}
	if seen < 100 {
		t.Errorf("only %d files were read", seen)
	}
}
