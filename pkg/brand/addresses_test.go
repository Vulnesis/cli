package brand

import (
	"io/fs"
	"os"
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
)

// Files that people copy or run name the current address. Go code may hold an earlier one,
// because URL maps it, but never in a command that fetches something.
func TestFilesNameTheCurrentAddress(t *testing.T) {
	root := filepath.Join("..", "..")
	if _, err := os.Stat(filepath.Join(root, "go.mod")); err != nil {
		t.Skip("needs the whole repository")
	}
	seen := 0
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		name := d.Name()
		if d.IsDir() {
			switch name {
			case ".git", "testdata", "node_modules", "vendor", "dist", "bin":
				return filepath.SkipDir
			}
			return nil
		}
		ext := filepath.Ext(name)
		text := name == "justfile" || strings.HasPrefix(name, "Dockerfile")
		switch ext {
		case ".yml", ".yaml", ".sh", ".ps1", ".md", ".json", ".toml", ".tf", ".fish", ".nix":
			text = true
		}
		if !text && ext != ".go" || strings.HasSuffix(name, "_test.go") {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		seen++
		for i, line := range strings.Split(string(data), "\n") {
			if text && formerURL.MatchString(line) && !schemaID.MatchString(line) || fetches.MatchString(line) && former.MatchString(line) {
				t.Errorf("%s:%d names an earlier address: %s", path, i+1, strings.TrimSpace(line))
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if seen < 100 {
		t.Errorf("only %d files were read", seen)
	}
}
