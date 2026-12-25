package main

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// People copy these files, so they name one CLI release, the same one everywhere.
func TestExamplesNameOneRelease(t *testing.T) {
	release := regexp.MustCompile(`\bv\d+\.\d+\.\d+\b`)
	named := map[string][]string{}
	for _, root := range []string{"docs/gitlab-ci.md", "examples", "deploy"} {
		err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return err
			}
			data, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			for _, line := range strings.Split(string(data), "\n") {
				if strings.Contains(line, " ref: ") {
					continue // a tag of the reader's own repository
				}
				for _, v := range release.FindAllString(line, -1) {
					named[v] = append(named[v], path)
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if len(named) != 1 {
		t.Errorf("want one release in all of them, got %v", named)
	}
	for v, files := range named {
		if len(files) < 13 {
			t.Errorf("%s is named only in %v: does the test still read the examples?", v, files)
		}
	}
}
