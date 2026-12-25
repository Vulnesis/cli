package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// retiredEnv matches a variable under the prefix from before the rename to
// Vulnesis. Nothing may read, set or document one: the CLI ignores them
// silently, so a missed name costs a user their sign-in with no error.
var retiredEnv = regexp.MustCompile(`VULNETIX_`)

// retiredEnvAllowed names the files that mention the prefix on purpose.
var retiredEnvAllowed = map[string]string{
	"AGENTS.md":                     "says the prefix is not read",
	"README.md":                     "tells users to rename",
	"cmd/config_engine.go":          "refuses the prefix in valueFrom.env",
	"cmd/old_settings.go":           "leaves the prefix to its own warning",
	"retired_env_test.go":           "this test",
	"pkg/auth/credentials_test.go":  "proves the old names do not sign in",
	".github/workflows/release.yml": "the release signing secret, until it is copied to its new name",
}

func TestNoRetiredEnvNames(t *testing.T) {
	out, err := exec.Command("git", "ls-files", "-z").Output()
	if err != nil {
		t.Skipf("not a git checkout: %v", err)
	}
	for _, f := range strings.Split(strings.TrimRight(string(out), "\x00"), "\x00") {
		if _, ok := retiredEnvAllowed[filepath.ToSlash(f)]; ok {
			continue
		}
		info, err := os.Lstat(f)
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for i, line := range strings.Split(string(b), "\n") {
			if retiredEnv.MatchString(line) {
				t.Errorf("%s:%d uses a retired VULNETIX_ name", f, i+1)
			}
		}
	}
}
