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

// retiredOptOut is the one old name that is still read: whoever turned analytics off with
// it stays opted out. Other old names stay refused in these files.
const retiredOptOut = "VULNETIX_NO_ANALYTICS"

var retiredOptOutFiles = map[string]bool{
	"install.sh":                     true,
	"internal/analytics/ga4.go":      true,
	"internal/analytics/ga4_test.go": true,
}

// TestInstallerOptOut runs the installer's own condition for its one event.
func TestInstallerOptOut(t *testing.T) {
	b, err := os.ReadFile("install.sh")
	if err != nil {
		t.Fatal(err)
	}
	var conditions []string
	for _, line := range strings.Split(string(b), "\n") {
		if strings.Contains(line, "if ") && strings.Contains(line, "DO_NOT_TRACK") {
			conditions = append(conditions, strings.TrimSpace(line))
		}
	}
	if len(conditions) != 1 {
		t.Fatalf("found %d conditions, want 1: %q", len(conditions), conditions)
	}
	for env, want := range map[string]string{
		"UNRELATED=1":             "sends",
		"VULNESIS_NO_ANALYTICS=1": "quiet",
		retiredOptOut + "=1":      "quiet",
		"DO_NOT_TRACK=1":          "quiet",
	} {
		cmd := exec.Command("sh", "-c", "set -e\n"+conditions[0]+" echo sends; else echo quiet; fi")
		cmd.Env = []string{"PATH=" + os.Getenv("PATH"), env}
		out, err := cmd.CombinedOutput()
		if got := strings.TrimSpace(string(out)); err != nil || got != want {
			t.Errorf("%s: %q, %v, want %q", env, got, err, want)
		}
	}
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
			if retiredOptOutFiles[filepath.ToSlash(f)] {
				line = strings.ReplaceAll(line, retiredOptOut, "")
			}
			if retiredEnv.MatchString(line) {
				t.Errorf("%s:%d uses a retired VULNETIX_ name", f, i+1)
			}
		}
	}
}
