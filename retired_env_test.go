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
// Vulnesis. Only internal/retiredenv and the shipped scripts read these, as
// aliases; nothing else may read, set or document one.
var retiredEnv = regexp.MustCompile(`VULNETIX_`)

// retiredEnvAllowed names the files that mention the prefix on purpose.
var retiredEnvAllowed = map[string]string{
	"AGENTS.md":                              "says which old names are read",
	"README.md":                              "says which old names are read",
	"cmd/config_engine.go":                   "refuses the prefix in valueFrom.env",
	"cmd/old_settings.go":                    "leaves the prefix to its own warning",
	"internal/retiredenv/retiredenv.go":      "reads the old names",
	"internal/retiredenv/retiredenv_test.go": "reads the old names",
	"cmd/retired_env_test.go":                "reads the old names",
	"cmd/vulnesis-sensor/provision_cmds.go":  "old names in the sensor's env file",
	"install.sh":                             "reads the old names",
	"deploy/sensor/install.sh":               "reads the old names",
	"deploy/sensor/lambda/wrapper":           "reads the old names",
	"action-lib/run.sh":                      "reads the old names",
	"retired_env_test.go":                    "this test",
	"pkg/auth/credentials_test.go":           "proves that the library reads new names only",
	".github/workflows/release.yml":          "the release signing secret, until it is copied to its new name",
}

// The installer reads the old names too. It is stopped before anything is downloaded,
// by two settings that contradict each other.
func TestInstallerReadsOldNames(t *testing.T) {
	run := func(env ...string) string {
		cmd := exec.Command("/bin/sh", "install.sh")
		cmd.Env = append([]string{"PATH=" + os.Getenv("PATH"), "HOME=" + t.TempDir(),
			"VULNESIS_NO_ANALYTICS=1", "INSTALL_DIR=/dev/null/none"}, env...)
		out, err := cmd.CombinedOutput()
		if err == nil {
			t.Fatalf("the installer went on:\n%s", out)
		}
		return string(out)
	}
	out := run("VULNETIX_REQUIRE_PROVENANCE=1", "VULNETIX_INSECURE_SKIP_VERIFY=1")
	for _, want := range []string{"read as VULNESIS_REQUIRE_PROVENANCE", "read as VULNESIS_INSECURE_SKIP_VERIFY", "contradict"} {
		if !strings.Contains(out, want) {
			t.Errorf("no %q in:\n%s", want, out)
		}
	}
	// The new name wins.
	out = run("VULNETIX_REQUIRE_PROVENANCE=hidden-value", "VULNESIS_REQUIRE_PROVENANCE=1", "VULNESIS_INSECURE_SKIP_VERIFY=1")
	if !strings.Contains(out, "not used, because VULNESIS_REQUIRE_PROVENANCE is set") || !strings.Contains(out, "contradict") || strings.Contains(out, "hidden-value") {
		t.Errorf("both names:\n%s", out)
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
			if retiredEnv.MatchString(line) {
				t.Errorf("%s:%d uses a retired VULNETIX_ name", f, i+1)
			}
		}
	}
}
