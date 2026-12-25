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
	"AGENTS.md":                              "says the prefix is not read",
	"README.md":                              "tells users to rename",
	"cmd/config_engine.go":                   "refuses the prefix in valueFrom.env",
	"cmd/old_settings.go":                    "leaves the prefix to its own warning",
	"internal/retiredenv/retiredenv.go":      "reports the prefix",
	"internal/retiredenv/retiredenv_test.go": "reports the prefix",
	"cmd/retired_env_report_test.go":         "reports the prefix",
	"retired_env_test.go":                    "this test",
	"pkg/auth/credentials_test.go":           "proves the old names do not sign in",
	".github/workflows/release.yml":          "the release signing secret, until it is copied to its new name",
}

// retiredOptOut is the one old name that is still read: whoever turned analytics off with
// it stays opted out. Other old names stay refused in these files.
const retiredOptOut = "VULNETIX_NO_ANALYTICS"

// retiredProvenance is reported by the installer, not read.
const retiredProvenance = "VULNETIX_REQUIRE_PROVENANCE"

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
		"UNRELATED=1":                "sends",
		"VULNESIS_NO_ANALYTICS=1":    "quiet",
		"VULNESIS_NO_ANALYTICS=true": "quiet",
		retiredOptOut + "=true":      "quiet",
		retiredOptOut + "=1":         "quiet",
		"DO_NOT_TRACK=1":             "quiet",
	} {
		cmd := exec.Command("sh", "-c", "set -e\n"+conditions[0]+" echo sends; else echo quiet; fi")
		cmd.Env = []string{"PATH=" + os.Getenv("PATH"), env}
		out, err := cmd.CombinedOutput()
		if got := strings.TrimSpace(string(out)); err != nil || got != want {
			t.Errorf("%s: %q, %v, want %q", env, got, err, want)
		}
	}
}

// TestInstallerReportsOldProvenanceName runs the installer up to the check, which stands
// before anything is downloaded.
func TestInstallerReportsOldProvenanceName(t *testing.T) {
	run := func(args []string, env ...string) (string, error) {
		// Skipping the check and requiring provenance contradict each other, so the other runs
		// end at the next line.
		cmd := exec.Command("/bin/sh", append([]string{"install.sh"}, args...)...)
		cmd.Env = append([]string{"PATH=" + os.Getenv("PATH"), "HOME=" + t.TempDir(),
			"VULNESIS_INSECURE_SKIP_VERIFY=1", "VULNESIS_NO_ANALYTICS=1", "INSTALL_DIR=/dev/null/none"}, env...)
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	out, err := run(nil, retiredProvenance+"=1")
	if err == nil || !strings.Contains(out, "VULNESIS_REQUIRE_PROVENANCE") {
		t.Errorf("old name alone: %v\n%s", err, out)
	}
	for name, c := range map[string]struct{ args, env []string }{
		"flag":     {[]string{"--require-provenance"}, nil},
		"new name": {nil, []string{"VULNESIS_REQUIRE_PROVENANCE=1"}},
	} {
		if out, _ := run(c.args, append(c.env, retiredProvenance+"=1")...); strings.Contains(out, "error: "+retiredProvenance) || !strings.Contains(out, "contradict") {
			t.Errorf("%s: %s", name, out)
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
		reporting := false
		for i, line := range strings.Split(string(b), "\n") {
			// The installers name the old prefix in the one block that reports it.
			if strings.HasPrefix(line, "# BEGIN old names") {
				reporting = true
			}
			if reporting {
				reporting = !strings.HasPrefix(line, "# END old names")
				continue
			}
			if retiredOptOutFiles[filepath.ToSlash(f)] {
				line = strings.ReplaceAll(line, retiredOptOut, "")
			}
			if f == "install.sh" {
				line = strings.ReplaceAll(line, retiredProvenance, "")
			}
			if retiredEnv.MatchString(line) {
				t.Errorf("%s:%d uses a retired VULNETIX_ name", f, i+1)
			}
		}
	}
}

// Each installer says of every old name that it is not read, and never prints its value.
func TestInstallersReportOldNames(t *testing.T) {
	for _, script := range []string{"install.sh", "deploy/sensor/install.sh"} {
		b, err := os.ReadFile(script)
		if err != nil {
			t.Fatal(err)
		}
		_, block, ok := strings.Cut(string(b), "\n# BEGIN old names")
		block, _, closed := strings.Cut(block, "\n# END old names")
		if !ok || !closed {
			t.Fatalf("%s: no block that reports old names", script)
		}
		cmd := exec.Command("/bin/sh", "-c", "set -eu\n#"+block)
		cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "VULNETIX_API_KEY=s3cret",
			"VULNETIX_INSECURE_SKIP_VERIFY=1", "VULNETIX_EMPTY=", "OTHER=x"}
		out, err := cmd.CombinedOutput()
		want := "warning: VULNETIX_API_KEY is an old name and is not read. Current names begin with VULNESIS_\n" +
			"warning: VULNETIX_INSECURE_SKIP_VERIFY is an old name and is not read. The download is verified\n"
		if err != nil || string(out) != want {
			t.Errorf("%s: %v\n%s", script, err, out)
		}
	}
}
