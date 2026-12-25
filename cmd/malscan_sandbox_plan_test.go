package cmd

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/vulnesis/cli/internal/ecosystems"
)

func sandboxTestHost(env map[string]string, root bool, bwrap string) sandboxHost {
	return sandboxHost{goos: "linux", root: root, env: func(k string) string { return env[k] }, bwrap: func() string { return bwrap }}
}

func TestSandboxPlanMachineRefusals(t *testing.T) {
	cases := []struct {
		name string
		host sandboxHost
		want []string
	}{
		{"a desktop", sandboxTestHost(nil, false, "0.12.0"), nil},
		{"a newer bubblewrap", sandboxTestHost(nil, false, "1.0.0"), nil},
		{"root", sandboxTestHost(nil, true, "0.12.0"), []string{"root account"}},
		{"old bubblewrap", sandboxTestHost(nil, false, "0.11.9"), []string{"too old"}},
		{"unreadable version", sandboxTestHost(nil, false, "new"), []string{"too old"}},
		{"no bubblewrap", sandboxTestHost(nil, false, ""), []string{"was not found"}},
		{"hosted GitHub runner", sandboxTestHost(map[string]string{"CI": "true", "GITHUB_ACTIONS": "true", "RUNNER_ENVIRONMENT": "github-hosted"}, false, "0.12.0"), nil},
		{"self-hosted GitHub runner", sandboxTestHost(map[string]string{"GITHUB_ACTIONS": "true", "RUNNER_ENVIRONMENT": "self-hosted"}, false, "0.12.0"), []string{"self-hosted CI runner"}},
		{"another CI", sandboxTestHost(map[string]string{"CI": "1"}, false, "0.12.0"), []string{"cannot be told apart"}},
	}
	for _, c := range cases {
		got := machineRefusals(c.host)
		if len(got) != len(c.want) {
			t.Fatalf("%s: got %q", c.name, got)
		}
		for i := range c.want {
			if !strings.Contains(got[i], c.want[i]) {
				t.Errorf("%s: got %q, want %q", c.name, got[i], c.want[i])
			}
		}
	}
}

// The files are our own and harmless: the scripts only print a word, and nothing runs them.
func TestSandboxPlanListsInstallScriptsAndRunsNothing(t *testing.T) {
	root := t.TempDir()
	modules := filepath.Join(root, "node_modules")
	write := func(dir, body string) {
		if err := os.MkdirAll(filepath.Join(modules, dir), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(modules, dir, "package.json"), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("plain", `{"name":"plain","scripts":{"test":"echo test"}}`)
	write("hooked", `{"name":"hooked","scripts":{"postinstall":"echo hello-from-the-script"}}`)
	write("flagged", `{"name":"flagged","scripts":{"preinstall":"echo hello"}}`)

	target := ecosystems.Target{Ecosystem: "javascript", EngineSlug: "npm", Path: modules, Label: "node_modules"}
	res := &malscanResult{Targets: []ecosystems.Target{target}}
	res.cleared = []clearedMalscanFinding{{malscanFinding: malscanFinding{File: "node_modules/flagged/index.js"}}}

	var out strings.Builder
	writeSandboxPlan(&out, res, root, sandboxTestHost(nil, false, "0.12.0"))
	got := out.String()

	for _, want := range []string{
		"Nothing was run",
		"install scripts: 2",
		"hooked (postinstall)",
		"would run",
		"flagged (preinstall)",
		"refused: this scan has a finding in it",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in:\n%s", want, got)
		}
	}
	for _, unwanted := range []string{"plain", "hello"} {
		if strings.Contains(got, unwanted) {
			t.Errorf("%q must not be shown:\n%s", unwanted, got)
		}
	}
}
