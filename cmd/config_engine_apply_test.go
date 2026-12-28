package cmd

import (
	"bytes"
	configschemas "github.com/vulnetix/config-schemas"
	"gopkg.in/yaml.v3"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func applyArgs(t *testing.T) []string {
	return []string{"-f", gateFile(t, ""), "--manager", "gitops:acme/platform", "--auto-approve"}
}

// A 207 from apply, or an object whose phase is Failed, is a failed step.
func TestConfigApplyPartialFailureExitsNonZero(t *testing.T) {
	for name, tc := range map[string]struct {
		code   int
		failed int
		phase  string
	}{
		"207 with a failed object": {code: 207, failed: 1, phase: "Failed"},
		"207 alone":                {code: 207, phase: "Applied"},
		"a failed phase on a 200":  {phase: "Failed"},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFakeEngine(t)
			f.applyCode, f.applyFailed = tc.code, tc.failed
			f.applyItems = []any{map[string]any{"kind": "QualityGate", "name": "default", "action": "update",
				"status": map[string]any{"phase": tc.phase, "message": "guardian refused the write"}}}
			out, _, err := runCmd(t, newConfigApplyCommand(), "", applyArgs(t)...)
			if err == nil {
				t.Fatalf("a partial apply must fail:\n%s", out)
			}
			if got := ExitCode(err); got != ExitFailure {
				t.Fatalf("exit %d, want %d (%v)", got, ExitFailure, err)
			}
			if !strings.Contains(err.Error(), "applied only in part") {
				t.Fatalf("error %q", err)
			}
			if tc.phase == "Failed" && !strings.Contains(out, "guardian refused the write") {
				t.Fatalf("the failure reason is not shown:\n%s", out)
			}
		})
	}
}

func TestConfigApplyCleanSuccessStillExitsZero(t *testing.T) {
	f := newFakeEngine(t)
	f.applyItems = []any{map[string]any{"kind": "QualityGate", "name": "default", "action": "update",
		"status": map[string]any{"phase": "Applied"}}}
	if _, _, err := runCmd(t, newConfigApplyCommand(), "", applyArgs(t)...); err != nil {
		t.Fatal(err)
	}
}

func TestConfigPlanForbiddenNamesOwnerOnlyKinds(t *testing.T) {
	f := newFakeEngine(t)
	f.status["/config/plan"] = 403
	f.errBody = map[string]any{"error": "this token's role is admin; plan, apply and export need owner or admin"}
	doc := writeConfigFile(t, t.TempDir(), "org.yaml", "apiVersion: vulnetix.com/v1\nkind: Organization\nmetadata: {name: default}\nspec: {}\n")
	_, _, err := runCmd(t, newConfigPlanCommand(), "", "-f", doc, "--manager", "gitops:acme/platform")
	if err == nil {
		t.Fatal("expected a refusal")
	}
	if !strings.Contains(err.Error(), "Organization can only be planned and applied with an owner token") {
		t.Fatalf("no owner hint: %v", err)
	}
}

// With no -f, plan reads .vulnesis/config and the well-known files.
func TestConfigPlanIncludesWellKnownFiles(t *testing.T) {
	f := newFakeEngine(t)
	dir := t.TempDir()
	t.Chdir(dir)
	writeConfigFile(t, filepath.Join(dir, ".vulnesis", "config"), "gate.yaml", validGate)
	writeConfigFile(t, filepath.Join(dir, ".vulnesis"), "ai-firewall.yaml", "apiVersion: vulnetix.com/v1\nkind: AiFirewallPolicy\nspec: {}\n")
	lp, err := configschemas.Example("LicensePolicy", configschemas.Examples("LicensePolicy")[0])
	if err != nil {
		t.Fatal(err)
	}
	lpDocs, err := configschemas.Decode(bytes.NewReader(lp))
	if err != nil || len(lpDocs) == 0 {
		t.Fatal(err)
	}
	lpYAML, _ := yaml.Marshal(lpDocs[0].Value)
	writeConfigFile(t, filepath.Join(dir, ".vulnesis"), "license-policy.yaml", string(lpYAML))
	_, errOut, err := runCmd(t, newConfigPlanCommand(), "", "--manager", "gitops:acme/platform")
	if err != nil {
		t.Fatalf("%v\n%s", err, errOut)
	}
	var kinds []string
	for _, d := range f.lastBody("/config/plan")["documents"].([]any) {
		kinds = append(kinds, d.(map[string]any)["kind"].(string))
	}
	got := strings.Join(kinds, ",")
	if !strings.Contains(got, "QualityGate") || !strings.Contains(got, "AiFirewallPolicy") {
		t.Fatalf("sent %s", got)
	}
	if strings.Contains(got, "LicensePolicy") || !strings.Contains(errOut, "LicensePolicy") {
		t.Fatalf("LicensePolicy is validated here, not sent: sent %s\n%s", got, errOut)
	}
}

// Organization.spec.driftProtection came with config-schemas v1.15.0: a CLI
// that embeds an older release refuses the document, so it is held here.
func TestConfigPlanSendsOrganizationDriftProtection(t *testing.T) {
	f := newFakeEngine(t)
	doc := writeConfigFile(t, t.TempDir(), "org.yaml", "apiVersion: vulnetix.com/v1\nkind: Organization\nmetadata: {name: default}\nspec:\n  driftProtection: true\n")
	if _, errOut, err := runCmd(t, newConfigValidateCommand(), "", "-f", doc); err != nil {
		t.Fatalf("validate: %v\n%s", err, errOut)
	}
	if _, errOut, err := runCmd(t, newConfigPlanCommand(), "", "-f", doc, "--manager", "gitops:acme/platform"); err != nil {
		t.Fatalf("plan: %v\n%s", err, errOut)
	}
	docs, _ := f.lastBody("/config/plan")["documents"].([]any)
	if len(docs) != 1 {
		t.Fatalf("documents %v", docs)
	}
	spec := docs[0].(map[string]any)["spec"].(map[string]any)
	if spec["driftProtection"] != true {
		t.Fatalf("spec %v", spec)
	}
}

// The server gives a new service account's key once, in the apply's answer.
func TestConfigApplyHandsOverServiceAccountCredentials(t *testing.T) {
	engine := func(t *testing.T) {
		f := newFakeEngine(t)
		f.applyItems = []any{map[string]any{"kind": "ServiceAccount", "name": "ci", "action": "create",
			"status": map[string]any{"phase": "Applied", "objectUuid": "11111111-2222-4333-8444-555555555555", "principal": "acme:ci", "apiKey": "the-api-key", "secret": "the-secret"}}}
	}
	terminal := func(t *testing.T, yes bool) {
		old := configStdoutIsTerminal
		configStdoutIsTerminal = func() bool { return yes }
		t.Cleanup(func() { configStdoutIsTerminal = old })
	}
	t.Run("a terminal shows them", func(t *testing.T) {
		engine(t)
		terminal(t, true)
		out, _, err := runCmd(t, newConfigApplyCommand(), "", applyArgs(t)...)
		if err != nil {
			t.Fatal(err)
		}
		for _, want := range []string{"the-api-key", "the-secret", "11111111-2222-4333-8444-555555555555"} {
			if !strings.Contains(out, want) {
				t.Errorf("%q is not shown:\n%s", want, out)
			}
		}
	})
	t.Run("a log does not keep them", func(t *testing.T) {
		engine(t)
		terminal(t, false)
		out, errOut, err := runCmd(t, newConfigApplyCommand(), "", applyArgs(t)...)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(out+errOut, "the-api-key") || strings.Contains(out+errOut, "the-secret") {
			t.Fatalf("a credential went to a log:\n%s%s", out, errOut)
		}
		if !strings.Contains(errOut, "--credentials-file") {
			t.Fatalf("no word on how to get them:\n%s", errOut)
		}
	})
	t.Run("a file holds them", func(t *testing.T) {
		engine(t)
		terminal(t, true)
		file := filepath.Join(t.TempDir(), "keys.json")
		out, _, err := runCmd(t, newConfigApplyCommand(), "", append(applyArgs(t), "--credentials-file", file)...)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(out, "the-api-key") {
			t.Fatalf("also shown on the terminal:\n%s", out)
		}
		b, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(b), `"apiKey": "the-api-key"`) || !strings.Contains(string(b), `"secret": "the-secret"`) {
			t.Fatalf("file: %s", b)
		}
		if st, _ := os.Stat(file); st.Mode().Perm() != 0o600 {
			t.Fatalf("mode %v, want 0600", st.Mode().Perm())
		}
	})
	t.Run("an existing file stops it before the apply", func(t *testing.T) {
		engine(t)
		file := filepath.Join(t.TempDir(), "keys.json")
		if err := os.WriteFile(file, []byte("mine"), 0o600); err != nil {
			t.Fatal(err)
		}
		out, _, err := runCmd(t, newConfigApplyCommand(), "", append(applyArgs(t), "--credentials-file", file)...)
		if err == nil || strings.Contains(out, "Applied:") {
			t.Fatalf("applied over an existing file: %v\n%s", err, out)
		}
		if b, _ := os.ReadFile(file); string(b) != "mine" {
			t.Fatalf("the file was changed: %s", b)
		}
	})
}
