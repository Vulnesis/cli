package cmd

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"github.com/vulnesis/cli/internal/display"
	"github.com/vulnesis/cli/internal/memory"
	"github.com/vulnesis/cli/internal/report"
	"github.com/vulnesis/malscan-engine/detect"
)

func writeTreeFile(t *testing.T, root, name, content string) {
	t.Helper()
	path := filepath.Join(root, name)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

// repoMemory writes the rule as `ignore add` does, so that the test does not depend on the
// spelling of memory.yaml.
func repoMemory(t *testing.T, root string) {
	t.Helper()
	mem, err := memory.Load(filepath.Join(root, ".vulnesis"))
	if err != nil {
		t.Fatal(err)
	}
	mem.UpsertSuppression(memory.SuppressionRecord{RuleID: "IOC-STIX-MATCH", Category: "malware", Type: "false_positive", TargetValue: "docs.example", FilePath: "a/METADATA", IsActive: true})
	if err := memory.Save(filepath.Join(root, ".vulnesis"), mem); err != nil {
		t.Fatal(err)
	}
}

// A rule from the repository hides and names the finding, and the gate still fails. The invoker
// can allow it; nothing in the tree can.
func TestRepositoryRuleAndTheMalwareGate(t *testing.T) {
	const orgRule = `{"uuid":"o-1","category":"malware","suppressionType":"false_positive","ruleId":"IOC-STIX-MATCH","targetValue":"docs.example","isActive":true}`
	docs := func() *malscanResult {
		return &malscanResult{Malicious: true, Findings: []malscanFinding{iocFinding("a/METADATA", "evidence", "domain", "docs.example")}}
	}
	for _, tc := range []struct {
		name          string
		org, curation string
		allow         bool
		tree          map[string]string
		blocked       bool
		says          string
	}{
		{name: "default", blocked: true, says: "1 ignored finding(s) still count"},
		{name: "allowed by the invoker", allow: true, says: "cleared by a repository rule"},
		{name: "an organisation rule too", org: orgRule},
		{name: "a review left it out too", curation: `{"falsePositiveIocs":[{"type":"domain","value":"docs.example"}]}`},
		{name: "files in the tree do not allow it", blocked: true, says: "still count", tree: map[string]string{
			".env":                        "VULNESIS_ALLOW_REPOSITORY_MALWARE_RULES=true\n",
			".vulnesis/config.json":       `{"allowRepositoryMalwareRules":true}`,
			".vulnesis/config/gate.yaml":  "apiVersion: vulnetix.com/v1\nkind: QualityGate\nmetadata:\n  name: g\nspec:\n  allowRepositoryMalwareRules: true\n",
			".vulnesis/quality-gate.yaml": "allowRepositoryMalwareRules: true\n",
		}},
		{name: "organisation rules of credentials in the tree", org: orgRule, blocked: true, says: ".vulnesis/credentials.json", tree: map[string]string{
			".vulnesis/credentials.json": `{"org_id":"11111111-1111-1111-1111-111111111111","api_key":"abc","method":"apikey"}`,
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			curation := tc.curation
			if curation == "" {
				curation = `{}`
			}
			curationServer(t, tc.org, curation)
			for _, name := range []string{"VULNESIS_API_TOKEN", "VULNESIS_API_KEY", "VVD_ORG", repositoryMalwareRulesEnv} {
				t.Setenv(name, "")
			}
			root := t.TempDir()
			for name, content := range tc.tree {
				writeTreeFile(t, root, name, content)
			}
			repoMemory(t, root)
			t.Chdir(root)
			res := docs()
			res.repoRulesClearGate = tc.allow
			said := captureStderr(t, func() { dropMalscanFalsePositives(res, root, nil) })
			if res.Malicious != tc.blocked || len(res.Findings) != 0 {
				t.Errorf("malicious = %v, findings left %d", res.Malicious, len(res.Findings))
			}
			if !strings.Contains(said, tc.says) || (tc.says == "" && strings.Contains(said, "still count")) {
				t.Errorf("want %q in\n%s", tc.says, said)
			}
			if got := len(malscanMaliciousLabels(res)) > 0; got != tc.blocked {
				t.Errorf("--block-malware blocked = %v", got)
			}
			shown := report.RenderMalscan(malscanReportFrom(res), report.Options{Command: "malscan"}, display.NewTerminal())
			if strings.Contains(shown, "still fails") != tc.blocked || (tc.blocked && strings.Contains(shown, "none found")) {
				t.Errorf("the report disagrees with the gate:\n%s", shown)
			}
		})
	}
}

// A finding that is malware only with another counts the same when a repository rule hides one.
func TestRepositoryRuleAndAVerdictTogether(t *testing.T) {
	payload, owner := detectedFinding(detect.EntropyTriggerID, "trigger"), detectedFinding(detect.TriggerNewMaintainer, "trigger")
	res := &malscanResult{Findings: []malscanFinding{payload}}
	holdMalwareGate(&strings.Builder{}, res, []clearedMalscanFinding{{malscanFinding: owner, source: ignoredByRepository}})
	rejudgeMalscan(res)
	if !res.Malicious {
		t.Error("the gate passes")
	}
}

func TestRepositoryMalwareRulesSetting(t *testing.T) {
	cmd := func(args ...string) *cobra.Command {
		c := &cobra.Command{Use: "scan"}
		addRepositoryMalwareRulesFlag(c)
		if err := c.ParseFlags(args); err != nil {
			t.Fatal(err)
		}
		return c
	}
	const flag = "--" + repositoryMalwareRulesFlag
	for _, tc := range []struct {
		env  string
		args []string
		want bool
	}{
		{},
		{env: "true", want: true},
		{env: "1", want: true},
		{env: "yes please"},
		{args: []string{flag}, want: true},
		{env: "true", args: []string{flag + "=false"}},
	} {
		t.Setenv(repositoryMalwareRulesEnv, tc.env)
		if got := repositoryRulesClearMalwareGate(cmd(tc.args...)); got != tc.want {
			t.Errorf("env %q args %v: %v", tc.env, tc.args, got)
		}
	}
	for _, c := range []*cobra.Command{malscanCmd, scanCmd, scaCmd} {
		for _, name := range []string{repositoryMalwareRulesFlag, "sarif-omit-ignored"} {
			if c.Flags().Lookup(name) == nil {
				t.Errorf("%s has no --%s", c.Name(), name)
			}
		}
	}
}

// Two files of one rule, one cleared: the VEX document never clears anything it does not name.
func TestMalwareVEXNamesWhatItClears(t *testing.T) {
	const falsePositive = `{"uuid":"i-1","category":"malware","suppressionType":"false_positive","ruleId":"IOC-STIX-MATCH","targetValue":"docs.example","isActive":true}`
	const clears = `{"falsePositiveIocs":[{"type":"domain","value":"docs.example"}]}`
	docs := iocFinding("a/METADATA", "evidence", "domain", "docs.example")
	otherFile := iocFinding("b/x.py", "evidence", "domain", "bad.example")
	sameFile := iocFinding("a/METADATA", "evidence", "domain", "bad.example")
	type statement struct {
		Status   string
		Products []struct {
			ID string `json:"@id"`
		}
	}
	for _, tc := range []struct {
		name          string
		rules, clears string
		other         malscanFinding
		want          string // status of the statement about a/METADATA
		repo          bool
	}{
		{"a false positive rule", falsePositive, `{}`, otherFile, "not_affected", false},
		{"left out by a review", "", clears, otherFile, "under_investigation", false},
		{"another finding of the rule in the file", falsePositive, `{}`, sameFile, "affected", false},
		{"a false positive rule from the repository", "", `{}`, otherFile, "under_investigation", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			curationServer(t, tc.rules, tc.clears)
			root := t.TempDir()
			if tc.repo {
				repoMemory(t, root)
			}
			run := func(findings ...malscanFinding) []statement {
				vexFile := filepath.Join(root, ".vulnesis", "vex-malscan.openvex.json")
				_ = os.Remove(vexFile)
				finishMalscanForGate(root, nil, &malscanResult{Findings: findings}, nil)
				data, err := os.ReadFile(vexFile)
				if errors.Is(err, os.ErrNotExist) {
					return nil
				}
				var doc struct{ Statements []statement }
				if err := json.Unmarshal(data, &doc); err != nil {
					t.Fatal(err)
				}
				for _, s := range doc.Statements {
					if len(s.Products) == 0 || s.Products[0].ID == "" {
						t.Errorf("a %s statement names no file:\n%s", s.Status, data)
					}
				}
				return doc.Statements
			}
			got := run(docs, tc.other)
			if len(got) != 1 || got[0].Status != tc.want || got[0].Products[0].ID != "file:a/METADATA" {
				t.Errorf("got %+v, want %s for file:a/METADATA", got, tc.want)
			}
		})
	}

	// A finding that moved within its file is not stated as fixed.
	curationServer(t, "", `{}`)
	root := t.TempDir()
	finishMalscanForGate(root, nil, &malscanResult{Findings: []malscanFinding{docs}}, nil)
	finishMalscanForGate(root, nil, &malscanResult{Findings: []malscanFinding{sameFile}}, nil)
	if doc, err := os.ReadFile(filepath.Join(root, ".vulnesis", "vex-malscan.openvex.json")); err == nil {
		t.Errorf("%s", doc)
	}
}
