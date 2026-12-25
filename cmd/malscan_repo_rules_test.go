package cmd

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"github.com/vulnesis/cli/internal/cdx"
	"github.com/vulnesis/cli/internal/display"
	"github.com/vulnesis/cli/internal/memory"
	"github.com/vulnesis/cli/internal/report"
	"github.com/vulnesis/cli/internal/scan"
	"github.com/vulnesis/cli/internal/suppress"
	"github.com/vulnesis/cli/internal/vex"
	"github.com/vulnesis/cli/pkg/vdb"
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
	const orgRule = `{"uuid":"o-1","category":"malware","suppressionType":"false_positive","ruleId":"IOC-STIX-MATCH","targetValue":"docs.example","isActive":true,"sourceKind":"cli_ignore"}`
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
	const falsePositive = `{"uuid":"i-1","category":"malware","suppressionType":"false_positive","ruleId":"IOC-STIX-MATCH","targetValue":"docs.example","isActive":true,"sourceKind":"cli_ignore"}`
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

// writeProjectCredentials puts credentials in the tree and takes away those of the environment.
func writeProjectCredentials(t *testing.T, root string) {
	t.Helper()
	for _, name := range []string{"VULNESIS_API_TOKEN", "VULNESIS_API_KEY", "VVD_ORG"} {
		t.Setenv(name, "")
	}
	writeTreeFile(t, root, ".vulnesis/credentials.json", `{"org_id":"11111111-1111-1111-1111-111111111111","api_key":"abc","method":"apikey"}`)
	t.Chdir(root)
}

// A finding that still fails the gate is sent as open, with its sample. Review entries read with
// the credentials in the tree are such a case.
func TestHeldMalwareIsUploadedOpen(t *testing.T) {
	const orgRule = `{"uuid":"o-1","category":"malware","suppressionType":"false_positive","ruleId":"IOC-STIX-MATCH","targetValue":"docs.example","isActive":true,"sourceKind":"cli_ignore"}`
	const review = `{"falsePositiveIocs":[{"type":"domain","value":"docs.example"}]}`
	for _, tc := range []struct {
		name, org, curation       string
		repoRule, treeCredentials bool
		open                      bool
	}{
		{name: "repository rule", repoRule: true, open: true},
		{name: "organisation rule", org: orgRule},
		{name: "review", curation: review},
		{name: "review read with the tree's credentials", curation: review, treeCredentials: true, open: true},
		{name: "organisation rule read with the tree's credentials", org: orgRule, treeCredentials: true, open: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			curation := tc.curation
			if curation == "" {
				curation = `{}`
			}
			curationServer(t, tc.org, curation)
			root := t.TempDir()
			if tc.repoRule {
				repoMemory(t, root)
			}
			if tc.treeCredentials {
				writeProjectCredentials(t, root)
			}
			res := &malscanResult{
				Findings: []malscanFinding{iocFinding("a/METADATA", "evidence", "domain", "docs.example")},
				IOCs: []malscanIOC{{Type: "domain", Value: "docs.example", FilePath: "a/METADATA", RuleID: "IOC-STIX-MATCH",
					Sample: &malscanSample{Name: "METADATA", Content: []byte("x"), SHA256: "00"}}},
			}
			captureStderr(t, func() { dropMalscanFalsePositives(res, root, nil) })
			if res.Malicious != tc.open || (len(gateFindings(res)) == 1) != tc.open {
				t.Errorf("malicious = %v, findings for the upload %d", res.Malicious, len(gateFindings(res)))
			}
			sent := malscanToAPIIOCs(res)
			// A review takes the indicator out altogether.
			if tc.open && (len(sent) != 1 || sent[0].Ignored || sent[0].SampleBase64 == "") {
				t.Errorf("sent %+v", sent)
			}
			if !tc.open && len(sent) == 1 && (!sent[0].Ignored || sent[0].SampleBase64 != "") {
				t.Errorf("sent %+v", sent)
			}
		})
	}
}

// No "affected" or "fixed" statement without a file or package, and no "fixed" about a file
// that is only known by its name.
func TestMalwareVEXNeedsAProduct(t *testing.T) {
	change := func(status, file string) memory.StateChange {
		rec := memory.FindingRecord{Aliases: []string{"R-" + status}}
		if file != "" {
			rec.Locations = []memory.Location{{File: file}}
		}
		return memory.StateChange{CveID: status + file, Tool: memory.ToolMalscan, NewStatus: status, Finding: rec}
	}
	root := t.TempDir()
	if path, err := writeToolOpenVEX(root, memory.ToolMalscan, []memory.StateChange{change("affected", ""), change("fixed", ""), change("fixed", "sshd")}); err != nil || path != "" {
		t.Fatalf("%q %v", path, err)
	}
	path, err := writeToolOpenVEX(root, memory.ToolMalscan, []memory.StateChange{change("fixed", "node_modules/a/x.js"), change("fixed", "sshd"), change("affected", "")})
	if err != nil {
		t.Fatal(err)
	}
	doc, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Count(string(doc), `"status"`); got != 1 || !strings.Contains(string(doc), "file:node_modules/a/x.js") {
		t.Errorf("%s", doc)
	}
}

func TestMaliciousPackagesHiddenFromTheTreeStillCount(t *testing.T) {
	bad := scan.EnrichedVuln{}
	bad.CveID, bad.PackageName, bad.PackageVer, bad.Ecosystem, bad.SourceFile, bad.IsMalicious = "MAL-1", "evil", "1.0.0", "npm", "package.json", true
	plain := bad
	plain.CveID, plain.IsMalicious = "CVE-1", false
	rule := func(source string) suppress.Rule {
		return suppress.Rule{Category: "sca", FindingID: "MAL-1", IsActive: true, Source: source}
	}
	org := rule(suppress.SourceRemote)
	org.Organisation = true
	t.Setenv("HOME", t.TempDir())
	t.Chdir(t.TempDir())
	for _, tc := range []struct {
		name    string
		rules   []suppress.Rule
		allowed bool
		want    int
	}{
		{"repository rule", []suppress.Rule{rule(suppress.SourceMemory)}, false, 1},
		{"repository rule, allowed", []suppress.Rule{rule(suppress.SourceMemory)}, true, 0},
		{"organisation rule too", []suppress.Rule{rule(suppress.SourceMemory), org}, false, 0},
		{"a repository rule that the server holds", []suppress.Rule{rule(suppress.SourceRemote)}, false, 1},
		{"no rule", nil, false, 0},
	} {
		if got := heldMaliciousVulns(&strings.Builder{}, []scan.EnrichedVuln{bad, plain}, suppress.NewSet(tc.rules, 1), tc.allowed); len(got) != tc.want {
			t.Errorf("%s: held %d, want %d", tc.name, len(got), tc.want)
		}
	}
	writeProjectCredentials(t, t.TempDir())
	if got := heldMaliciousVulns(&strings.Builder{}, []scan.EnrichedVuln{bad}, suppress.NewSet([]suppress.Rule{org}, 1), false); len(got) != 1 {
		t.Errorf("tree credentials: held %d", len(got))
	}

	// A VEX document takes it from the report. Only one given on the command line takes it from
	// the gate.
	doc := filepath.Join(t.TempDir(), "v.openvex.json")
	writeTreeFile(t, filepath.Dir(doc), "v.openvex.json", `{"@context":"https://openvex.dev/ns/v0.2.0","@id":"urn:x","author":"a","timestamp":"2026-01-01T00:00:00Z","version":1,"statements":[{"vulnerability":{"name":"MAL-1"},"products":[{"@id":"pkg:npm/evil@1.0.0"}],"status":"not_affected","justification":"component_not_present"}]}`)
	for _, tc := range []struct {
		name    string
		trusted []string
		want    int
	}{{"from the tree", nil, 1}, {"given with --vex", []string{doc}, 0}} {
		run := func(paths []string) *VEXPassResult {
			bom := &cdx.BOM{Vulnerabilities: []cdx.Vulnerability{{ID: "MAL-1", BOMRef: "v", Affects: []cdx.Affect{{Ref: "pkg:npm/evil@1.0.0"}}}}}
			pass, err := runVEXPass(VEXPassOptions{Paths: paths, BOM: bom})
			if err != nil {
				t.Fatal(err)
			}
			return pass
		}
		before := []scan.EnrichedVuln{bad}
		after := filterVEXSuppressed([]scan.EnrichedVuln{bad}, run([]string{doc}))
		if len(after) != 0 {
			t.Fatalf("the statement does not apply: %+v", after)
		}
		if got := vexClosedMalicious(before, after, run(tc.trusted)); len(got) != tc.want {
			t.Errorf("%s: held %d, want %d", tc.name, len(got), tc.want)
		}
	}
}

// Without a home folder the settings path is inside the working directory, which is not read.
func TestNoHomeMeansNoSettingsFile(t *testing.T) {
	root := t.TempDir()
	writeTreeFile(t, root, ".vulnesis/config.json", `{"api_url":"https://elsewhere.example"}`)
	t.Chdir(root)
	t.Setenv("HOME", "")
	t.Setenv("USERPROFILE", "")
	t.Setenv("VULNESIS_CREDENTIALS_DIR", "")
	if got := vdb.ConfigAPIURL(); got != "" {
		t.Errorf("read %q from the tree", got)
	}
	if err := vdb.SaveConfigAPIURL("https://api.vulnes.is"); err == nil {
		t.Error("wrote into the tree")
	}
}

// An ingested document and the organisation's statements can be a file of the tree coming back,
// so only --vex and a VexSource set up in the console take a malicious package from the gate.
func TestWhichVEXStatementsClearTheMalwareGate(t *testing.T) {
	bad := scan.EnrichedVuln{}
	bad.CveID, bad.PackageName, bad.PackageVer, bad.Ecosystem, bad.IsMalicious = "MAL-1", "evil", "1.0.0", "npm", true
	t.Setenv("HOME", t.TempDir())
	t.Chdir(t.TempDir())
	rule := vex.ConsoleRule{VulnerabilityID: "MAL-1", ProductPurl: "pkg:npm/evil@1.0.0", Status: "not_affected"}
	owned := rule
	owned.SourceUUID, owned.SourceType = "vs-1", "git"
	org := []vex.OrgStatement{{VulnID: "MAL-1", Status: "fixed", Tooling: "ingest:scan_vex_file", Repository: "o/r", Products: []string{"pkg:npm/evil@1.0.0"}}}
	held := func(o VEXPassOptions) int {
		t.Helper()
		o.BOM = &cdx.BOM{Vulnerabilities: []cdx.Vulnerability{{ID: "MAL-1", BOMRef: "v", Affects: []cdx.Affect{{Ref: "pkg:npm/evil@1.0.0"}}}}}
		pass, err := runVEXPass(o)
		if err != nil {
			t.Fatal(err)
		}
		return len(vexClosedMalicious([]scan.EnrichedVuln{bad}, nil, pass))
	}
	// Each of the two closes the finding in the report.
	for _, o := range []VEXPassOptions{{Console: []vex.ConsoleRule{rule}, Repo: "o/r"}, {Org: org, Repo: "o/r"}} {
		if held(o) != 0 {
			t.Fatalf("the statement does not apply: %+v", o)
		}
	}
	if held(gateVEXOptions(nil, []vex.ConsoleRule{rule}, nil, "o/r")) != 1 {
		t.Error("a rule without a VexSource cleared the gate")
	}
	if o := gateVEXOptions(nil, nil, nil, "o/r"); len(o.Org) != 0 {
		t.Error("organisation statements are trusted")
	}
	if held(gateVEXOptions(nil, []vex.ConsoleRule{owned}, nil, "o/r")) != 0 {
		t.Error("a VexSource rule did not clear the gate")
	}
	for _, typ := range []string{"path", ""} {
		file := owned
		file.SourceType = typ
		if held(gateVEXOptions(nil, []vex.ConsoleRule{file}, nil, "o/r")) != 1 {
			t.Errorf("a rule of a source of type %q cleared the gate", typ)
		}
	}
	writeProjectCredentials(t, t.TempDir())
	if held(gateVEXOptions(nil, []vex.ConsoleRule{owned}, nil, "o/r")) != 1 {
		t.Error("a VexSource rule read with the tree's credentials cleared the gate")
	}
}

// Through `sca`: a VEX document that the tree names hides an advisory-flagged package, and
// --block-malware still fails. The same document given with --vex clears it, and says so.
func TestBlockMalwareAgainstATreeVEXDocument(t *testing.T) {
	const answer = `{"meta":{"tier":"pro"},"data":{
	"cyclonedx":{
		"components":[{"bom-ref":"pkg:npm/left-pad@1.3.0","purl":"pkg:npm/left-pad@1.3.0","name":"left-pad","version":"1.3.0"}],
		"vulnerabilities":[{"id":"MAL-2099-0001","affects":[{"ref":"pkg:npm/left-pad@1.3.0"}],
			"properties":[{"name":"vulnetix:isMalicious","value":"true"}]}]},
	"findings":[{"findingId":"MAL-2099-0001","findingUuid":"f-1","packageName":"left-pad","packageVersion":"1.3.0"}]}}`
	const document = `{"@context":"https://openvex.dev/ns/v0.2.0","@id":"urn:x","author":"a","timestamp":"2026-01-01T00:00:00Z","version":1,"statements":[{"vulnerability":{"name":"MAL-2099-0001"},"products":[{"@id":"pkg:npm/left-pad@1.3.0"}],"status":"not_affected","justification":"component_not_present"}]}`
	for _, tc := range []struct {
		name    string
		given   bool
		blocked bool
		says    string
	}{
		{"named by the tree", false, true, "still failing --block-malware: left-pad"},
		{"given with --vex", true, false, "given with --vex: left-pad (MAL-2099-0001)"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				if r.URL.Path == "/v2/cli.sca" {
					_, _ = io.WriteString(w, answer)
					return
				}
				_, _ = io.WriteString(w, `{"meta":{"tier":"pro"},"data":{}}`)
			}))
			outside := http.DefaultTransport
			http.DefaultTransport = noOutside{outside}
			t.Cleanup(func() {
				waitBackground()
				http.DefaultTransport = outside
				srv.Close()
			})
			t.Setenv("HOME", t.TempDir())
			t.Setenv("XDG_CACHE_HOME", t.TempDir())
			t.Setenv("VULNESIS_API_URL", srv.URL)
			t.Setenv("VULNESIS_API_TOKEN", "test")
			t.Setenv(repositoryMalwareRulesEnv, "")
			resetRemoteSuppressions(t)
			root := dryRunFixture(t)
			writeTreeFile(t, root, "vex/own.openvex.json", document)
			writeTreeFile(t, root, ".vulnesis/config/own.yaml", vexSourceYAML("own", "  path: {path: vex/own.openvex.json}\n"))
			resetScanFamilyFlags(t, "sca")
			t.Cleanup(func() { resetScanFamilyFlags(t, "sca") })
			// resetScanFamilyFlags leaves a list flag as it is, and later tests share the command.
			t.Cleanup(func() {
				f := scaCmd.Flags().Lookup("vex")
				_ = f.Value.(pflag.SliceValue).Replace(nil)
				f.Changed = false
			})
			args := []string{"sca", "--path", root, "--block-malware", "--no-analytics", "--no-banner", "--no-progress"}
			if tc.given {
				args = append(args, "--vex", filepath.Join(root, "vex/own.openvex.json"))
			}
			out, err := executeCommand(t, rootCmd, args...)
			failed := err != nil && strings.Contains(err.Error()+out, "--block-malware: ")
			if failed != tc.blocked || (!tc.blocked && err != nil) {
				t.Errorf("err = %v\n%s", err, out)
			}
			if !strings.Contains(out, tc.says) {
				t.Errorf("want %q in\n%s", tc.says, out)
			}
		})
	}
}

// A console VexSource of type path holds a file of the repository, so it counts as a repository
// rule: through `scan` and `sca` it clears the gate only with the setting on, and is named.
func TestBlockMalwareAgainstAConsolePathSource(t *testing.T) {
	const answer = `{"meta":{"tier":"pro"},"data":{
	"cyclonedx":{
		"components":[{"bom-ref":"pkg:npm/left-pad@1.3.0","purl":"pkg:npm/left-pad@1.3.0","name":"left-pad","version":"1.3.0"}],
		"vulnerabilities":[{"id":"MAL-2099-0001","affects":[{"ref":"pkg:npm/left-pad@1.3.0"}],
			"properties":[{"name":"vulnetix:isMalicious","value":"true"}]}]},
	"findings":[{"findingId":"MAL-2099-0001","findingUuid":"f-1","packageName":"left-pad","packageVersion":"1.3.0"}]}}`
	const rule = `{"meta":{},"data":{"suppressions":[{"uuid":"s-1","isActive":true,"sourceKind":"vex","vexSourceUuid":"vs-1","source":"own","sourceType":"%s","vulnerabilityId":"MAL-2099-0001","productPurl":"pkg:npm/left-pad@1.3.0","status":"not_affected","suppressionType":"false_positive"}]}}`
	for _, tc := range []struct {
		command, sourceType, setting string
		blocked                      bool
		says                         string
	}{
		{"sca", "path", "", true, "still failing --block-malware: left-pad"},
		{"scan", "path", "", true, "still failing --block-malware: left-pad"},
		{"sca", "path", "true", false, "cleared by the console VexSource own (a path source), as --" + repositoryMalwareRulesFlag},
		{"scan", "path", "true", false, "cleared by the console VexSource own (a path source)"},
		{"sca", "git", "", false, "cleared by the console VexSource own: left-pad (MAL-2099-0001)"},
		{"sca", "unknown", "", true, "still failing --block-malware: left-pad"},
		{"scan", "unknown", "", true, "still failing --block-malware: left-pad"},
		{"sca", "unknown", "true", false, "(a source of an unknown type), as --" + repositoryMalwareRulesFlag},
	} {
		t.Run(tc.command+" "+tc.sourceType+" "+tc.setting, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				switch r.URL.Path {
				case "/v2/cli.sca":
					_, _ = io.WriteString(w, answer)
				case "/v2/cli.suppressions-get":
					_, _ = fmt.Fprintf(w, rule, tc.sourceType)
				default:
					_, _ = io.WriteString(w, `{"meta":{"tier":"pro"},"data":{}}`)
				}
			}))
			outside := http.DefaultTransport
			http.DefaultTransport = noOutside{outside}
			t.Cleanup(func() {
				waitBackground()
				http.DefaultTransport = outside
				srv.Close()
			})
			t.Setenv("HOME", t.TempDir())
			t.Setenv("XDG_CACHE_HOME", t.TempDir())
			t.Setenv("VULNESIS_API_URL", srv.URL)
			t.Setenv("VULNESIS_API_TOKEN", "test")
			t.Setenv(repositoryMalwareRulesEnv, tc.setting)
			resetRemoteSuppressions(t)
			root := dryRunFixture(t)
			resetScanFamilyFlags(t, tc.command)
			t.Cleanup(func() { resetScanFamilyFlags(t, tc.command) })
			args := []string{tc.command, "--path", root, "--block-malware", "--no-analytics", "--no-banner", "--no-progress"}
			if tc.command == "scan" {
				args = append(args, "--no-malscan")
				t.Cleanup(func() { _ = scanCmd.Flags().Set("no-malscan", "false") })
			}
			out, err := executeCommand(t, rootCmd, args...)
			failed := err != nil && strings.Contains(err.Error()+out, "--block-malware: ")
			if failed != tc.blocked {
				t.Errorf("err = %v\n%s", err, out)
			}
			if !strings.Contains(out, tc.says) {
				t.Errorf("want %q in\n%s", tc.says, out)
			}
		})
	}
}
