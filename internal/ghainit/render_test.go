package ghainit

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestOneOrTwoLanguagesGetJobsAndARestStep(t *testing.T) {
	p := DefaultPolicy()
	out := Render(p, &Signals{Languages: []string{"python", "javascript"}, Managers: []string{"uv"}}, Options{})
	for _, want := range []string{
		"uses: Vulnesis/cli/sast/python@v0", "uses: Vulnesis/cli/sast/javascript@v0",
		"not-language: python,javascript", "uses: Vulnesis/cli/sca/uv@v0", "not-package-manager: uv",
		"artifact-name: sca",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	if strings.Count(out, "not-language:") != 1 {
		t.Error("exactly one leg carries the rest step")
	}
}

func TestThreeLanguagesUseTheHighLevelScanner(t *testing.T) {
	out := Render(DefaultPolicy(), &Signals{Languages: []string{"go", "python", "shell"}}, Options{})
	if !strings.Contains(out, "uses: Vulnesis/cli/sast@v0") || strings.Contains(out, "sast/go") {
		t.Errorf("three languages must use sast:\n%s", out)
	}
}

func TestRestStepForNamedLegs(t *testing.T) {
	p := DefaultPolicy()
	p.SAST = Selection{Names: []string{"typescript"}}
	if out := Render(p, &Signals{}, Options{}); !strings.Contains(out, "not-language: typescript") {
		t.Errorf("named legs keep the rest step:\n%s", out)
	}
	p.NoRest = true
	if out := Render(p, &Signals{}, Options{}); strings.Contains(out, "not-language") {
		t.Errorf("no_rest leaves it out:\n%s", out)
	}
}

func TestPrivateRepositoriesGuardOnBelaiBranches(t *testing.T) {
	p := DefaultPolicy()
	p.Triggers = TriggerBelai
	out := Render(p, &Signals{Languages: []string{"go"}}, Options{})
	if got := strings.Count(out, "startsWith(github.head_ref, 'belai/')"); got != strings.Count(out, "\n    runs-on:") {
		t.Errorf("every job needs the guard, %d of them have it:\n%s", got, out)
	}
	if !strings.Contains(out, "pull_request:") {
		t.Error("belai repositories scan pull requests")
	}
}

func TestPublicPullRequestsStayOffTheSelfHostedPool(t *testing.T) {
	p := DefaultPolicy()
	p.Triggers = TriggerPR
	out := Render(p, &Signals{}, Options{})
	if !strings.Contains(out, `github.event_name == 'pull_request' && fromJSON('["ubuntu-latest"]')`) {
		t.Errorf("runs-on must send pull requests to a hosted runner:\n%s", out)
	}
}

func TestGatesApplyToTheirScanner(t *testing.T) {
	p := DefaultPolicy()
	p.Gates = map[string]string{"sast": "critical", "secrets": "high"}
	out := Render(p, &Signals{Languages: []string{"go"}}, Options{})
	if !strings.Contains(out, "fail-on: critical") || !strings.Contains(out, "fail-on: high") {
		t.Errorf("gates missing:\n%s", out)
	}
	if !strings.Contains(out, "fail-on-findings: true") {
		t.Errorf("a gated step must fail its job:\n%s", out)
	}
}

func TestNormalizeIgnoresNarrowedRefs(t *testing.T) {
	a := "      - uses: Vulnesis/cli/sast/go@v0\n"
	b := "      - uses: Vulnesis/cli/sast/go@v0.24.0 # locked\n"
	if Normalize(a) != Normalize(b) {
		t.Error("a narrowed ref must not read as drift")
	}
}

func TestPublishAndTEAFollowTheLegs(t *testing.T) {
	p := DefaultPolicy()
	out := Render(p, &Signals{Managers: []string{"go"}}, Options{})
	for _, want := range []string{"needs: [secrets, sast, sca-go, sbom]", "Vulnesis/cli/gha-upload@v0", "Vulnesis/cli/tea-release@v0", "needs: [sbom]", "fetch-depth: 0", "continue-on-error: true", "types: [published]"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q:\n%s", want, out)
		}
	}
	p.TEA = &TEA{Off: true}
	if out := Render(p, &Signals{Managers: []string{"go"}}, Options{}); strings.Contains(out, "tea-release") {
		t.Error("tea off must drop the job")
	}
}

// The forge pass spends the repository's shared hourly token quota, so a pull
// request runs analyze without it, a push or a release reads a short recent
// window, and only a manual run reads the full one.
func TestAnalyzeBoundsTheForgePass(t *testing.T) {
	p := DefaultPolicy()
	p.Analyze = true
	out := Render(p, &Signals{}, Options{})
	var wf struct {
		Jobs map[string]struct {
			Steps []struct {
				Uses string            `yaml:"uses"`
				With map[string]string `yaml:"with"`
			} `yaml:"steps"`
		} `yaml:"jobs"`
	}
	if err := yaml.Unmarshal([]byte(out), &wf); err != nil {
		t.Fatalf("rendered workflow is not YAML: %v\n%s", err, out)
	}
	for _, s := range wf.Jobs["analyze"].Steps {
		if !strings.HasPrefix(s.Uses, "Vulnesis/cli/analyze@") {
			continue
		}
		want := "${{ github.event_name == 'pull_request' && '--no-forge' || github.event_name != 'workflow_dispatch' && '--forge-window-days=7' || '' }}"
		if got := s.With["extra-args"]; got != want {
			t.Errorf("analyze extra-args = %q, want %q", got, want)
		}
		return
	}
	t.Errorf("no analyze step:\n%s", out)
}

// A scanner given the job token resolves unknown licences through the GitHub
// API, which spends the repository's shared quota; a pull request withholds it.
func TestScannersGetNoTokenOnPullRequests(t *testing.T) {
	p := DefaultPolicy()
	p.Analyze, p.CBOM, p.AIBOM, p.License = true, true, true, true
	out := Render(p, &Signals{Languages: []string{"go"}, Managers: []string{"go"}}, Options{})
	var wf struct {
		Jobs map[string]struct {
			Steps []struct {
				Uses string            `yaml:"uses"`
				With map[string]string `yaml:"with"`
			} `yaml:"steps"`
		} `yaml:"jobs"`
	}
	if err := yaml.Unmarshal([]byte(out), &wf); err != nil {
		t.Fatalf("rendered workflow is not YAML: %v\n%s", err, out)
	}
	want := "${{ github.event_name != 'pull_request' && github.token || '' }}"
	for _, id := range []string{"sast-go", "sca-go", "license", "cbom", "aibom", "analyze", "sbom"} {
		job, ok := wf.Jobs[id]
		if !ok {
			t.Errorf("no %s job:\n%s", id, out)
			continue
		}
		for _, s := range job.Steps {
			if !strings.HasPrefix(s.Uses, "Vulnesis/cli/") {
				continue
			}
			if got := s.With["github-token"]; got != want {
				t.Errorf("%s %s github-token = %q, want %q", id, s.Uses, got, want)
			}
		}
	}
}

// A prior step writes the file its extra reads and publishes nothing, so a scanner run
// there gets no token, on any event: with the action's default token it looked up
// licences against the repository's GitHub API quota.
func TestPriorScannerStepsGetNoToken(t *testing.T) {
	p := DefaultPolicy()
	p.Extras = []Extra{
		{Action: "bom-validate", Prior: []string{"sbom"}},
		{Action: "github-advisories", Prior: []string{"sast/go"}},
		{Action: "report", Prior: []string{"gha-status"}},
	}
	out := Render(p, &Signals{}, Options{})
	var wf struct {
		Jobs map[string]struct {
			Steps []struct {
				Uses string             `yaml:"uses"`
				With map[string]*string `yaml:"with"`
			} `yaml:"steps"`
		} `yaml:"jobs"`
	}
	if err := yaml.Unmarshal([]byte(out), &wf); err != nil {
		t.Fatalf("rendered workflow is not YAML: %v\n%s", err, out)
	}
	for id, prior := range map[string]string{"bom-validate": "sbom", "github-advisories": "sast/go", "report": "gha-status"} {
		steps := wf.Jobs[id].Steps
		i := 0
		for i < len(steps) && !strings.HasPrefix(steps[i].Uses, "Vulnesis/cli/") {
			i++
		}
		if i >= len(steps)-1 || !strings.HasPrefix(steps[i].Uses, "Vulnesis/cli/"+prior+"@") {
			t.Fatalf("%s: prior step missing:\n%s", id, out)
		}
		tok, set := steps[i].With["github-token"]
		if prior == "gha-status" {
			if set {
				t.Errorf("%s: a prior that is not a scanner keeps the action's default token", id)
			}
			continue
		}
		if !set || tok == nil || *tok != "" {
			t.Errorf("%s: prior %s github-token = %v, want an empty string\n%s", id, prior, tok, out)
		}
	}
}

func TestSetupExtraTakesNoInputs(t *testing.T) {
	p := DefaultPolicy()
	p.Extras = []Extra{{Action: "setup", Then: []string{"vulnesis version"}}}
	out := Render(p, &Signals{}, Options{})
	if !strings.Contains(out, "Vulnesis/cli/setup@v0") || strings.Contains(out, "setup@v0\n        with:") || !strings.Contains(out, "- run: vulnesis version") {
		t.Errorf("setup must render bare:\n%s", out)
	}
}

func TestExtrasRenderTheirInputs(t *testing.T) {
	p := DefaultPolicy()
	p.Extras = []Extra{{Action: "bom-validate", Run: []string{"echo hi"}, With: map[string]string{"file": "x.cdx.json"}, Permissions: map[string]string{"issues": "read"}}}
	out := Render(p, &Signals{}, Options{})
	for _, want := range []string{"  bom-validate:\n", "- run: echo hi", "file: x.cdx.json", "issues: read"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q:\n%s", want, out)
		}
	}
}

func TestPolicyValuesSurviveAsYAML(t *testing.T) {
	for in, want := range map[string]string{
		"python,javascript": "python,javascript", "echo hi": "echo hi", "*.cdx.json": `"*.cdx.json"`,
		"a: b": `"a: b"`, "x # y": `"x # y"`, "[a]": `"[a]"`, "- x": `"- x"`, "null": `"null"`,
		"${{ github.event_name == 'push' }}": "${{ github.event_name == 'push' }}", "true": "true",
	} {
		if got := yamlValue(in); got != want {
			t.Errorf("yamlValue(%q) = %s, want %s", in, got, want)
		}
	}
}

func TestForkBranchNamedBelaiDoesNotGuardIn(t *testing.T) {
	p := DefaultPolicy()
	p.Triggers = TriggerBelai
	out := Render(p, &Signals{Languages: []string{"go"}}, Options{})
	if !strings.Contains(out, "github.event.pull_request.head.repo.full_name == github.repository") {
		t.Errorf("a fork's belai/ branch must not pass the guard:\n%s", out)
	}
}

func TestRestStepRunsAfterAGatedFailure(t *testing.T) {
	p := DefaultPolicy()
	p.Gates = map[string]string{"sast": "critical"}
	out := Render(p, &Signals{Languages: []string{"go"}}, Options{})
	if !strings.Contains(out, "Vulnesis/cli/sast@v0\n        if: ${{ !cancelled() }}") {
		t.Errorf("the rest step must run when the leg's gate fails:\n%s", out)
	}
}

func TestNoDetectedLanguageStillGetsSAST(t *testing.T) {
	out := Render(DefaultPolicy(), &Signals{}, Options{})
	if !strings.Contains(out, "Vulnesis/cli/sast@v0") {
		t.Errorf("source below the threshold is still scanned:\n%s", out)
	}
}

func TestHighLevelSCAAndSBOMDoNotShareAnArtifactName(t *testing.T) {
	out := Render(DefaultPolicy(), &Signals{Managers: []string{"go", "npm", "pip"}}, Options{})
	if strings.Count(out, "artifact-name: sca\n") != 1 || !strings.Contains(out, "artifact-name: sca-scan") {
		t.Errorf("one artifact named sca:\n%s", out)
	}
}

func TestPolicyValidation(t *testing.T) {
	bad := []*Policy{
		{Triggers: "pul"},
		{Triggers: TriggerPush, Runner: "x'] }"},
		{Triggers: TriggerPush, SAST: Selection{Names: []string{"cobol"}}},
		{Triggers: TriggerPush, SCA: Selection{Names: []string{"leftpad"}}},
		{Triggers: TriggerPush, Extras: []Extra{{Action: "sast@evil"}}},
		{Triggers: TriggerPush, Extras: []Extra{{Action: "gha-audit", ID: "x\ny"}}},
	}
	for i, p := range bad {
		if p.Validate() == nil {
			t.Errorf("policy %d should be refused", i)
		}
	}
	if err := (&Policy{Triggers: TriggerPR, Runner: "vulnesis-cf", SAST: Selection{Names: []string{"typescript"}}, Extras: []Extra{{Action: "sast/go"}, {Action: "."}}}).Validate(); err != nil {
		t.Errorf("a good policy was refused: %v", err)
	}
}

// The TEA job downloads the BOM artifacts with a brace glob. The value reaches
// the workflow through yamlValue, so a pre-quoted literal ends up with its quotes
// inside the pattern, which matches no artifact: the job then publishes an empty
// collection and, with continue-on-error, still passes.
func TestTEADownloadPatternIsTheBareGlob(t *testing.T) {
	out := Render(DefaultPolicy(), &Signals{Managers: []string{"go"}}, Options{})
	var wf struct {
		Jobs map[string]struct {
			Steps []struct {
				Uses string            `yaml:"uses"`
				With map[string]string `yaml:"with"`
			} `yaml:"steps"`
		} `yaml:"jobs"`
	}
	if err := yaml.Unmarshal([]byte(out), &wf); err != nil {
		t.Fatalf("rendered workflow is not YAML: %v\n%s", err, out)
	}
	found := false
	for _, s := range wf.Jobs["tea"].Steps {
		if !strings.HasPrefix(s.Uses, "actions/download-artifact@") {
			continue
		}
		found = true
		if got := s.With["pattern"]; got != "{sca,cbom,aibom}" {
			t.Errorf("download pattern = %q, want {sca,cbom,aibom}", got)
		}
	}
	if !found {
		t.Errorf("the tea job has no download-artifact step:\n%s", out)
	}
}

func TestGoModulesAreDownloadedBeforeTheLicenceScan(t *testing.T) {
	p := DefaultPolicy()
	p.License = true
	out := Render(p, &Signals{Languages: []string{"go"}, GoModule: true}, Options{})
	lic := out[strings.Index(out, "  license:\n"):]
	lic = lic[:strings.Index(lic, "\n\n")]
	setup := strings.Index(lic, "- uses: actions/setup-go@v7\n        with:\n          go-version-file: go.mod\n          cache: false\n")
	dl := strings.Index(lic, "go mod download ||")
	scan := strings.Index(lic, "- uses: Vulnesis/cli/license@v0")
	if setup < 0 || dl < setup || scan < dl {
		t.Errorf("license job must set up Go and download modules before the scan:\n%s", lic)
	}
	if strings.Count(out, "setup-go") != 1 {
		t.Errorf("only the license job sets up Go:\n%s", out)
	}
	var doc map[string]any
	if err := yaml.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatalf("invalid YAML: %v", err)
	}

	if out := Render(p, &Signals{Languages: []string{"go"}}, Options{}); strings.Contains(out, "setup-go") || strings.Contains(out, "go mod download") {
		t.Errorf("without a root go.mod there is nothing to download:\n%s", out)
	}
	p.License = false
	if out := Render(p, &Signals{GoModule: true}, Options{}); strings.Contains(out, "setup-go") {
		t.Errorf("no licence scan, no Go setup:\n%s", out)
	}
}

func TestDetectFindsARootGoModule(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "go.mod"), []byte("module x\n\ngo 1.22\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	sig, err := Detect(root)
	if err != nil || !sig.GoModule {
		t.Fatalf("root go.mod not detected: %v %+v", err, sig)
	}
	nested := t.TempDir()
	if err := os.MkdirAll(filepath.Join(nested, "sub"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(nested, "sub", "go.mod"), []byte("module x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if sig, _ := Detect(nested); sig.GoModule {
		t.Error("a nested go.mod is not the root module")
	}
}

func TestGoModDownloadIsNonFatal(t *testing.T) {
	if !strings.HasPrefix(goModDownload, "go mod download || ") {
		t.Fatalf("the download must not fail the job: %q", goModDownload)
	}
}

func TestNoGoModDownloadWithALocalReplace(t *testing.T) {
	p := DefaultPolicy()
	p.License = true
	out := Render(p, &Signals{Languages: []string{"go"}, GoModule: true, GoLocalReplace: true}, Options{})
	if strings.Contains(out, "go mod download") || strings.Contains(out, "setup-go") {
		t.Errorf("a local replace cannot be downloaded in CI:\n%s", out)
	}
	if !strings.Contains(out, "  license:\n") {
		t.Error("the licence scan itself still runs")
	}
}

func TestHasLocalReplace(t *testing.T) {
	cases := []struct {
		gomod string
		want  bool
	}{
		{"module x\n\nreplace github.com/a/b => ../b\n", true},
		{"module x\n\nreplace github.com/a/b v1.0.0 => ./b\n", true},
		{"module x\n\nreplace (\n\tgithub.com/a/b => /srv/b\n)\n", true},
		{"module x\n\nreplace (\n\tgithub.com/a/b => github.com/c/b v1.2.3\n)\n", false},
		{"module x\n\nrequire github.com/a/b v1.0.0 // => ../b in a comment\n", false},
		{"module x\n\ngo 1.22\n", false},
	}
	for _, c := range cases {
		if got := hasLocalReplace(c.gomod); got != c.want {
			t.Errorf("hasLocalReplace(%q) = %v, want %v", c.gomod, got, c.want)
		}
	}
}

// A manual run from the default branch publishes like a push, so dispatching
// the workflow refreshes stale code-scanning alerts (Vulnesis/cli#426).
func TestDispatchFromTheDefaultBranchPublishes(t *testing.T) {
	p := DefaultPolicy()
	p.Publish = true
	out := Render(p, &Signals{Languages: []string{"go"}, Managers: []string{"go"}}, Options{})
	var wf struct {
		Jobs map[string]struct {
			Steps []struct {
				Uses string            `yaml:"uses"`
				With map[string]string `yaml:"with"`
			} `yaml:"steps"`
		} `yaml:"jobs"`
	}
	if err := yaml.Unmarshal([]byte(out), &wf); err != nil {
		t.Fatalf("rendered workflow is not YAML: %v\n%s", err, out)
	}
	want := "${{ github.event_name == 'push' || (github.event_name == 'workflow_dispatch' && github.ref == format('refs/heads/{0}', github.event.repository.default_branch)) }}"
	var seen int
	for id, job := range wf.Jobs {
		for _, s := range job.Steps {
			for _, key := range []string{"github-code-scanning", "dependency-graph", "attest"} {
				got, ok := s.With[key]
				if !ok {
					continue
				}
				seen++
				if got != want {
					t.Errorf("%s %s = %q, want %q", id, key, got, want)
				}
			}
		}
	}
	if seen < 3 {
		t.Errorf("expected code scanning, dependency graph and attest inputs, saw %d:\n%s", seen, out)
	}
}

func TestOneScanOfABranchRunsAtATime(t *testing.T) {
	var got struct {
		Concurrency struct {
			Group  string `yaml:"group"`
			Cancel string `yaml:"cancel-in-progress"`
		} `yaml:"concurrency"`
		Jobs map[string]any `yaml:"jobs"`
	}
	if err := yaml.Unmarshal([]byte(Render(DefaultPolicy(), &Signals{Languages: []string{"go"}}, Options{})), &got); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(got.Concurrency.Group, "github.ref ") || !strings.Contains(got.Concurrency.Group, "github.event_name") || len(got.Jobs) == 0 {
		t.Errorf("the group must be for one branch and event: %+v", got.Concurrency)
	}
	if got.Concurrency.Cancel != "${{ github.event_name == 'pull_request' }}" {
		t.Errorf("only a pull request's scan may be ended by a newer one, got %q", got.Concurrency.Cancel)
	}
}
