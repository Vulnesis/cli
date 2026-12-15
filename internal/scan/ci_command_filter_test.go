package scan

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

func commandPackageNames(t *testing.T, dir, rel, manifestType, body string) []string {
	t.Helper()
	path := filepath.Join(dir, rel)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	pkgs, err := ParseManifestWithScope(path, manifestType)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, p := range pkgs {
		if p.SourceType == SourceTypeCommand {
			s := p.Ecosystem + ":" + p.Name
			if p.Version != "" {
				s += "@" + p.Version
			}
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}

// TestCIRunBlocksYieldNoShellSyntaxPackages is the UAT repro (scanners F4,
// sbom F1): a multi-line run block turned "#", "if", "[", "0", "rc=$?" and the
// redirect targets into packages. See ci_command_filter.go for the upstream bug.
func TestCIRunBlocksYieldNoShellSyntaxPackages(t *testing.T) {
	wf := `name: ci
on: push
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: |
          cargo install clippy-sarif sarif-fmt
          # cargo clippy exits non-zero
          go install golang.org/x/vuln/cmd/govulncheck@latest
          govulncheck -format sarif ./... >govulncheck.sarif 2>govulncheck.stderr
          rc=$?
          if [ $rc -ne 0 ]; then echo hi; fi
      - run: |
          gem install brakeman
          brakeman -f sarif -o brakeman.sarif
      - run: npm install -g stylelint stylelint-sarif-formatter
      - run: >
          pip install
          requests==2.31.0
      - run: |
          npx --yes eslint "**/*.{css,scss}"
`
	got := commandPackageNames(t, t.TempDir(), ".github/workflows/ci.yml", "github-actions.yml", wf)
	want := []string{
		"cargo:clippy-sarif", "cargo:sarif-fmt", "gem:brakeman",
		"golang:golang.org/x/vuln/cmd/govulncheck@latest",
		"npm:stylelint", "npm:stylelint-sarif-formatter",
	}
	for _, w := range want {
		if !hasCmdPkg(got, w) {
			t.Errorf("real package %s dropped; got %v", w, got)
		}
	}
	for _, g := range got {
		name := g[strings.Index(g, ":")+1:]
		for _, bad := range []string{"#", "if", "fi", "[", "]", "0", "rc=", ">", "./...", "sarif", "*", "npx"} {
			if name == bad || strings.HasPrefix(name, bad) && len(bad) > 1 && strings.ContainsAny(bad, "=>*") {
				t.Errorf("shell syntax %q became a package", g)
			}
		}
	}
	if !containsPrefix(got, "pypi:requests") {
		t.Errorf("folded run block lost requests: %v", got)
	}
}

// TestCIPipelineListScriptsKeepPackages pins that the corroboration does not drop
// installs written as YAML list items (GitLab script:) or in a shell script.
func TestCIPipelineListScriptsKeepPackages(t *testing.T) {
	dir := t.TempDir()
	got := commandPackageNames(t, dir, ".gitlab-ci.yml", "ci-pipeline", `test:
  script:
    - apt-get update && apt-get install -y curl jq
    - npm install -g typescript@5.4.0
`)
	for _, w := range []string{"deb:curl", "deb:jq", "npm:typescript@5.4.0"} {
		if !hasCmdPkg(got, w) {
			t.Errorf("real package %s dropped; got %v", w, got)
		}
	}
	sh := commandPackageNames(t, dir, "setup.sh", "shell-script", "#!/bin/sh\npip install flask==3.0.0 # web\napt-get install -y curl=7.88.1-10\n")
	if !containsPrefix(sh, "pypi:flask") || !containsPrefix(sh, "deb:curl") {
		t.Errorf("shell script lost packages: %v", sh)
	}
}

func TestPlausibleCommandPackageName(t *testing.T) {
	for _, ok := range []string{"requests", "@babel/core", "github.com/a/b/cmd/c", "vimeo/psalm", "libssl3", "g++", "python3.11"} {
		if !plausibleCommandPackageName(ok) {
			t.Errorf("%q rejected", ok)
		}
	}
	for _, bad := range []string{"#", "if", "fi", "[", "]", "0", "rc=$?", "2>x.stderr", ">x.sarif", "./...", "**/*.{css,scss}", "name=Scoop:", "a,url=b", "$VAR", "-y", "done"} {
		if plausibleCommandPackageName(bad) {
			t.Errorf("%q accepted", bad)
		}
	}
}

func hasCmdPkg(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

func containsPrefix(list []string, p string) bool {
	for _, v := range list {
		if strings.HasPrefix(v, p) {
			return true
		}
	}
	return false
}
