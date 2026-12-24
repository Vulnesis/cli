package cmd

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"github.com/vulnesis/cli/internal/scan"
	"github.com/vulnesis/cli/pkg/vdb"
)

// ageScan runs `sca` with extra flags on a tree that holds dup twice: 1.0.0 is old and 2.0.0
// is a day old. The server knows no publish time for fresh 9.0.0.
func ageScan(t *testing.T, extra ...string) (out string, meta map[string]any, breaches []GateBreach) {
	t.Helper()
	day := func(n int) int64 { return time.Now().AddDate(0, 0, -n).UnixMilli() }
	stamps := []map[string]any{{"version": "2.0.0"}, {"version": "1.0.0"}, {"version": "0.9.0"}}
	insights := []map[string]any{
		{"purl": "pkg:npm/dup@1.0.0", "name": "dup", "version": "1.0.0", "ecosystem": "npm", "publishedAt": day(900), "latestVersions": stamps},
		{"purl": "pkg:npm/dup@2.0.0", "name": "dup", "version": "2.0.0", "ecosystem": "npm", "publishedAt": day(1), "latestVersions": stamps},
		{"purl": "pkg:npm/fresh@9.0.0", "name": "fresh", "version": "9.0.0", "ecosystem": "npm", "latestVersions": stamps},
		{"purl": "pkg:npm/parent@1.0.0", "name": "parent", "version": "1.0.0", "ecosystem": "npm", "publishedAt": day(900),
			"latestVersions": []map[string]any{{"version": "3.0.0"}, {"version": "2.0.0"}, {"version": "1.0.0"}}},
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasSuffix(r.URL.Path, "/cli.sca") {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"meta": map[string]any{"tier": "pro"},
			"data": map[string]any{"cyclonedx": map[string]any{}, "packageInsights": insights}})
	}))
	t.Cleanup(srv.Close)
	t.Setenv("VULNESIS_API_URL", srv.URL)
	t.Setenv("HOME", t.TempDir())

	root := t.TempDir()
	for name, body := range map[string]string{
		"package.json": `{"name":"app","version":"1.0.0","dependencies":{"dup":"1.0.0","parent":"1.0.0","fresh":"9.0.0"}}`,
		"package-lock.json": `{"name":"app","version":"1.0.0","lockfileVersion":3,"packages":{
			"":{"name":"app","version":"1.0.0","dependencies":{"dup":"1.0.0","parent":"1.0.0","fresh":"9.0.0"}},
			"node_modules/dup":{"version":"1.0.0"},
			"node_modules/fresh":{"version":"9.0.0"},
			"node_modules/parent":{"version":"1.0.0","dependencies":{"dup":"2.0.0"}},
			"node_modules/parent/node_modules/dup":{"version":"2.0.0"}}}`,
	} {
		if err := os.WriteFile(filepath.Join(root, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	reset := func() {
		for _, f := range []string{"cooldown", "version-lag"} {
			_ = scaCmd.Flags().Set(f, "0")
		}
		_ = scaCmd.Flags().Set("results-only", "false")
		_ = scaCmd.Flags().Set("explain", "")
		if o, ok := scaCmd.Flags().Lookup("output").Value.(pflag.SliceValue); ok {
			_ = o.Replace(nil)
		}
	}
	resetScanFamilyFlags(t, "sca")
	reset()
	t.Cleanup(reset)
	file := filepath.Join(root, "out.report.json")
	out, err := executeCommand(t, rootCmd, append([]string{"sca", "--path", root, "--no-analytics", "--no-banner", "--no-progress", "-o", file}, extra...)...)
	if strings.Contains(strings.Join(extra, " "), "--explain") {
		return out, nil, nil // has no JSON form, and the server has no finding to explain
	}
	var multi *MultiPolicyBreachError
	if errors.As(err, &multi) {
		breaches = multi.Breaches
	} else if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	raw, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	var rep struct{ Meta map[string]any }
	if err := json.Unmarshal(raw, &rep); err != nil {
		t.Fatal(err)
	}
	return out, rep.Meta, breaches
}

func names(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

func TestCooldownNamesWhatItCouldNotCheck(t *testing.T) {
	out, meta, breaches := ageScan(t, "--cooldown", "3")
	if len(breaches) != 1 || breaches[0].Count != 1 || !strings.Contains(breaches[0].Message, "dup@2.0.0") {
		t.Errorf("the second version of a package was not checked: %+v", breaches)
	}
	if got := names(meta["cooldownNotChecked"]); got != `["fresh@9.0.0 (npm)"]` {
		t.Errorf("cooldownNotChecked is %s", got)
	}
	if !strings.Contains(out, "fresh@9.0.0") || !strings.Contains(out, "publish time") {
		t.Errorf("the output does not say that fresh was not checked:\n%s", out)
	}
}

func TestVersionLagNamesWhatItCouldNotCheck(t *testing.T) {
	out, meta, breaches := ageScan(t, "--version-lag", "1")
	if len(breaches) != 1 || breaches[0].Count != 1 || !strings.Contains(breaches[0].Message, "dup@2.0.0") {
		t.Errorf("the second version of a package was not checked: %+v", breaches)
	}
	if got := names(meta["versionLagNotChecked"]); got != `["fresh@9.0.0 (npm)"]` {
		t.Errorf("versionLagNotChecked is %s", got)
	}
	if !strings.Contains(out, "fresh@9.0.0") {
		t.Errorf("the output does not say that fresh was not checked:\n%s", out)
	}
}

func TestNoAgeGateNoNote(t *testing.T) {
	out, meta, breaches := ageScan(t)
	if len(breaches) != 0 || meta["cooldownNotChecked"] != nil || meta["versionLagNotChecked"] != nil || strings.Contains(out, "publish time") {
		t.Errorf("%v %v\n%s", breaches, meta, out)
	}
}

func TestResultsOnlySaysNothingAboutUncheckedVersions(t *testing.T) {
	out, meta, _ := ageScan(t, "--cooldown", "3", "--version-lag", "1", "--results-only")
	if strings.Contains(out, "did not check") {
		t.Errorf("--results-only must stay silent:\n%s", out)
	}
	if meta["cooldownNotChecked"] == nil || meta["versionLagNotChecked"] == nil {
		t.Errorf("the report must still name them: %v", meta)
	}
}

func pkgs(eco string, nameVersion ...string) []scan.ScopedPackage {
	var out []scan.ScopedPackage
	for _, nv := range nameVersion {
		i := strings.LastIndex(nv, "@")
		out = append(out, scan.ScopedPackage{Name: nv[:i], Version: nv[i+1:], Ecosystem: eco})
	}
	return out
}

func TestReleasesAbove(t *testing.T) {
	full := make([]string, serverReleaseCap)
	for i := range full {
		full[i] = fmt.Sprintf("5.%d.0", i)
	}
	for _, c := range []struct {
		eco, version string
		releases     []string
		lag          int
		want         string // breach, pass or not checked
	}{
		{"pypi", "24.2", []string{"24.2", "24.1", "24.0"}, 1, "breach"},
		{"pypi", "1.9.9", []string{"2.0", "1.9.9"}, 1, "pass"},
		{"pypi", "1.9.9", []string{"2.0", "1.9.9"}, 2, "breach"},
		{"maven", "1.0.0.RELEASE", []string{"1.0.0.RELEASE", "0.9.0.RELEASE"}, 1, "breach"},
		{"npm", "1.0.0+b1", []string{"1.0.0+b1", "0.9.0"}, 1, "breach"},
		{"rubygems", "1.19.1-x86_64-linux-gnu", []string{"1.19.1", "1.19.0"}, 1, "breach"},
		{"rubygems", "2.0.0.rc1", []string{"2.0.0", "2.0.0.rc1", "1.0.0"}, 1, "pass"},
		{"pypi", "2.0rc1", []string{"2.0rc1", "1.9"}, 1, "breach"},
		{"npm", "1.0.0", []string{"nightly", "1.0.0"}, 1, "not checked"},
		{"npm", "1.0.0", []string{"nightly", "2.0.0", "1.0.0"}, 1, "pass"},
		{"golang", "v1.2.0", []string{"1.2.0", "v1.1.0"}, 1, "breach"},
		{"maven", "5.0.0.SP1", []string{"5.0.0.SP1", "5.0.0.Final"}, 1, "breach"},
		{"maven", "5.0.0.Final", []string{"5.0.0.SP1", "5.0.0.Final"}, 1, "pass"},
		{"maven", "1.0.0-GA", []string{"1.0.0-GA", "1.0.0-rc1"}, 1, "breach"},
		{"maven", "1.0.0-rc2", []string{"1.0.0-rc10", "1.0.0-rc2"}, 1, "pass"},
		{"maven", "2.0-SNAPSHOT", []string{"2.0.0", "2.0-SNAPSHOT"}, 1, "pass"},
		{"maven", "42.2.5.jre7", []string{"42.2.5.jre7", "42.2.5"}, 1, "not checked"},
		{"maven", "42.2.5.jre7", []string{"42.2.6", "42.2.5.jre7", "42.2.5"}, 1, "pass"},
		{"maven", "1.0.0-dev", []string{"1.0.0", "1.0.0-dev"}, 1, "not checked"},
		{"maven", "Finchley.SR2", []string{"Finchley.SR2", "Edgware.SR1"}, 1, "not checked"},
		{"composer", "1.0.0-p1", []string{"1.0.0-p1", "1.0.0"}, 1, "breach"},
		{"packagist", "v2.0.0-RC1", []string{"v2.0.0-RC1", "v2.0.0-beta3", "1.0.0"}, 1, "breach"},
		{"composer", "2.0.0-RC1", []string{"2.0.0", "2.0.0-RC1"}, 1, "pass"},
		{"npm", "9.0.0", []string{"2.0.0"}, 1, "not checked"}, // unlisted and above all: a new release or not one
		{"npm", "1.0.0", full, 3, "pass"},                     // older than the capped list
		{"npm", "1.0.0", []string{"2.0.0"}, 3, "not checked"},
		{"npm", "1.0.0", nil, 1, "not checked"},
	} {
		var stamps []vdb.CliVersionStamp
		for _, r := range c.releases {
			stamps = append(stamps, vdb.CliVersionStamp{Version: r})
		}
		p := pkgs(c.eco, "p@"+c.version)
		breach, notChecked := versionLagGate(p, map[string]vdb.CliPackageInsight{"x": {Name: "p", Version: c.version, Ecosystem: c.eco, LatestVersions: stamps}}, c.lag)
		got := "pass"
		if breach != nil {
			got = "breach"
		} else if len(notChecked) > 0 {
			got = "not checked"
		}
		if got != c.want {
			t.Errorf("%s %s, lag %d: %s, want %s (%+v)", c.eco, c.version, c.lag, got, c.want, breach)
		}
	}
}

func TestEveryUncheckedVersionIsNamedOnce(t *testing.T) {
	list := pkgs("", "a@1.0.0", "b@1.0.0")
	list = append(list, pkgs("npm", "redis@5.0.0", "JSONStream@1.0.0", "jsonstream@1.0.0", "ranged@^1.0.0")...)
	list = append(list, pkgs("pypi", "redis@5.0.0", "typing-extensions@4.0.0", "typing_extensions@4.0.0")...)
	_, notChecked := cooldownGate(list, nil, 3, time.Now())
	want := "a@1.0.0|b@1.0.0|redis@5.0.0 (npm)|JSONStream@1.0.0 (npm)|jsonstream@1.0.0 (npm)|redis@5.0.0 (pypi)|typing-extensions@4.0.0 (pypi)"
	if got := strings.Join(notChecked, "|"); got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}

	// The server answers under one of two spellings.
	at := time.Now().UnixMilli()
	breach, notChecked := cooldownGate(pkgs("pypi", "Flask@3.0.0", "flask@3.0.0"),
		map[string]vdb.CliPackageInsight{"pkg:pypi/flask@3.0.0": {Purl: "pkg:pypi/flask@3.0.0", Name: "flask", Version: "3.0.0", Ecosystem: "pypi", PublishedAt: &at}}, 3, time.Now())
	if breach == nil || breach.Count != 1 || len(notChecked) != 0 {
		t.Errorf("%+v, not checked %v", breach, notChecked)
	}
}

// Two spellings of one version: an answer with data counts, and of two the stricter one.
func TestOneVersionWithTwoAnswers(t *testing.T) {
	newest, old := time.Now().UnixMilli(), time.Now().AddDate(-2, 0, 0).UnixMilli()
	list := func(vs ...string) (out []vdb.CliVersionStamp) {
		for _, v := range vs {
			out = append(out, vdb.CliVersionStamp{Version: v})
		}
		return out
	}
	ask := func(first, second vdb.CliPackageInsight) (cooldown, lag bool, notChecked int) {
		first.Name, second.Name = "typing_extensions", "typing-extensions"
		insights := map[string]vdb.CliPackageInsight{}
		for _, ins := range []vdb.CliPackageInsight{first, second} {
			ins.Ecosystem, ins.Version = "pypi", "4.0.0"
			insights["pkg:pypi/"+ins.Name+"@4.0.0"] = ins
		}
		p := pkgs("pypi", "typing_extensions@4.0.0", "typing-extensions@4.0.0")
		c, n1 := cooldownGate(p, insights, 3, time.Now())
		l, n2 := versionLagGate(p, insights, 1)
		return c != nil && c.Count == 1, l != nil && l.Count == 1, len(n1) + len(n2)
	}
	top := vdb.CliPackageInsight{PublishedAt: &newest, LatestVersions: list("4.0.0", "3.0.0")}
	behind := vdb.CliPackageInsight{PublishedAt: &old, LatestVersions: list("5.0.0", "4.0.0")}
	for name, pair := range map[string][2]vdb.CliPackageInsight{
		"no data first": {{}, top}, "no data last": {top, {}}, "stricter last": {behind, top}, "stricter first": {top, behind},
	} {
		if cooldown, lag, n := ask(pair[0], pair[1]); !cooldown || !lag || n != 0 {
			t.Errorf("%s: cooldown %v, lag %v, %d not checked", name, cooldown, lag, n)
		}
	}
	if cooldown, lag, n := ask(vdb.CliPackageInsight{}, behind); cooldown || lag || n != 0 {
		t.Errorf("old and behind: cooldown %v, lag %v, %d not checked", cooldown, lag, n)
	}

	// A gem of a lock file and of an SBOM is one gem.
	_, notChecked := cooldownGate(append(pkgs("rubygems", "rack@3.0.0"), pkgs("gem", "rack@3.0.0")...), nil, 3, time.Now())
	if len(notChecked) != 1 {
		t.Errorf("one gem is named %d times: %v", len(notChecked), notChecked)
	}
}

func TestSilentSaysNothingAboutUncheckedVersions(t *testing.T) {
	t.Cleanup(func() { _ = rootCmd.PersistentFlags().Set("silent", "false") })
	out, meta, _ := ageScan(t, "--cooldown", "3", "--version-lag", "1", "--silent")
	if strings.Contains(out, "did not check") || meta["cooldownNotChecked"] == nil {
		t.Errorf("--silent must stay silent and the report must still name them: %v\n%s", meta, out)
	}
}

// 5,000 packages with full release lists took 8 seconds when each list was parsed and sorted.
// They share one list here, so this measures the ranking and not the reading of versions.
func TestVersionLagIsFastOnALargeTree(t *testing.T) {
	stamps := make([]vdb.CliVersionStamp, serverReleaseCap)
	for i := range stamps {
		stamps[i].Version = fmt.Sprintf("1.%d.0", i)
	}
	insights := map[string]vdb.CliPackageInsight{}
	var list []scan.ScopedPackage
	for i := 0; i < 5000; i++ {
		p := scan.ScopedPackage{Name: fmt.Sprintf("p%d", i), Version: "1.150.0", Ecosystem: "npm"}
		list = append(list, p)
		insights["pkg:npm/"+p.Name+"@1.150.0"] = vdb.CliPackageInsight{Name: p.Name, Version: p.Version, Ecosystem: "npm", LatestVersions: stamps}
	}
	start := time.Now()
	breach, _ := versionLagGate(list, insights, 50)
	t.Logf("took %s", time.Since(start))
	if breach == nil || breach.Count != 5000 {
		t.Errorf("rank 50 of 200 must breach a lag of 50: %+v", breach != nil)
	}
}

func TestSavedZeroThatSwitchesOffATypedFlagIsSaid(t *testing.T) {
	for _, resultsOnly := range []bool{false, true} {
		cmd := &cobra.Command{}
		cmd.Flags().Bool("results-only", resultsOnly, "")
		var b strings.Builder
		noteSwitchedOff(cmd, &b, "version-lag", 7, 3) // looser or stricter, but it runs
		noteSwitchedOff(cmd, &b, "version-lag", 0, 0)
		if b.Len() > 0 {
			t.Errorf("a check that runs, or that nobody asked for: %q", b.String())
		}
		noteSwitchedOff(cmd, &b, "cooldown", 7, 0)
		if got := strings.Contains(b.String(), "--cooldown 7 does not run"); got == resultsOnly {
			t.Errorf("results-only %v: %q", resultsOnly, b.String())
		}
	}
}

// --explain asks the server about dup alone, so it cannot say anything about fresh.
func TestExplainNamesOnlyWhatItAsked(t *testing.T) {
	out, _, _ := ageScan(t, "--cooldown", "3", "--version-lag", "1", "--explain", "dup")
	if strings.Contains(out, "fresh@9.0.0") {
		t.Errorf("a package that was not asked about is named as not checked:\n%s", out)
	}
}
