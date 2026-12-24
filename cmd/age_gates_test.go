package cmd

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/spf13/pflag"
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
		if o, ok := scaCmd.Flags().Lookup("output").Value.(pflag.SliceValue); ok {
			_ = o.Replace(nil)
		}
	}
	resetScanFamilyFlags(t, "sca")
	reset()
	t.Cleanup(reset)
	file := filepath.Join(root, "out.report.json")
	out, err := executeCommand(t, rootCmd, append([]string{"sca", "--path", root, "--no-analytics", "--no-banner", "--no-progress", "-o", file}, extra...)...)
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
	if got := names(meta["cooldownNotChecked"]); got != `["fresh@9.0.0"]` {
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
	if got := names(meta["versionLagNotChecked"]); got != `["fresh@9.0.0"]` {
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
