package cmd

import (
	"io"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/vulnesis/cli/internal/scan"
	"github.com/vulnesis/cli/pkg/vdb"
)

func TestRunCodeUsage(t *testing.T) {
	dir := t.TempDir()
	code := "const _ = require('lodash')\nconst y = require('js-yaml')\n\n_.template(x)\n"
	if err := os.WriteFile(filepath.Join(dir, "a.js"), []byte(code), 0o600); err != nil {
		t.Fatal(err)
	}
	finding := func(cve, pkg, version string, functions ...string) scan.EnrichedVuln {
		ev := scan.EnrichedVuln{AffectedSymbols: &scan.AffectedSymbols{Routines: functions}}
		ev.CveID, ev.PackageName, ev.PackageVer, ev.Ecosystem = cve, pkg, version, "npm"
		return ev
	}
	all := []scan.EnrichedVuln{
		finding("CVE-1", "lodash", "4.0.0", `{"name":"template"}`),
		finding("CVE-1", "lodash", "4.1.0", `{"name":"template"}`),
		finding("CVE-2", "js-yaml", "3.0.0", "load"),
		finding("CVE-3", "minimist", "1.0.0"),
		finding("CVE-4", "x", "1.0.0"),
	}
	all[4].Ecosystem = "deb"
	runCodeUsage(all, dir, io.Discard)
	var got [][2]string
	for _, ev := range all {
		got = append(got, [2]string{ev.CodeUsage, ev.CodeUsageAt})
		if ev.Reachability != "" || ev.ReachabilityAssessed {
			t.Errorf("%s has a reachability verdict", ev.CveID)
		}
	}
	want := [][2]string{{"function_used", "a.js:4"}, {"function_used", "a.js:4"}, {"imported", "a.js:2"}, {"no_import", ""}, {"", ""}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %q\nwant %q", got, want)
	}

	saved := map[string]vdb.CliFindingResult{"CVE-1|lodash|4.0.0": {FindingUuid: "one"}, "CVE-4|x|1.0.0": {FindingUuid: "four"}}
	wantSent := []vdb.CliCodeUsagePayload{{FindingUuid: "one", Level: "function_used", At: "a.js:4"}, {FindingUuid: "four", Level: "not_checked"}}
	if sent := codeUsagePayloads(all, saved); !reflect.DeepEqual(sent, wantSent) {
		t.Errorf("sent %v\nwant %v", sent, wantSent)
	}
	if rows := buildReachabilityPayloads(all, saved, nil); len(rows) != 0 {
		t.Errorf("usage became %d reachability rows", len(rows))
	}
}
