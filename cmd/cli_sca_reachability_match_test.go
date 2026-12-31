package cmd

import (
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/vulnesis/cli/internal/reachability"
	"github.com/vulnesis/cli/internal/scan"
	"github.com/vulnesis/cli/pkg/vdb"
)

// The pattern describes the faulty line of adm-zip 0.4.7 (CVE-2018-1002204).
const zipSlipQuery = `(call_expression
  function: (member_expression object: (identifier) @obj property: (property_identifier) @prop)
  arguments: (arguments (identifier) @arg1 . (_)* @arg2)
  (#eq? @obj "pth") (#eq? @prop "resolve") (#eq? @arg1 "targetPath"))`

const zipSlipCode = "function extract(targetPath, name) { return pth.resolve(targetPath, name); }\n"

func TestRunReachabilityForFindings(t *testing.T) {
	const cve = "CVE-2018-1002204"
	hit := func(hash, purl string) vdb.CliReachabilityHit {
		return vdb.CliReachabilityHit{VulnID: cve, Purl: purl, Language: "javascript", Name: "zip_slip", QueryText: zipSlipQuery, QueryHash: hash}
	}
	cases := []struct {
		name  string
		hit   vdb.CliReachabilityHit
		files map[string]string
		want  string
	}{
		{"a match in the project's code", hit("0f3a", ""), map[string]string{"app.js": zipSlipCode}, "transitive"},
		{"a match for a query without a hash", hit("", ""), map[string]string{"app.js": zipSlipCode}, "transitive"},
		{"a match in the installed package, which the server does not name", hit("0f3a", ""), map[string]string{"app.js": "run()\n", "node_modules/adm-zip/adm-zip.js": zipSlipCode}, "direct"},
		{"a match in the installed package the server names", hit("0f3a", "pkg:npm/adm-zip@0.4.7"), map[string]string{"node_modules/adm-zip/adm-zip.js": zipSlipCode}, "direct"},
		{"no match", hit("0f3a", ""), map[string]string{"app.js": "run()\n"}, "unreachable"},
		{"no file in the query's language", hit("0f3a", ""), map[string]string{"app.py": "run()\n"}, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			for name, body := range tc.files {
				path := filepath.Join(root, name)
				if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			found := []scan.EnrichedVuln{{VulnFinding: scan.VulnFinding{CveID: cve, PackageName: "adm-zip", PackageVer: "0.4.7", Ecosystem: "npm"}}}
			runReachabilityForFindings([]vdb.CliReachabilityHit{tc.hit}, found, root, reachability.ModeBoth, io.Discard)
			if got := found[0].Reachability; got != tc.want {
				t.Errorf("reachability = %q, want %q", got, tc.want)
			}
		})
	}
}
