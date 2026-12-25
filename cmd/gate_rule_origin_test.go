package cmd

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/vulnesis/cli/internal/scan"
	"github.com/vulnesis/cli/internal/suppress"
	"github.com/vulnesis/cli/pkg/vdb"
)

// A pull request adds a rule to memory.yaml with a snippet filled in by hand. The first scan
// uploads it, and the next one reads it back from the server. It still is the repository's rule.
func TestUploadedRepositoryRuleDoesNotClearTheGate(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Chdir(t.TempDir())
	bad := scan.EnrichedVuln{}
	bad.CveID, bad.PackageName, bad.SourceFile, bad.IsMalicious = "MAL-1", "evil", "package.json", true
	for kind, held := range map[string]int{"cli": 1, "nosec": 1, "": 1, "something new": 1, "cli_ignore": 0, "console": 0, "bulk": 0, "config": 1} {
		s := vdb.CliSuppression{SourceKind: kind}
		rule := suppress.Rule{Category: "sca", FindingID: "MAL-1", IsActive: true, Source: suppress.SourceRemote, Organisation: isOrganisationRule(s)}
		set := suppress.NewSet([]suppress.Rule{rule}, 1)
		if got := heldMaliciousVulns(&strings.Builder{}, []scan.EnrichedVuln{bad}, set, false); len(got) != held {
			t.Errorf("sourceKind %q: held %d, want %d", kind, len(got), held)
		}
		f := malscanFinding{}
		want := ignoredByRepository
		if held == 0 {
			want = ignoredByOrganisation
		}
		if got := ignoredByRule(f, rule).source; got != want {
			t.Errorf("sourceKind %q: cleared by %q, want %q", kind, got, want)
		}
	}
}

// The second run, from the server's answer: the row that the first run's upload stored hides the
// package's advisory and does not clear the gate. The same row made in the console does.
func TestStoredScanRuleOnTheSecondRun(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Chdir(t.TempDir())
	bad := scan.EnrichedVuln{}
	bad.CveID, bad.PackageName, bad.SourceFile, bad.IsMalicious = "MAL-1", "evil", "package.json", true
	for kind, held := range map[string]int{"cli": 1, "console": 0} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.HasSuffix(r.URL.Path, "/auth/token") {
				_, _ = w.Write([]byte(`{"token":"t","exp":4102444800}`))
				return
			}
			_, _ = w.Write([]byte(`{"meta":{},"data":{"suppressions":[{"uuid":"u1","category":"sca","filePath":"package.json","isActive":true,"sourceKind":"` + kind + `"}]}}`))
		}))
		client := vdb.NewClient("00000000-0000-0000-0000-000000000000", "s3cret")
		client.BaseURL = srv.URL
		set := suppress.NewSet(fetchRemoteSuppressions(client, nil, vdbSuppressGetReq(nil)).Rules, 1)
		srv.Close()
		if _, hidden := preferOrganisation(set, suppress.Finding{Category: "sca", FindingID: "MAL-1", FilePath: "package.json"}); !hidden {
			t.Fatalf("%s: the fetched rule hides nothing", kind)
		}
		if got := heldMaliciousVulns(&strings.Builder{}, []scan.EnrichedVuln{bad}, set, false); len(got) != held {
			t.Errorf("%s: held %d, want %d", kind, len(got), held)
		}
	}
}

// Through `scan` and `sca`, on the second run: the server holds the rule that the first run
// uploaded from memory.yaml (a lock file and a snippet, no rule or finding id).
func TestFetchedRuleAgainstBlockMalwareThroughTheCommands(t *testing.T) {
	const answer = `{"meta":{"tier":"pro"},"data":{
	"cyclonedx":{
		"components":[{"bom-ref":"pkg:npm/left-pad@1.3.0","purl":"pkg:npm/left-pad@1.3.0","name":"left-pad","version":"1.3.0"}],
		"vulnerabilities":[{"id":"MAL-2099-0001","affects":[{"ref":"pkg:npm/left-pad@1.3.0"}],
			"properties":[{"name":"vulnetix:isMalicious","value":"true"}]}]},
	"findings":[{"findingId":"MAL-2099-0001","findingUuid":"f-1","packageName":"left-pad","packageVersion":"1.3.0"}]}}`
	for _, command := range []string{"sca", "scan"} {
		for _, tc := range []struct {
			kind    string
			blocked bool
		}{{"cli", true}, {"", true}, {"cli_ignore", false}} {
			t.Run(command+" "+tc.kind, func(t *testing.T) {
				rows := `{"meta":{},"data":{"suppressions":[{"uuid":"u1","category":"sca","filePath":"package-lock.json","codeSnippet":"left-pad","isActive":true,"sourceKind":"` + tc.kind + `"},` +
					`{"uuid":"u2","category":"sca","filePath":"package.json","isActive":true,"sourceKind":"` + tc.kind + `"}]}}`
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					w.Header().Set("Content-Type", "application/json")
					switch r.URL.Path {
					case "/v2/cli.sca":
						_, _ = io.WriteString(w, answer)
					case "/v2/cli.suppressions-get":
						_, _ = io.WriteString(w, rows)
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
				t.Setenv(repositoryMalwareRulesEnv, "")
				resetRemoteSuppressions(t)
				resetScanFamilyFlags(t, command)
				t.Cleanup(func() { resetScanFamilyFlags(t, command) })
				out, err := executeCommand(t, rootCmd, command, "--path", dryRunFixture(t), "--block-malware", "--no-analytics", "--no-banner", "--no-progress")
				if failed := err != nil && strings.Contains(err.Error()+out, "--block-malware: "); failed != tc.blocked {
					t.Errorf("blocked %v, want %v: %v\n%s", failed, tc.blocked, err, out)
				}
			})
		}
	}
}
