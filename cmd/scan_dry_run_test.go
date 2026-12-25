package cmd

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/vulnesis/cli/internal/analytics"
	"github.com/vulnesis/cli/internal/update"
)

// scaAnswer has a finding whose routine the fixture calls, and a snapshot to attach results to.
const scaAnswer = `{"meta":{"tier":"pro"},"data":{
	"cyclonedx":{
		"components":[{"bom-ref":"pkg:npm/left-pad@1.3.0","purl":"pkg:npm/left-pad@1.3.0","name":"left-pad","version":"1.3.0"}],
		"vulnerabilities":[{"id":"CVE-2099-0001","affects":[{"ref":"pkg:npm/left-pad@1.3.0"}],
			"properties":[{"name":"vulnetix:affectedRoutines","value":"leftPadBuffer"}]}]},
	"findings":[{"findingId":"CVE-2099-0001","findingUuid":"f-1","packageName":"left-pad","packageVersion":"1.3.0"}],
	"ingestionSnapshot":{"uuid":"snap-1","url":"http://127.0.0.1/snap-1"}}}`

// noOutside answers 404 for every host but this computer, so that no test asks a package registry.
type noOutside struct{ local http.RoundTripper }

func (n noOutside) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL.Hostname() == "127.0.0.1" {
		return n.local.RoundTrip(r)
	}
	return &http.Response{StatusCode: http.StatusNotFound, Status: "404 Not Found", Proto: "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1,
		Header: http.Header{}, Body: http.NoBody, Request: r}, nil
}

// signedInServer answers a signed-in run and names every request it got.
func signedInServer(t *testing.T) (asked func() []string, bodies func(path string) []string) {
	t.Helper()
	var mu sync.Mutex
	var paths []string
	sent := map[string][]string{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		paths = append(paths, r.Method+" "+r.URL.Path)
		sent[r.URL.Path] = append(sent[r.URL.Path], string(body))
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/v2/cli.sca" {
			_, _ = io.WriteString(w, scaAnswer)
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
	update.RecordUpdateCheck() // or the check runs behind the test and reads http.DefaultTransport while it is put back
	t.Setenv("VULNESIS_API_URL", srv.URL)
	t.Setenv("VULNESIS_API_TOKEN", "test")
	return func() []string { mu.Lock(); defer mu.Unlock(); return slices.Clone(paths) },
		func(path string) []string { mu.Lock(); defer mu.Unlock(); return slices.Clone(sent[path]) }
}

// inventoryFixture has something for each upload: a model library, a hash function, a
// Dockerfile, and a call of the routine that scaAnswer names.
func inventoryFixture(t *testing.T) string {
	t.Helper()
	root := dryRunFixture(t)
	for name, body := range map[string]string{
		"requirements.txt": "openai==1.0.0\ncryptography==42.0.0\n",
		"app.py":           "import hashlib\nimport openai\nclient = openai.OpenAI()\nhashlib.md5(b'x').hexdigest()\n",
		"index.js":         "const leftPad = require('left-pad')\nleftPad.leftPadBuffer('x', 3)\n",
	} {
		if err := os.WriteFile(filepath.Join(root, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

// A dry run asks nothing and sends nothing, also when it is signed in.
func TestDryRunMakesNoRequest(t *testing.T) {
	for _, name := range []string{"scan", "sca", "sast", "secrets", "containers", "iac"} {
		t.Run(name, func(t *testing.T) {
			asked, _ := signedInServer(t)
			root := inventoryFixture(t)
			resetScanFamilyFlags(t, name)
			t.Cleanup(func() { resetScanFamilyFlags(t, name) })
			if out, err := executeCommand(t, rootCmd, name, "--dry-run", "--path", root, "--no-analytics", "--no-banner", "--no-progress"); err != nil {
				t.Fatalf("%v\n%s", err, out)
			}
			waitBackground()
			if got := asked(); len(got) > 0 {
				t.Errorf("requests: %v", got)
			}
			if _, err := os.Stat(filepath.Join(root, ".vulnesis")); !os.IsNotExist(err) {
				t.Errorf(".vulnesis was written: %v", err)
			}
		})
	}
}

// Listing the rules is no scan: it asks nothing, sends nothing and writes nothing.
func TestRuleListingMakesNoRequest(t *testing.T) {
	for _, name := range []string{"scan", "sast", "secrets", "containers", "iac"} {
		t.Run(name, func(t *testing.T) {
			asked, _ := signedInServer(t)
			root := inventoryFixture(t)
			resetScanFamilyFlags(t, name)
			t.Cleanup(func() { resetScanFamilyFlags(t, name) })
			if out, err := executeCommand(t, rootCmd, name, "--list-default-rules", "--path", root, "--no-analytics", "--no-banner", "--no-progress"); err != nil {
				t.Fatalf("%v\n%s", err, out)
			}
			waitBackground()
			if got := asked(); len(got) > 0 {
				t.Errorf("requests: %v", got)
			}
			if _, err := os.Stat(filepath.Join(root, ".vulnesis")); !os.IsNotExist(err) {
				t.Errorf(".vulnesis was written: %v", err)
			}
		})
	}
}

// The usage event and the update check are decided from the arguments.
func TestAsksForDryRun(t *testing.T) {
	for args, want := range map[string]bool{
		"scan --dry-run":                  true,
		"--silent sca --path . --dry-run": true,
		"scan --dry-run=true":             true,
		"scan --dry-run=false":            false,
		"scan --dry-run=false --dry-run":  true,
		"scan":                            false,
		"scan --github-publish-dry-run":   false,
		"scan -- --dry-run":               false,
	} {
		if got := asksForDryRun(strings.Fields(args)); got != want {
			t.Errorf("%s: %v", args, got)
		}
	}
}

// The start of a dry run switches the usage events off and looks for no update, with no other
// opt-out set. The analytics package tests that the variable is respected.
func TestDryRunStartsWithoutEventsOrUpdateCheck(t *testing.T) {
	analytics.Init(version, "test") // made while the events are off, so no other test sends any
	args, pending, off := os.Args, updateCheckResult, noAnalytics
	t.Cleanup(func() { os.Args, updateCheckResult, noAnalytics = args, pending, off })
	t.Setenv("HOME", t.TempDir())
	start := func(platform string, args ...string) {
		for _, name := range []string{"VULNESIS_NO_ANALYTICS", "DO_NOT_TRACK", "CI", "GITHUB_RUN_ID"} {
			t.Setenv(name, "")
		}
		t.Setenv("GITHUB_ACTIONS", platform)
		os.Args, updateCheckResult, noAnalytics = append([]string{"vulnesis"}, args...), nil, false
		startupHooks()
	}

	start("", "scan", "--dry-run")
	if os.Getenv("VULNESIS_NO_ANALYTICS") == "" {
		t.Error("a dry run leaves the usage events on")
	}
	if updateCheckResult != nil {
		t.Error("a dry run looks for an update")
	}

	start("true", "scan") // a platform without an update check, so the test asks nobody
	if os.Getenv("VULNESIS_NO_ANALYTICS") != "" {
		t.Error("the events are off without the flag, so this test proves nothing")
	}
}

// The malware pass uploads what it finds, so no dry run starts it, not even for a fix plan.
func TestDryRunStartsNoMalwarePass(t *testing.T) {
	for _, name := range []string{"scan", "sca"} {
		resetScanFamilyFlags(t, name)
		t.Cleanup(func() { resetScanFamilyFlags(t, name) })
		cmd, _, _ := rootCmd.Find([]string{name})
		if !shouldRunMalscanPass(cmd, true) {
			t.Errorf("%s: no malware pass without the flag", name)
		}
		if err := cmd.Flags().Set("dry-run", "true"); err != nil {
			t.Fatal(err)
		}
		if shouldRunMalscanPass(cmd, true) {
			t.Errorf("%s: a dry run starts the malware pass", name)
		}
	}
}

// The Dockerfile lines do go out without the flag.
func TestContainersSendsTheDockerfileLines(t *testing.T) {
	asked, _ := signedInServer(t)
	resetScanFamilyFlags(t, "containers")
	t.Cleanup(func() { resetScanFamilyFlags(t, "containers") })
	_, _ = executeCommand(t, rootCmd, "containers", "--path", inventoryFixture(t), "--no-analytics", "--no-banner", "--no-progress")
	waitBackground()
	if got := strings.Join(asked(), "\n"); !strings.Contains(got, "cli.container-sources") {
		t.Errorf("no request to cli.container-sources:\n%s", got)
	}
}

// The inventories and the results of the code analysis do go out without the flag, so the
// tests of the dry run have something to miss.
func TestScanSendsTheInventories(t *testing.T) {
	asked, _ := signedInServer(t)
	resetScanFamilyFlags(t, "scan")
	t.Cleanup(func() { resetScanFamilyFlags(t, "scan"); _ = scanCmd.Flags().Set("no-malscan", "false") })
	_, _ = executeCommand(t, rootCmd, "scan", "--path", inventoryFixture(t), "--no-malscan", "--no-analytics", "--no-banner", "--no-progress")
	waitBackground()
	got := strings.Join(asked(), "\n")
	for _, path := range []string{"cli.ai-bom", "cli.cbom", "cli.sca-reachability"} {
		if !strings.Contains(got, path) {
			t.Errorf("no request to %s:\n%s", path, got)
		}
	}
}

// A fix plan needs the answer of the VDB and the licences. Nothing else is posted.
func TestDryRunOfAFixSendsOnlyTheQuery(t *testing.T) {
	for name, args := range map[string][]string{
		"fix":  {"fix", "--dry-run", "--yes"},
		"scan": {"scan", "--sca-autofix", "--dry-run", "--yes"},
	} {
		t.Run(name, func(t *testing.T) {
			asked, bodies := signedInServer(t)
			root := inventoryFixture(t)
			resetScanFamilyFlags(t, name)
			t.Cleanup(func() {
				resetScanFamilyFlags(t, name)
				cmd, _, _ := rootCmd.Find([]string{name})
				_ = cmd.Flags().Set("sca-autofix", "false")
				_ = cmd.Flags().Set("yes", "false")
			})
			out, err := executeCommand(t, rootCmd, append(args, "--path", root, "--no-analytics", "--no-banner", "--no-progress")...)
			if err != nil {
				t.Fatalf("%v\n%s", err, out)
			}
			waitBackground()
			lookups := []string{"/v2/cli.sca", "/v2/cli.licenses", "/v2/cli.affected-batch", "/v2/cli.quality-gate-get", "/v2/cli.suppressions-get"}
			for _, p := range asked() {
				if method, path, _ := strings.Cut(p, " "); method != http.MethodGet && !slices.Contains(lookups, path) {
					t.Errorf("unexpected request %s", p)
				}
			}
			sca := bodies("/v2/cli.sca")
			if len(sca) == 0 {
				t.Fatal("the plan was made without asking")
			}
			if _, err := os.Stat(filepath.Join(root, ".vulnesis")); !os.IsNotExist(err) {
				t.Errorf(".vulnesis was written: %v", err)
			}
		})
	}
}
