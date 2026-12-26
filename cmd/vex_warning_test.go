package cmd

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/vulnesis/cli/pkg/auth"
	"github.com/vulnesis/cli/pkg/vdb"
)

// vexSubmitter publishes to a server that answers cli.vex-ingest with one
// document and the given warning. It returns what the user is warned about.
func vexSubmitter(t *testing.T, warning string) (*ghaSubmitter, *[]string) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasSuffix(r.URL.Path, "/cli.vex-ingest") {
			t.Errorf("unexpected request to %s", r.URL.Path)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"data": vdb.CliVexIngestResponse{
			Documents: []vdb.CliVexIngestResult{{Path: "a.json", OpenVexUuid: "u1", Statements: 1, Warning: warning}},
		}})
	}))
	t.Cleanup(srv.Close)
	client := vdb.NewClientFromCredentials(&auth.Credentials{OrgID: "org-1", APIKey: "k", Method: auth.DirectAPIKey})
	client.BaseURL = srv.URL
	var warned []string
	s := newTestSubmitter(nil)
	s.client, s.dryRun, s.ctx = client, false, t.Context()
	s.warnf = func(format string, args ...any) { warned = append(warned, fmt.Sprintf(format, args...)) }
	return s, &warned
}

const unmatchedWarning = "1 product could not be matched"

// `upload` of a VEX document says what the server left unused, and still
// counts as published.
func TestUploadShowsTheVEXWarning(t *testing.T) {
	path := writeTemp(t, "a.openvex.json", `{"@context":"https://openvex.dev/ns/v0.2.0","@id":"urn:a","author":"a","timestamp":"2026-12-01T00:00:00Z","version":1,
		"statements":[{"vulnerability":{"name":"CVE-2026-1"},"products":[{"@id":"urn:x"}],"status":"fixed"}]}`)
	for _, warning := range []string{unmatchedWarning, ""} {
		s, warned := vexSubmitter(t, warning)
		res, err := publishLocalFile(s, path)
		if err != nil {
			t.Fatal(err)
		}
		if res.Status != "uploaded" || !res.Persisted || res.Warning != warning {
			t.Errorf("result = %+v, want it uploaded with the warning %q", res, warning)
		}
		checkWarned(t, *warned, "a.openvex.json", warning)
	}
}

// `gha upload` sends the analysis of a CycloneDX report on, and says the same.
func TestGHASubmitShowsTheVEXWarning(t *testing.T) {
	bom := []byte(`{"bomFormat":"CycloneDX","specVersion":"1.6","vulnerabilities":[{"id":"CVE-2026-1","analysis":{"state":"false_positive"},"affects":[{"ref":"x"}]}]}`)
	for _, warning := range []string{unmatchedWarning, ""} {
		s, warned := vexSubmitter(t, warning)
		if !s.ingestCDXAnalysis("sbom", "bom.json", bom, "") {
			t.Fatalf("the analysis was not sent: %v", *warned)
		}
		checkWarned(t, *warned, "sbom/bom.json", warning)
	}
}

func checkWarned(t *testing.T, warned []string, file, warning string) {
	t.Helper()
	if warning == "" {
		if len(warned) != 0 {
			t.Errorf("warned without a reason: %q", warned)
		}
		return
	}
	if len(warned) != 1 || !strings.Contains(warned[0], file) || !strings.Contains(warned[0], warning) {
		t.Errorf("warned = %q, want one about %s", warned, file)
	}
}
