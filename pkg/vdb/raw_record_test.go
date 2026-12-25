package vdb

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/vulnesis/cli/pkg/auth"
)

// The server names either the publisher's address or our stored copy, never both.
func TestV2RawArchiveSaysWhereTheRecordCameFrom(t *testing.T) {
	const addr, key = "https://api.osv.dev/v1/vulns/CVE-1", "mitre-cve/files/x/CVE-2.json"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v2/raw/osv/CVE-1":
			w.Header().Set("X-Vulnetix-Source-Url", addr)
		case "/v2/raw/mitre-cve/CVE-2":
			w.Header().Set("X-Vulnetix-R2-Path", key)
		default:
			w.WriteHeader(http.StatusServiceUnavailable)
		}
		_, _ = w.Write([]byte("{}"))
	}))
	defer srv.Close()
	c := NewClientFromCredentials(&auth.Credentials{Method: auth.DirectAPIKey, OrgID: "o", APIKey: "k"})
	c.BaseURL, c.APIVersion = srv.URL, "/v2"

	live, err := c.V2RawArchive("osv", "CVE-1")
	if err != nil || live.SourceURL != addr || live.StoredPath != "" || string(live.Body) != "{}" {
		t.Errorf("from the publisher: %+v, %v", live, err)
	}
	kept, err := c.V2RawArchive("mitre-cve", "CVE-2")
	if err != nil || kept.SourceURL != "" || kept.StoredPath != key {
		t.Errorf("stored copy: %+v, %v", kept, err)
	}
	if rec, err := c.V2RawArchive("ghsa", "CVE-3"); err == nil {
		t.Errorf("a 503 returned a record: %+v", rec)
	}
}
