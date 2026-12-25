package vdb

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/vulnesis/cli/internal/buildinfo"
	"github.com/vulnesis/cli/pkg/auth"
)

func TestRequestsNameTheVersion(t *testing.T) {
	var elsewhere string
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		elsewhere = r.Header.Get("User-Agent")
		_, _ = w.Write([]byte(`{}`))
	}))
	defer other.Close()
	got := map[string]string{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got[r.Method+" "+r.URL.Path] = r.Header.Get("User-Agent")
		if strings.HasSuffix(r.URL.Path, "/moved") {
			http.Redirect(w, r, other.URL, http.StatusFound)
			return
		}
		_, _ = w.Write([]byte(`{}`))
	}))
	defer srv.Close()

	old := buildinfo.Version
	defer func() { buildinfo.Version = old }()
	buildinfo.Version = "0.7.0"
	for _, c := range []*Client{
		NewClient("org", "secret"),
		NewClientFromCredentials(&auth.Credentials{OrgID: "o", APIKey: "k", Method: auth.DirectAPIKey}),
	} {
		c.BaseURL, c.Cache, c.AuthMethod = srv.URL, nil, auth.DirectAPIKey
		clear(got)
		_, _ = c.DoRequest("GET", "/vuln/CVE-1/remediation-plan", nil)
		_, _ = c.DoRequest("GET", "/moved", nil)
		if len(got) != 2 {
			t.Fatalf("requests: %v", got)
		}
		for path, ua := range got {
			if ua != "vulnesis-cli/0.7.0" {
				t.Errorf("%s: User-Agent %q", path, ua)
			}
		}
		if !strings.HasPrefix(elsewhere, "Go-http-client/") {
			t.Errorf("another host was sent %q", elsewhere)
		}
	}
}
