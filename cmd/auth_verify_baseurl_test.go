package cmd

import (
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/vulnetix/cli/v4/internal/display"
	"github.com/vulnetix/cli/v4/pkg/auth"
)

// auth verify --base-url was bound and never read, so verify always asked the
// default API. It must ask the URL it was given, and refuse one that is not a URL.
func TestAuthVerifyUsesBaseURL(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte("{}"))
	}))
	defer srv.Close()

	base, err := parseAPIBaseURL(srv.URL + "/v1")
	if err != nil {
		t.Fatal(err)
	}
	if base != srv.URL {
		t.Fatalf("base = %q, want %q", base, srv.URL)
	}
	creds := &auth.Credentials{Method: auth.DirectAPIKey, OrgID: "11111111-1111-1111-1111-111111111111", APIKey: "deadbeef"}
	_ = testAuth(display.FromCommand(authVerifyCmd), creds, base)
	if hits.Load() == 0 {
		t.Fatal("verify never reached --base-url")
	}
	for _, bad := range []string{"notaurl", "ftp://x", "http://"} {
		if _, err := parseAPIBaseURL(bad); err == nil {
			t.Errorf("parseAPIBaseURL(%q) accepted", bad)
		}
	}
}
