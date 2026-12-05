package cmd

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// checkEcosystem compared the argument with the database's names verbatim, so
// "ecosystem package golang github.com/gin-gonic/gin" was refused when the
// database calls it Go, and cargo, gem and composer likewise.
func TestCheckEcosystemAcceptsCommonSpellings(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.HasSuffix(r.URL.Path, "/auth/token"):
			_, _ = w.Write([]byte(`{"token":"test-token"}`))
		case strings.HasSuffix(r.URL.Path, "/ecosystems"):
			_, _ = w.Write([]byte(`{"ecosystems":[{"name":"npm"},{"name":"go"},{"name":"crates.io"},{"name":"RubyGems"},{"name":"Packagist"},{"name":"Maven"},{"name":"unknown"}]}`))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	t.Setenv("HOME", t.TempDir())
	t.Setenv("VULNETIX_API_KEY", "")
	oldURL, oldOrg, oldKey, oldCache, oldComm, oldCreds := vdbBaseURL, vdbOrgID, vdbSecretKey, vdbNoCache, vdbNoCommunity, vdbCreds
	t.Cleanup(func() {
		vdbBaseURL, vdbOrgID, vdbSecretKey, vdbNoCache, vdbNoCommunity, vdbCreds = oldURL, oldOrg, oldKey, oldCache, oldComm, oldCreds
	})
	vdbBaseURL, vdbOrgID, vdbSecretKey, vdbNoCache, vdbNoCommunity, vdbCreds = srv.URL, "00000000-0000-0000-0000-000000000000", "test", true, true, nil
	client := newVDBClient()

	for in, want := range map[string]string{
		"npm":       "npm",
		"NPM":       "npm",
		"golang":    "go",
		"go":        "go",
		"Go":        "go",
		"cargo":     "crates.io",
		"crates.io": "crates.io",
		"gem":       "RubyGems",
		"rubygems":  "RubyGems",
		"composer":  "Packagist",
		"maven":     "Maven",
		"pip":       "pip", // a spelling the server maps itself: sent as typed
	} {
		got, err := checkEcosystem(client, in)
		if err != nil {
			t.Errorf("%s refused: %v", in, err)
			continue
		}
		if got != want {
			t.Errorf("%s sent as %q, want %q", in, got, want)
		}
	}
	for _, bad := range []string{"notaneco", "pypi"} {
		if _, err := checkEcosystem(client, bad); err == nil || !strings.Contains(err.Error(), "unknown ecosystem") {
			t.Errorf("%s accepted (err %v)", bad, err)
		}
	}
}
