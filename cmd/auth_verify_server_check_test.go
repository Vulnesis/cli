package cmd

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vulnesis/cli/pkg/auth"
	"github.com/vulnesis/cli/pkg/vdb"
)

const verifyTestOrg = "11111111-1111-1111-1111-111111111111"

// verifyServer exchanges tokens until revoked is set, then refuses the secret
// the way vdb-api does. Tokens it already issued are still good.
func verifyServer(t *testing.T) (url string, exchanges *atomic.Int64, revoked *atomic.Bool) {
	t.Helper()
	exchanges, revoked = &atomic.Int64{}, &atomic.Bool{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v2/auth/token" {
			_, _ = w.Write([]byte("{}"))
			return
		}
		exchanges.Add(1)
		if revoked.Load() {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"success":false,"error":"Invalid signature"}`))
			return
		}
		_ = json.NewEncoder(w).Encode(vdb.TokenResponse{Token: "a.b.c", Exp: time.Now().Add(15 * time.Minute).Unix()})
	}))
	t.Cleanup(srv.Close)
	return srv.URL, exchanges, revoked
}

func runVerifyAgainst(t *testing.T, url string) error {
	t.Helper()
	if err := authVerifyCmd.Flags().Set("base-url", url); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		verifyBaseURL = ""
		authVerifyCmd.Flags().Lookup("base-url").Changed = false
	})
	return runAuthVerify(authVerifyCmd)
}

// A token cached by an earlier command used to be enough for verify to pass, so
// a revoked SigV4 secret was reported as valid until that token expired.
func TestAuthVerifyRejectsRevokedSecretDespiteCachedToken(t *testing.T) {
	url, exchanges, revoked := verifyServer(t)
	t.Setenv("VVD_ORG", verifyTestOrg)
	t.Setenv("VVD_SECRET", "s3cret")
	t.Setenv("VULNESIS_API_KEY", "")
	t.Setenv("VULNESIS_API_TOKEN", "")

	if err := runVerifyAgainst(t, url); err != nil {
		t.Fatalf("a good secret failed: %v", err)
	}

	before := exchanges.Load()
	if err := runVerifyAgainst(t, url); err != nil {
		t.Fatalf("a good secret with a cached token failed: %v", err)
	}
	if exchanges.Load() == before {
		t.Fatal("verify passed on the cached token without asking the server")
	}

	revoked.Store(true)
	c := vdb.NewClient(verifyTestOrg, "s3cret")
	c.BaseURL = url
	if _, err := c.GetToken(); err != nil {
		t.Fatalf("the test needs a cached token that is still usable: %v", err)
	}
	err := runVerifyAgainst(t, url)
	if err == nil {
		t.Fatal("verify accepted a revoked secret because a token was cached")
	}
	if !strings.Contains(err.Error(), "verification failed") || !strings.Contains(err.Error(), "Invalid signature") {
		t.Fatalf("error does not carry the server's reason: %v", err)
	}
}

// API keys and tokens go to the server on every request, so they need no exchange.
func TestVerifySecretWithServerIsForSigV4Only(t *testing.T) {
	url, exchanges, _ := verifyServer(t)
	for _, m := range []auth.AuthMethod{auth.DirectAPIKey, auth.Token} {
		if err := verifySecretWithServer(&auth.Credentials{Method: m, OrgID: verifyTestOrg, APIKey: "deadbeef", Token: "t"}, url); err != nil {
			t.Fatalf("%s: %v", m, err)
		}
	}
	if n := exchanges.Load(); n != 0 {
		t.Fatalf("exchanged %d tokens for methods that have none", n)
	}
}
