package cmd

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/spf13/cobra"
	"github.com/vulnesis/cli/internal/memory"
	"github.com/vulnesis/cli/pkg/auth"
)

// setFlags sets flags on cmd and restores their defaults when the test ends,
// because the commands are package globals.
func setFlags(t *testing.T, cmd *cobra.Command, kv map[string]string) {
	t.Helper()
	for k, v := range kv {
		f := cmd.Flags().Lookup(k)
		if f == nil {
			t.Fatalf("no flag --%s on %s", k, cmd.Name())
		}
		if err := cmd.Flags().Set(k, v); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = f.Value.Set(f.DefValue); f.Changed = false })
	}
}

// signedInAgainst points the remote suppression client at srv with a real
// (non-community) credential.
func signedInAgainst(t *testing.T, srv *httptest.Server) {
	t.Helper()
	saved := vdbCreds
	t.Cleanup(func() { vdbCreds = saved })
	vdbCreds = &auth.Credentials{Method: auth.DirectAPIKey, OrgID: "11111111-1111-1111-1111-111111111111", APIKey: "deadbeef"}
	t.Setenv("VULNESIS_API_URL", srv.URL)
}

// A rule is local unless --scope org asks for the organisation's store: a
// signed-in 'ignore add' used to write every rule org-wide (Vulnesis/cli#432),
// and it records no branch unless --branch asks (Vulnesis/cli#427).
func TestIgnoreAddIsLocalAndBranchlessByDefault(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"success":true,"data":{"suppression":{"uuid":"srv-1"}}}`))
	}))
	defer srv.Close()
	signedInAgainst(t, srv)

	dir := t.TempDir()
	setFlags(t, suppressAddCmd, map[string]string{"path": dir, "rule": "VNX-1", "reason": "test"})
	if err := runSuppressAdd(suppressAddCmd, nil); err != nil {
		t.Fatal(err)
	}
	if n := hits.Load(); n != 0 {
		t.Errorf("a local rule made %d request(s) to the organisation's store", n)
	}
	mem, err := memory.Load(filepath.Join(dir, ".vulnesis"))
	if err != nil {
		t.Fatal(err)
	}
	if len(mem.Suppressions) != 1 || mem.Suppressions[0].Branch != "" || mem.Suppressions[0].UUID != "" {
		t.Fatalf("want one branchless local rule, got %+v", mem.Suppressions)
	}

	setFlags(t, suppressAddCmd, map[string]string{"rule": "VNX-2", "scope": "org", "branch": "release"})
	if err := runSuppressAdd(suppressAddCmd, nil); err != nil {
		t.Fatal(err)
	}
	if n := hits.Load(); n != 1 {
		t.Errorf("--scope org made %d request(s), want 1", n)
	}
	mem, _ = memory.Load(filepath.Join(dir, ".vulnesis"))
	var org *memory.SuppressionRecord
	for i := range mem.Suppressions {
		if mem.Suppressions[i].RuleID == "VNX-2" {
			org = &mem.Suppressions[i]
		}
	}
	if org == nil || org.UUID != "srv-1" || org.Branch != "release" {
		t.Errorf("org rule should carry the server uuid and --branch, got %+v", org)
	}

	// Removing the local rule stays local; removing the org one reaches it.
	before := hits.Load()
	setFlags(t, suppressRemoveCmd, map[string]string{"path": dir, "rule": "VNX-1"})
	if err := runSuppressRemove(suppressRemoveCmd, nil); err != nil {
		t.Fatal(err)
	}
	if hits.Load() != before {
		t.Errorf("removing a local rule made %d request(s)", hits.Load()-before)
	}
	setFlags(t, suppressRemoveCmd, map[string]string{"rule": "VNX-2"})
	if err := runSuppressRemove(suppressRemoveCmd, nil); err != nil {
		t.Fatal(err)
	}
	if hits.Load() == before {
		t.Error("removing an org rule never reached the organisation's store")
	}
}

// A backend that never answers costs a bounded wait, and the rule is still
// written locally.
func TestIgnoreAddOrgScopeDoesNotHang(t *testing.T) {
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}))
	defer srv.Close()
	defer close(release)
	signedInAgainst(t, srv)
	saved := suppressRemoteTimeout
	suppressRemoteTimeout = 300 * time.Millisecond
	defer func() { suppressRemoteTimeout = saved }()

	dir := t.TempDir()
	setFlags(t, suppressAddCmd, map[string]string{"path": dir, "finding": "CVE-2024-0001", "scope": "org"})
	start := time.Now()
	if err := runSuppressAdd(suppressAddCmd, nil); err != nil {
		t.Fatal(err)
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("ignore add took %s against a backend that never answers", d)
	}
	data, err := os.ReadFile(filepath.Join(dir, ".vulnesis", memory.FileName))
	if err != nil || !strings.Contains(string(data), "CVE-2024-0001") {
		t.Errorf("rule not saved locally after the timeout: %v\n%s", err, data)
	}
}

func TestIgnoreScopeAndBranchFlags(t *testing.T) {
	for in, want := range map[string]string{"": "local", "local": "local", "ORG": "org", "organisation": "org"} {
		setFlags(t, suppressAddCmd, map[string]string{"scope": in})
		if got, err := suppressScope(suppressAddCmd); err != nil || got != want {
			t.Errorf("--scope %q = %q, %v; want %q", in, got, err, want)
		}
	}
	setFlags(t, suppressAddCmd, map[string]string{"scope": "team"})
	if _, err := suppressScope(suppressAddCmd); err == nil {
		t.Error("--scope team accepted")
	}
	setFlags(t, suppressAddCmd, map[string]string{"branch": "."})
	if _, err := suppressBranch(suppressAddCmd, nil); err == nil {
		t.Error("--branch=. accepted outside a git checkout")
	}
}
