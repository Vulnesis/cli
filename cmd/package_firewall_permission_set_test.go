package cmd

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vulnesis/cli/internal/display"
)

const testSet = "5f0c2d3e-0000-4000-8000-000000000001"

// runSet runs a command against a stand-in site API. It returns what the command wrote with a method
// other than GET, as "METHOD path body", and every path it read.
func runSet(t *testing.T, c *cobra.Command, args string) (writes, reads []string, err error) {
	t.Helper()
	isolateAPIURL(t)
	t.Setenv("HOME", t.TempDir())
	t.Setenv("VULNESIS_API_TOKEN", "")
	t.Setenv("VULNESIS_API_KEY", "k")
	t.Setenv("VULNESIS_ORG_ID", "00000000-0000-0000-0000-000000000001")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := strings.TrimPrefix(r.URL.Path, "/api/site/v1/package-firewall")
		path = strings.Replace(path, "/permission-sets/"+testSet, "SET", 1)
		assert.Equal(t, "ApiKey 00000000-0000-0000-0000-000000000001:k", r.Header.Get("Authorization"))
		if r.Method == http.MethodGet {
			reads = append(reads, strings.TrimSuffix(path+"?"+r.URL.RawQuery, "?"))
			switch path {
			case "SET/list":
				_ = json.NewEncoder(w).Encode(map[string]any{"pagination": map[string]any{"totalRows": 2, "totalPages": 1}, "entries": []any{
					map[string]any{"id": "e1", "listType": "deny", "ecosystem": "npm", "packageName": "left-pad-x", "version": "*"},
					map[string]any{"id": "e2", "listType": "deny", "ecosystem": "npm", "packageName": "left-pad", "version": "1.3.0"}}})
			default:
				_ = json.NewEncoder(w).Encode(map[string]any{"name": "Agents",
					"settings": map[string]any{"cooldownDays": map[string]any{"value": 7, "source": "set"}, "blockKev": map[string]any{"value": true, "source": "organisation"}},
					"mirrors":  []any{map[string]any{"id": "m1", "ecosystem": "npm", "url": "https://npm.acme.example/"}}})
			}
			return
		}
		b, _ := io.ReadAll(r.Body)
		writes = append(writes, strings.TrimSpace(r.Method+" "+path+" "+string(b)))
		_, _ = w.Write([]byte(`{}`))
	}))
	t.Cleanup(srv.Close)
	t.Setenv("VULNESIS_WEB_URL", srv.URL)
	c.SilenceUsage, c.SilenceErrors = true, true
	c.SetOut(&bytes.Buffer{})
	c.SetErr(&bytes.Buffer{})
	c.SetArgs(strings.Fields(args))
	err = c.Execute()
	return writes, reads, err
}

func TestPermissionSetPolicyCommands(t *testing.T) {
	for args, want := range map[string][]string{
		"show": nil,
		"set mode=warn cooldownDays=inherit block.kev=false ecosystems.npm=warn ecosystems.go=inherit": {
			`PUT SET/settings {"blockKev":false,"cooldownDays":null,"enforcementMode":"warn"}`,
			`PUT SET/ecosystem-policy {"ecosystem":"go","enforcementMode":""}`,
			`PUT SET/ecosystem-policy {"ecosystem":"npm","enforcementMode":"warn"}`},
		"mirror add npm https://other.example --priority 1":  {`POST SET/mirrors {"ecosystem":"npm","priority":1,"url":"https://other.example"}`},
		"mirror add npm https://npm.acme.example --active=0": {`PUT SET/mirrors/m1 {"ecosystem":"npm","isActive":false,"url":"https://npm.acme.example"}`},
		"mirror remove npm https://npm.acme.example":         {`DELETE SET/mirrors/m1`},
		"allow pkg:npm/%40acme/x@1 --reason ours":            {`POST SET/list {"listType":"allow","purl":"pkg:npm/%40acme/x@1","reason":"ours"}`},
		"deny npm/@acme/x@1":                                 {`POST SET/list {"ecosystem":"npm","listType":"deny","packageName":"@acme/x","version":"1"}`},
		"deny npm/@acme/x":                                   {`POST SET/list {"ecosystem":"npm","listType":"deny","packageName":"@acme/x","version":"*"}`},
		// Another package with the name in its own is not the one.
		"remove deny npm/left-pad@1.3.0": {`DELETE SET/list/e2`},
		"list deny":                      nil,
	} {
		writes, reads, err := runSet(t, newPackageFirewallPolicyCommand(), args+" --permission-set "+strings.ToUpper(testSet))
		require.NoError(t, err, args)
		assert.Equal(t, want, writes, args)
		for _, r := range reads {
			assert.True(t, strings.HasPrefix(r, "SET"), "%s read %s", args, r)
		}
	}
}

func TestPermissionSetConfigCommands(t *testing.T) {
	for args, want := range map[string][]string{
		"--cooldown-days 3 --block-malware --inherit block-kev,version-lag": {`PUT SET/settings {"blockKev":null,"blockMalware":true,"cooldownDays":3,"versionLag":null}`},
		"--inherit cooldown-days":                {`PUT SET/settings {"cooldownDays":null}`},
		"--block-malware false":                  {`PUT SET/settings {"blockMalware":false}`},
		"npm https://npm.acme.example --disable": {`PUT SET/mirrors/m1 {"ecosystem":"npm","isActive":false,"url":"https://npm.acme.example"}`},
	} {
		writes, _, err := runSet(t, newConfigSetPackageFirewallCommand(), args+" --permission-set "+testSet)
		require.NoError(t, err, args)
		assert.Equal(t, want, writes, args)
	}
	_, reads, err := runSet(t, newConfigGetPackageFirewallCommand(), "--permission-set "+testSet)
	require.NoError(t, err)
	assert.Equal(t, []string{"SET"}, reads)
	_, reads, err = runSet(t, newConfigGetPermissionSetsCommand(), "")
	require.NoError(t, err)
	assert.Equal(t, []string{"/permission-sets"}, reads)
}

func TestPackageFirewallRequest(t *testing.T) {
	writes, _, err := runSet(t, newPackageFirewallRequestCommand(), "pkg:npm/left-pad@1.3.0 --reason build")
	require.NoError(t, err)
	assert.Equal(t, []string{`POST /allow-requests {"purl":"pkg:npm/left-pad@1.3.0","reason":"build"}`}, writes)
}

// Nothing that names a set may reach the organization's policy, nor any server when it is wrong.
func TestPermissionSetRefusals(t *testing.T) {
	policy, set := newPackageFirewallPolicyCommand, newConfigSetPackageFirewallCommand
	for _, c := range []struct {
		cmd  func() *cobra.Command
		args string
	}{
		{policy, "show --permission-set agents"},
		{policy, "show --permission-set="},
		{policy, "show --base-url http://localhost:1 --permission-set " + testSet},
		{policy, "set review.staleUsageDays=3 --permission-set " + testSet},
		{policy, "deny npm/x --when ageDays<3 --permission-set " + testSet},
		{policy, "allow npm/x --scope bad_actor --permission-set " + testSet},
		{policy, "allow left-pad --permission-set " + testSet},
		{policy, "remove both npm/x --permission-set " + testSet},
		{set, "--inherit cooldown-days"},
		{set, "--inherit nothing --permission-set " + testSet},
		{set, "--inherit cooldown-days --cooldown-days 3 --permission-set " + testSet},
		{set, "npm https://x.example --inherit cooldown-days --permission-set " + testSet},
		{set, "--cvss-threshold 11 --permission-set " + testSet},
	} {
		writes, reads, err := runSet(t, c.cmd(), c.args)
		assert.Error(t, err, c.args)
		assert.Empty(t, append(writes, reads...), c.args)
	}
	writes, _, err := runSet(t, policy(), "remove deny npm/nope --permission-set "+testSet)
	assert.ErrorContains(t, err, "is not on the deny list")
	assert.Empty(t, writes)
}

// People copy the UUID from the table, so it is whole in a narrow terminal too.
func TestPermissionSetsTableKeepsUUID(t *testing.T) {
	for _, width := range []int{40, 80, 200} {
		got := renderPermissionSets(&display.Context{Term: &display.Terminal{Width: width}}, map[string]any{"sets": []any{
			map[string]any{"id": testSet, "name": "The release pipeline of the web shop", "members": 12.0, "supportName": "somebody.with.a.long.name@example.com", "isMember": true},
		}})
		assert.Contains(t, got, testSet, width)
	}
}
