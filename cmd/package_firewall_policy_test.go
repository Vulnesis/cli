package cmd

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vulnesis/cli/internal/display"
)

// runPfw runs one policy command against a stand-in API and returns the route it called,
// the payload it sent and its error.
func runPfw(t *testing.T, answer string, args ...string) (route string, payload map[string]any, err error) {
	t.Helper()
	isolateAPIURL(t)
	t.Setenv("VULNESIS_API_KEY", "k")
	t.Setenv("VULNESIS_ORG_ID", "00000000-0000-0000-0000-000000000001")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct{ Payload map[string]any }
		_ = json.NewDecoder(r.Body).Decode(&body)
		route, payload = strings.TrimPrefix(r.URL.Path, "/v2/cli.package-firewall-"), body.Payload
		_, _ = w.Write([]byte(answer))
	}))
	t.Cleanup(srv.Close)
	c := newPackageFirewallPolicyCommand()
	c.SilenceUsage, c.SilenceErrors = true, true
	c.SetOut(&bytes.Buffer{})
	c.SetErr(&bytes.Buffer{})
	c.SetArgs(append(args, "--base-url", srv.URL))
	err = c.Execute()
	return route, payload, err
}

func TestPackageFirewallPolicyRequests(t *testing.T) {
	const ok = `{"meta":{},"data":{}}`
	for _, c := range []struct {
		args    string
		route   string
		payload string
	}{
		{"show", "policy-get", `{}`},
		{"set mode=warn block.kev=true cooldownDays=3 ecosystems.npm=inherit", "policy-set",
			`{"settings":{"mode":"warn","block.kev":true,"cooldownDays":3},"ecosystems":{"npm":"inherit"}}`},
		{"mirror add npm https://npm.acme.example", "mirror", `{"ecosystem":"npm","url":"https://npm.acme.example"}`},
		{"mirror add npm https://npm.acme.example --priority 0 --active=false", "mirror",
			`{"ecosystem":"npm","url":"https://npm.acme.example","priority":0,"isActive":false}`},
		{"mirror remove npm https://npm.acme.example", "mirror-remove", `{"ecosystem":"npm","url":"https://npm.acme.example"}`},
		{"mirror remove 5a8f", "mirror-remove", `{"id":"5a8f"}`},
		{"list", "list-get", `{}`},
		{"list deny --ecosystem npm --package lod --limit 5 --offset 5", "list-get", `{"list":"deny","ecosystem":"npm","query":"lod","limit":5,"offset":5}`},
		{"allow helm/argo-cd --scope bad_actor --reason ours", "list-put", `{"list":"allow","package":"helm/argo-cd","scope":"bad_actor","reason":"ours"}`},
		{"deny pkg:npm/x@1 --when ageDays<30", "list-put", `{"list":"deny","package":"pkg:npm/x@1","when":"ageDays<30"}`},
		{"remove deny npm/x", "list-remove", `{"list":"deny","package":"npm/x"}`},
		{"logs --action block --limit 5", "logs", `{"action":"block","limit":5}`},
	} {
		route, payload, err := runPfw(t, ok, strings.Fields(c.args)...)
		require.NoError(t, err, c.args)
		assert.Equal(t, c.route, route, c.args)
		got, _ := json.Marshal(payload)
		assert.JSONEq(t, c.payload, string(got), c.args)
	}
	_, payload, err := runPfw(t, ok, "stats", "--since", "24h")
	require.NoError(t, err)
	assert.Greater(t, payload["since"], 1.7e12)
}

func TestPackageFirewallPolicyRefusals(t *testing.T) {
	for _, args := range []string{"set", "set mode", "set mode=warn mode=enforce", "list both", "remove npm/x", "deny", "deny npm/x --scope full", "stats --since soon", "show -o yaml"} {
		route, _, err := runPfw(t, `{}`, strings.Fields(args)...)
		assert.Error(t, err, args)
		assert.Empty(t, route, "%s reached the API", args)
	}
	// A refusal for the missing add-on answers 200: it must not read as saved.
	_, _, err := runPfw(t, `{"planLocked":true,"feature":"package-firewall-registries","addon":"package_firewall"}`, "deny", "npm/x")
	assert.ErrorContains(t, err, "nothing was changed")
}

func TestPackageFirewallPolicyRender(t *testing.T) {
	ctx := display.New(display.ModeText, false)
	parse := func(s string) (m map[string]any) {
		require.NoError(t, json.Unmarshal([]byte(s), &m))
		return m
	}
	out := renderPfwPolicy(ctx, parse(`{"exists":true,"settings":{"block.kev":true,"mode":"warn","cooldownDays":3},"ecosystems":{"npm":"enforce"},
		"mirrors":[{"ecosystem":"npm","url":"https://xxxxx@npm.acme.example","priority":0,"active":true}],"fromFile":["cooldownDays"]}`))
	assert.Less(t, strings.Index(out, "mode"), strings.Index(out, "block.kev"))
	assert.Contains(t, out, "ecosystems.npm")
	assert.Contains(t, out, "https://xxxxx@npm.acme.example")
	assert.Equal(t, 1, strings.Count(out, "policy file"), out)

	out = renderPfwEntries(ctx, parse(`{"total":9,"entries":[{"list":"deny","ecosystem":"npm","packageName":"x","version":"*","scope":"full","when":"ageDays < 30","active":true,"createdBy":"sam","owner":"PackageList/banned","lastUsedAt":0,"reason":""}]}`))
	assert.Contains(t, out, "npm/x ")
	assert.Contains(t, out, "when ageDays < 30")
	assert.Contains(t, out, "PackageList/banned")
	assert.Contains(t, out, "1 of 9 entries")

	assert.Contains(t, renderPfwPut(ctx, parse(`{"entry":{"list":"allow","ecosystem":"npm","packageName":"x","version":"1"},"otherList":{"list":"deny"}}`)), "deny list wins")

	// The name in a decision comes from whoever sent the request.
	out = renderPfwDecisions(ctx, parse(`{"decisions":[{"at":1793875200000,"action":"BLOCK","ecosystem":"npm","package":"x\u001b[2Jy","version":"1","reasonCode":"malware"}]}`))
	assert.NotContains(t, out, "\x1b[2J")
	assert.Contains(t, out, "malware")
	assert.Contains(t, renderPfwStats(ctx, parse(`{"since":1793270400000,"actions":[{"name":"BLOCK","count":12}],"blocked":[{"name":"npm/x","count":12}]}`)), "npm/x")
	assert.Equal(t, "No decisions.", renderPfwDecisions(ctx, parse(`{"decisions":[]}`)))
}
