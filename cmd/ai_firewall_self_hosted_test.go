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

// runAifw runs one ai-firewall command against a stand-in API and returns the route it
// called, the payload it sent and its error.
func runAifw(t *testing.T, status int, answer string, args ...string) (route string, payload map[string]any, err error) {
	t.Helper()
	isolateAPIURL(t)
	t.Setenv("VULNESIS_API_KEY", "k")
	t.Setenv("VULNESIS_ORG_ID", "00000000-0000-0000-0000-000000000001")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct{ Payload map[string]any }
		_ = json.NewDecoder(r.Body).Decode(&body)
		route, payload = strings.TrimPrefix(r.URL.Path, "/v2/cli.ai-firewall-"), body.Payload
		w.WriteHeader(status)
		_, _ = w.Write([]byte(answer))
	}))
	t.Cleanup(srv.Close)
	c := newAiFirewallCommand()
	c.SilenceUsage, c.SilenceErrors = true, true
	c.SetOut(&bytes.Buffer{})
	c.SetErr(&bytes.Buffer{})
	c.SetArgs(append(args, "--base-url", srv.URL))
	err = c.Execute()
	return route, payload, err
}

func TestAiFirewallSelfHostedRequests(t *testing.T) {
	t.Setenv("LAB_KEY", "sk-lab")
	for _, c := range []struct{ args, route, payload string }{
		{"policy show", "policy-get", `{}`},
		{"policy set holdUnknown=true holdTimeoutMinutes=60", "policy-set", `{"settings":{"holdUnknown":true,"holdTimeoutMinutes":60}}`},
		{"policy custom-provider add lab http://10.0.0.5:11434 --kind ollama --model a:1b --model b", "custom-provider-put",
			`{"slug":"lab","kind":"ollama","protocol":"openai-chat","baseUrl":"http://10.0.0.5:11434","auth":"bearer","models":[{"id":"a:1b"},{"id":"b"}]}`},
		{"policy custom-provider remove lab", "custom-provider-remove", `{"slug":"lab"}`},
		{"policy holds --state held --limit 5", "holds", `{"state":"held","limit":5}`},
		{"policy review deny tool Bash", "review", `{"action":"deny","kind":"tool","identity":"Bash"}`},
		{"policy logs --decision block --provider openai --model gpt", "logs", `{"decision":"block","provider":"openai","model":"gpt"}`},
		{"policy guardrail Costly --rule-type expression --action block --when model=='x'", "guardrail",
			`{"name":"Costly","ruleType":"expression","action":"block","when":"model=='x'"}`},
		{"policy guardrail Keys --uuid u-1 --direction request", "guardrail", `{"uuid":"u-1","name":"Keys","direction":"request"}`},
		// A provider of the org's own: the API knows it, this binary does not.
		{"key set lab --from-env LAB_KEY", "key", `{"provider":"lab","apiKey":"sk-lab"}`},
	} {
		route, payload, err := runAifw(t, 200, `{"meta":{},"data":{}}`, strings.Fields(c.args)...)
		require.NoError(t, err, c.args)
		assert.Equal(t, c.route, route, c.args)
		got, _ := json.Marshal(payload)
		assert.JSONEq(t, c.payload, string(got), c.args)
	}
	_, payload, err := runAifw(t, 200, `{"meta":{},"data":{}}`, "policy", "stats", "--since", "24h")
	require.NoError(t, err)
	assert.Greater(t, payload["since"], 1.7e12)
}

func TestAiFirewallSelfHostedRefusals(t *testing.T) {
	for _, args := range []string{"policy set", "policy set logsEnabled", "policy set ecosystems.npm=warn", "policy custom-provider add lab http://10.0.0.5",
		"policy review maybe tool Bash", "policy review deny Bash", "policy stats --since soon", "policy show -o yaml"} {
		route, _, err := runAifw(t, 200, `{}`, strings.Fields(args)...)
		assert.Error(t, err, args)
		assert.Empty(t, route, "%s reached the API", args)
	}
	_, _, err := runAifw(t, 403, `{"meta":{},"success":false,"error":"this operation is for a self-hosted install; change it in the console at https://www.vulnes.is"}`, "policy", "show")
	assert.ErrorContains(t, err, "console")
}

func TestAiFirewallSelfHostedRender(t *testing.T) {
	ctx := display.New(display.ModeText, false)
	parse := func(s string) (m map[string]any) {
		require.NoError(t, json.Unmarshal([]byte(s), &m))
		return m
	}
	out := renderAifwPolicy(ctx, parse(`{"settings":{"logsEnabled":true,"holdUnknown":false},
		"providers":[{"slug":"lab","action":"","enabled":true,"custom":true,"hasKey":true,"baseUrl":"http://10.0.0.5:11434"},{"slug":"openai","action":"deny","enabled":true}],
		"models":[{"provider":"openai","slug":"gpt-4o","action":"deny"}],
		"rules":[{"uuid":"u-1","name":"No shells","ruleType":"tool_deny","action":"block","pattern":"Bash","when":"model == 'x'","direction":"request","priority":100,"enabled":true,"owner":"AiFirewallPolicy/default"}],
		"fromFile":["logsEnabled","provider openai"]}`))
	for _, want := range []string{"lab (yours)", "usable", "openai/gpt-4o", "Bash when", "u-1"} {
		assert.Contains(t, out, want)
	}
	assert.Equal(t, 3, strings.Count(out, "policy file"), out)

	out = renderAifwPolicy(ctx, parse(`{"rules":[{"uuid":"u-2","name":"Keys","ruleType":"pii_redact","action":"redact","direction":"answer","enabled":true}]}`))
	assert.Contains(t, out, "pii_redact (answer)")

	// Names in a hold and in the log come from whoever sent the request.
	assert.NotContains(t, renderAifwHolds(ctx, parse(`{"holds":[{"heldAt":1793875200000,"state":"held","kind":"tool","identity":"x\u001b[2Jy"}]}`)), "\x1b[2J")
	out = renderAifwRequests(ctx, parse(`{"requests":[{"at":1793875200000,"decision":"block","provider":"openai","model":"m\u001b[2J","blockedBy":"No shells","status":403,"promptTokens":7,"completionTokens":0}]}`))
	assert.NotContains(t, out, "\x1b[2J")
	assert.Contains(t, out, "7/0")
	assert.Contains(t, renderAifwStats(ctx, parse(`{"since":1793270400000,"promptTokens":9,"decisions":[{"name":"block","count":12}]}`)), "12")
	assert.Contains(t, renderAifwStats(ctx, parse(`{"since":1793270400000}`)), "No requests")
}

// A server that does not know directions stores a rule for requests. Saying "updated" would leave a
// rule that blocks prompts where one for answers was asked for.
func TestAiFirewallDirectionNeedsAServerThatKnowsIt(t *testing.T) {
	args := strings.Fields("policy guardrail Keys --rule-type blocked_pattern --action block --pattern x --direction answer")
	_, payload, err := runAifw(t, 200, `{"meta":{},"data":{"uuid":"u-1","name":"Keys","direction":"answer"}}`, args...)
	require.NoError(t, err)
	assert.Equal(t, "answer", payload["direction"])
	_, _, err = runAifw(t, 200, `{"meta":{},"data":{"uuid":"u-1","name":"Keys"}}`, args...)
	require.ErrorContains(t, err, "cannot check answers yet")
	_, _, err = runAifw(t, 200, `{"meta":{},"data":{"uuid":"u-1","name":"Keys"}}`, strings.Fields("policy guardrail Keys --uuid u-1 --direction request")...)
	require.NoError(t, err)
	_, _, err = runAifw(t, 200, `{"planLocked":true,"feature":"ai-firewall-guardrails"}`, args...)
	require.ErrorContains(t, err, "plan")
}
