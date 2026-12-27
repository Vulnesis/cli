package vdb

// The AI Firewall policy of a self-hosted install. The API decides which names and values are
// valid (vdb-api internal/handler/v2_cli_ai_firewall_local.go) and the hosted service answers
// 403; times are Unix milliseconds.

// CliAiFirewallPolicySetRequest names the settings to change; the others stay.
type CliAiFirewallPolicySetRequest struct {
	Settings map[string]any `json:"settings"`
}

// CliAiFirewallCustomModel is a model that a provider of the org's own offers.
type CliAiFirewallCustomModel struct {
	ID string `json:"id"`
}

// CliAiFirewallCustomProviderRequest adds or changes a provider of the org's own.
type CliAiFirewallCustomProviderRequest struct {
	Slug     string                     `json:"slug"`
	Name     string                     `json:"name,omitempty"`
	Kind     string                     `json:"kind,omitempty"`
	Protocol string                     `json:"protocol"`
	BaseURL  string                     `json:"baseUrl"` // scheme://host[:port]
	Auth     string                     `json:"auth"`
	Models   []CliAiFirewallCustomModel `json:"models"`
}

// CliAiFirewallCustomProviderRemoveRequest names a provider of the org's own.
type CliAiFirewallCustomProviderRemoveRequest struct {
	Slug string `json:"slug"`
}

// CliAiFirewallHoldsRequest narrows what was held for review.
type CliAiFirewallHoldsRequest struct {
	State string `json:"state,omitempty"`
	Limit int    `json:"limit,omitempty"`
}

// CliAiFirewallReviewRequest allows or denies a tool, mcp_server, skill or client.
type CliAiFirewallReviewRequest struct {
	Kind     string `json:"kind"`
	Identity string `json:"identity"`
	Action   string `json:"action"`
}

// CliAiFirewallLogsRequest narrows the request log.
type CliAiFirewallLogsRequest struct {
	Decision string `json:"decision,omitempty"`
	Provider string `json:"provider,omitempty"`
	Model    string `json:"model,omitempty"`
	Since    int64  `json:"since,omitempty"`
	Limit    int    `json:"limit,omitempty"`
}

// CliAiFirewallStatsRequest is the start of the period to count.
type CliAiFirewallStatsRequest struct {
	Since int64 `json:"since,omitempty"`
}

func (c *Client) CliAiFirewallPolicyGet(env CliEnv) (*CliResponse[map[string]any], error) {
	return cliPostWithEnv[map[string]any](c, "cli.ai-firewall-policy-get", env, struct{}{})
}

func (c *Client) CliAiFirewallPolicySet(env CliEnv, req CliAiFirewallPolicySetRequest) (*CliResponse[map[string]any], error) {
	return cliPostWithEnv[map[string]any](c, "cli.ai-firewall-policy-set", env, req)
}

func (c *Client) CliAiFirewallCustomProviderPut(env CliEnv, req CliAiFirewallCustomProviderRequest) (*CliResponse[map[string]any], error) {
	return cliPostWithEnv[map[string]any](c, "cli.ai-firewall-custom-provider-put", env, req)
}

func (c *Client) CliAiFirewallCustomProviderRemove(env CliEnv, req CliAiFirewallCustomProviderRemoveRequest) (*CliResponse[map[string]any], error) {
	return cliPostWithEnv[map[string]any](c, "cli.ai-firewall-custom-provider-remove", env, req)
}

func (c *Client) CliAiFirewallHolds(env CliEnv, req CliAiFirewallHoldsRequest) (*CliResponse[map[string]any], error) {
	return cliPostWithEnv[map[string]any](c, "cli.ai-firewall-holds", env, req)
}

func (c *Client) CliAiFirewallReview(env CliEnv, req CliAiFirewallReviewRequest) (*CliResponse[map[string]any], error) {
	return cliPostWithEnv[map[string]any](c, "cli.ai-firewall-review", env, req)
}

func (c *Client) CliAiFirewallLogs(env CliEnv, req CliAiFirewallLogsRequest) (*CliResponse[map[string]any], error) {
	return cliPostWithEnv[map[string]any](c, "cli.ai-firewall-logs", env, req)
}

func (c *Client) CliAiFirewallStats(env CliEnv, req CliAiFirewallStatsRequest) (*CliResponse[map[string]any], error) {
	return cliPostWithEnv[map[string]any](c, "cli.ai-firewall-stats", env, req)
}
