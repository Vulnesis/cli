package vdb

// The whole Package Firewall policy. The API decides which names and values are valid
// (vdb-api internal/handler/v2_cli_package_firewall_policy.go); times are Unix milliseconds.

// CliPackageFirewallPolicySetRequest names the settings to change; the others stay.
type CliPackageFirewallPolicySetRequest struct {
	Settings   map[string]any    `json:"settings,omitempty"`
	Ecosystems map[string]string `json:"ecosystems,omitempty"` // a mode, or "inherit"
}

// CliPackageFirewallMirrorRemoveRequest names a mirror by id, or by ecosystem and url.
type CliPackageFirewallMirrorRemoveRequest struct {
	ID        string `json:"id,omitempty"`
	Ecosystem string `json:"ecosystem,omitempty"`
	URL       string `json:"url,omitempty"`
}

// CliPackageFirewallListGetRequest narrows the allow and deny entries.
type CliPackageFirewallListGetRequest struct {
	List      string `json:"list,omitempty"`
	Ecosystem string `json:"ecosystem,omitempty"`
	Query     string `json:"query,omitempty"`
	Limit     int    `json:"limit,omitempty"`
	Offset    int    `json:"offset,omitempty"`
}

// CliPackageFirewallListPutRequest puts a package on the allow or deny list.
type CliPackageFirewallListPutRequest struct {
	List    string `json:"list"`
	Package string `json:"package"` // a purl, or ecosystem/name[@version]
	Scope   string `json:"scope,omitempty"`
	Reason  string `json:"reason,omitempty"`
	When    string `json:"when,omitempty"`
}

// CliPackageFirewallListRemoveRequest takes a package off a list.
type CliPackageFirewallListRemoveRequest struct {
	List    string `json:"list"`
	Package string `json:"package"`
	Reason  string `json:"reason,omitempty"`
}

// CliPackageFirewallLogsRequest narrows the decision log.
type CliPackageFirewallLogsRequest struct {
	Action    string `json:"action,omitempty"`
	Ecosystem string `json:"ecosystem,omitempty"`
	Query     string `json:"query,omitempty"`
	Since     int64  `json:"since,omitempty"`
	Limit     int    `json:"limit,omitempty"`
}

// CliPackageFirewallStatsRequest is the start of the period to count.
type CliPackageFirewallStatsRequest struct {
	Since int64 `json:"since,omitempty"`
}

func (c *Client) CliPackageFirewallPolicyGet(env CliEnv) (*CliResponse[map[string]any], error) {
	return cliPostWithEnv[map[string]any](c, "cli.package-firewall-policy-get", env, struct{}{})
}

func (c *Client) CliPackageFirewallPolicySet(env CliEnv, req CliPackageFirewallPolicySetRequest) (*CliResponse[map[string]any], error) {
	return cliPostWithEnv[map[string]any](c, "cli.package-firewall-policy-set", env, req)
}

func (c *Client) CliPackageFirewallMirrorRemove(env CliEnv, req CliPackageFirewallMirrorRemoveRequest) (*CliResponse[map[string]any], error) {
	return cliPostWithEnv[map[string]any](c, "cli.package-firewall-mirror-remove", env, req)
}

func (c *Client) CliPackageFirewallListGet(env CliEnv, req CliPackageFirewallListGetRequest) (*CliResponse[map[string]any], error) {
	return cliPostWithEnv[map[string]any](c, "cli.package-firewall-list-get", env, req)
}

func (c *Client) CliPackageFirewallListPut(env CliEnv, req CliPackageFirewallListPutRequest) (*CliResponse[map[string]any], error) {
	return cliPostWithEnv[map[string]any](c, "cli.package-firewall-list-put", env, req)
}

func (c *Client) CliPackageFirewallListRemove(env CliEnv, req CliPackageFirewallListRemoveRequest) (*CliResponse[map[string]any], error) {
	return cliPostWithEnv[map[string]any](c, "cli.package-firewall-list-remove", env, req)
}

func (c *Client) CliPackageFirewallLogs(env CliEnv, req CliPackageFirewallLogsRequest) (*CliResponse[map[string]any], error) {
	return cliPostWithEnv[map[string]any](c, "cli.package-firewall-logs", env, req)
}

func (c *Client) CliPackageFirewallStats(env CliEnv, req CliPackageFirewallStatsRequest) (*CliResponse[map[string]any], error) {
	return cliPostWithEnv[map[string]any](c, "cli.package-firewall-stats", env, req)
}
