package cmd

import (
	"fmt"
	"slices"
	"strings"

	"github.com/spf13/cobra"

	"github.com/vulnesis/cli/internal/display"
	"github.com/vulnesis/cli/pkg/vdb"
)

// The `ai-firewall policy` commands for a self-hosted gateway, where there is no console:
// all settings, providers of your own, holds, reviews, the log and counts. The words are
// those of `vdb-ai-firewall policy`, the command inside the gateway. The hosted service
// refuses them and names the console; the API checks every value.

const selfHostedOnly = "\n\nFor a self-hosted gateway. The hosted service manages this in the console."

func addAiFirewallSelfHostedCommands(root *cobra.Command) {
	type call = func(*vdb.Client, vdb.CliEnv) (*vdb.CliResponse[map[string]any], error)
	add := func(parent, c *cobra.Command) *cobra.Command {
		if c.Long == "" {
			c.Long = c.Short + "."
		}
		c.Long += selfHostedOnly
		addAiFirewallCommonFlags(c)
		parent.AddCommand(c)
		return c
	}

	add(root, &cobra.Command{
		Use:   "show",
		Short: "Show the whole policy, and what a policy file sets",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runPfwPolicy(cmd, (*vdb.Client).CliAiFirewallPolicyGet, renderAifwPolicy)
		},
	})
	add(root, &cobra.Command{
		Use:   "set NAME=VALUE...",
		Short: "Change settings",
		Long: `Change the settings named; the others keep their value. All are saved, or none.

Settings: logsEnabled, holdUnknown (refuse a tool, MCP server, skill or client
nobody has reviewed), holdTimeoutMinutes (0 is never) and holdTimeoutAction (wait,
deny, allow).`,
		Example: "  vulnesis ai-firewall policy set holdUnknown=true holdTimeoutMinutes=60",
		Args:    cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			parsed, err := parsePfwSettings(args)
			if err != nil {
				return err
			}
			for eco := range parsed.Ecosystems {
				return fmt.Errorf("unknown setting %q", "ecosystems."+eco)
			}
			return runPfwPolicy(cmd, func(c *vdb.Client, env vdb.CliEnv) (*vdb.CliResponse[map[string]any], error) {
				return c.CliAiFirewallPolicySet(env, vdb.CliAiFirewallPolicySetRequest{Settings: parsed.Settings})
			}, func(ctx *display.Context, data map[string]any) string {
				return renderAifwSettings(ctx, data, nil)
			})
		},
	})

	custom := &cobra.Command{Use: "custom-provider", Short: "Add, change or remove a model server of your own"}
	root.AddCommand(custom)
	put := add(custom, &cobra.Command{
		Use:   "add NAME URL",
		Short: "Add a model server of your own, or change it",
		Long: `Add a model server of your own, or change the one with that name. The address is
scheme, host and port only and may be on your private network; http is for private
addresses. Store its key with 'ai-firewall key set NAME'.

It takes the organization's own API key, not a member's.`,
		Example: "  vulnesis ai-firewall policy custom-provider add lab http://10.20.0.5:11434 --kind ollama --model qwen3-coder:30b",
		Args:    cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			req := vdb.CliAiFirewallCustomProviderRequest{Slug: args[0], BaseURL: args[1]}
			req.Name, _ = cmd.Flags().GetString("title")
			req.Kind, _ = cmd.Flags().GetString("kind")
			req.Protocol, _ = cmd.Flags().GetString("protocol")
			req.Auth, _ = cmd.Flags().GetString("auth")
			models, _ := cmd.Flags().GetStringArray("model")
			for _, id := range models {
				req.Models = append(req.Models, vdb.CliAiFirewallCustomModel{ID: id})
			}
			return runPfwPolicy(cmd, func(c *vdb.Client, env vdb.CliEnv) (*vdb.CliResponse[map[string]any], error) {
				return c.CliAiFirewallCustomProviderPut(env, req)
			}, aifwDone("The provider "+req.Slug+" is saved"))
		},
	})
	put.Flags().String("protocol", "openai-chat", "The API it speaks: openai-chat, openai-responses or anthropic-messages")
	put.Flags().String("auth", "bearer", "How the key is sent: bearer, x-api-key or cf-aig")
	put.Flags().String("kind", "openai-compatible", "What it is: openai-compatible, ollama or llama-server")
	put.Flags().String("title", "", "A name to show (default the NAME)")
	put.Flags().StringArray("model", nil, "A model it offers; repeat for more")
	_ = put.MarkFlagRequired("model")
	add(custom, &cobra.Command{
		Use:   "remove NAME",
		Short: "Remove a model server of your own, with its key and models",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runPfwPolicy(cmd, func(c *vdb.Client, env vdb.CliEnv) (*vdb.CliResponse[map[string]any], error) {
				return c.CliAiFirewallCustomProviderRemove(env, vdb.CliAiFirewallCustomProviderRemoveRequest{Slug: args[0]})
			}, aifwDone("The provider "+args[0]+" is removed"))
		},
	})

	holds := add(root, &cobra.Command{
		Use:   "holds",
		Short: "List what was held for review, newest first",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			req := vdb.CliAiFirewallHoldsRequest{}
			req.State, _ = cmd.Flags().GetString("state")
			req.Limit, _ = cmd.Flags().GetInt("limit")
			return runPfwPolicy(cmd, func(c *vdb.Client, env vdb.CliEnv) (*vdb.CliResponse[map[string]any], error) {
				return c.CliAiFirewallHolds(env, req)
			}, renderAifwHolds)
		},
	})
	holds.Flags().String("state", "", "Only these: held, allowed, denied or expired")
	aifwLimitFlag(holds)
	add(root, &cobra.Command{
		Use:   "review allow|deny tool|mcp_server|skill|client NAME",
		Short: "Allow or deny a tool, MCP server, skill or client",
		Long: `Decide about a tool, MCP server, skill or client, for every client. A denial adds a
rule that blocks it.`,
		Example: "  vulnesis ai-firewall policy review allow mcp_server github",
		Args:    cobra.ExactArgs(3),
		RunE: func(cmd *cobra.Command, args []string) error {
			if args[0] != "allow" && args[0] != "deny" {
				return fmt.Errorf("%q: want allow or deny", args[0])
			}
			req := vdb.CliAiFirewallReviewRequest{Action: args[0], Kind: args[1], Identity: args[2]}
			done := map[string]string{"allow": " is allowed", "deny": " is denied"}[req.Action]
			return runPfwPolicy(cmd, func(c *vdb.Client, env vdb.CliEnv) (*vdb.CliResponse[map[string]any], error) {
				return c.CliAiFirewallReview(env, req)
			}, aifwDone(req.Kind+" "+req.Identity+done))
		},
	})

	logs := add(root, &cobra.Command{
		Use:   "logs",
		Short: "Show the requests, newest first",
		Long:  "Show the requests, newest first. The log is metadata only, and is written while logsEnabled is on.",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			since, err := pfwSince(cmd)
			if err != nil {
				return err
			}
			req := vdb.CliAiFirewallLogsRequest{Since: since}
			req.Decision, _ = cmd.Flags().GetString("decision")
			req.Provider, _ = cmd.Flags().GetString("provider")
			req.Model, _ = cmd.Flags().GetString("model")
			req.Limit, _ = cmd.Flags().GetInt("limit")
			return runPfwPolicy(cmd, func(c *vdb.Client, env vdb.CliEnv) (*vdb.CliResponse[map[string]any], error) {
				return c.CliAiFirewallLogs(env, req)
			}, renderAifwRequests)
		},
	})
	logs.Flags().String("decision", "", "Only this decision: allow, block, redact or flag")
	logs.Flags().String("provider", "", "Only this provider")
	logs.Flags().String("model", "", "Only models with this in their name")
	logs.Flags().String("since", "", "Only the last period, e.g. 24h or 7d")
	aifwLimitFlag(logs)
	stats := add(root, &cobra.Command{
		Use:   "stats",
		Short: "Count the requests by decision, provider, model and client",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			since, err := pfwSince(cmd)
			if err != nil {
				return err
			}
			var get call = func(c *vdb.Client, env vdb.CliEnv) (*vdb.CliResponse[map[string]any], error) {
				return c.CliAiFirewallStats(env, vdb.CliAiFirewallStatsRequest{Since: since})
			}
			return runPfwPolicy(cmd, get, renderAifwStats)
		},
	})
	stats.Flags().String("since", "7d", "The period to count, e.g. 24h or 7d")
}

func aifwLimitFlag(c *cobra.Command) {
	c.Flags().Int("limit", 0, "How many to show, up to 1000 (default 100)")
}

func aifwDone(text string) func(*display.Context, map[string]any) string {
	return func(ctx *display.Context, _ map[string]any) string { return display.CheckMark(ctx.Term) + " " + text }
}

func aifwTable(ctx *display.Context, headers []string, rows [][]string) string {
	cols := make([]display.Column, len(headers))
	for i, h := range headers {
		cols[i].Header = h
	}
	return strings.TrimRight(display.Table(ctx.Term, cols, rows), "\n")
}

// renderAifwSettings shows data.settings; fromFile names those a policy file sets.
func renderAifwSettings(ctx *display.Context, data map[string]any, fromFile []string) string {
	settings, _ := data["settings"].(map[string]any)
	names := make([]string, 0, len(settings))
	for name := range settings {
		names = append(names, name)
	}
	slices.Sort(names)
	rows := make([][]string, 0, len(names))
	for _, name := range names {
		rows = append(rows, []string{name, fmt.Sprint(settings[name]), aifwFrom(fromFile, name)})
	}
	return aifwTable(ctx, []string{"Setting", "Value", "Set by"}, rows)
}

func aifwFrom(fromFile []string, names ...string) string {
	for _, name := range names {
		if slices.Contains(fromFile, name) {
			return "policy file"
		}
	}
	return ""
}

func renderAifwPolicy(ctx *display.Context, data map[string]any) string {
	var fromFile []string
	names, _ := data["fromFile"].([]any)
	for _, n := range names {
		fromFile = append(fromFile, fmt.Sprint(n))
	}
	var b strings.Builder
	part := func(title, none string, headers []string, rows [][]string) {
		b.WriteString("\n\n" + display.Subheader(ctx.Term, title) + "\n")
		if len(rows) == 0 {
			b.WriteString("  " + none)
			return
		}
		b.WriteString(aifwTable(ctx, headers, rows))
	}
	b.WriteString(display.Subheader(ctx.Term, "AI Firewall policy") + "\n" + renderAifwSettings(ctx, data, fromFile))

	var rows [][]string
	for _, p := range aiFirewallList(data["providers"]) {
		slug, policy := pfwText(p, "slug"), pfwString(p, "action")
		if policy == "" {
			policy = "usable"
		}
		if on, _ := p["enabled"].(bool); !on {
			policy = "off"
		}
		name := slug
		if own, _ := p["custom"].(bool); own {
			name += " (yours)"
		}
		rows = append(rows, []string{name, policy, pfwBool(p, "hasKey"), pfwText(p, "baseUrl"),
			aifwFrom(fromFile, "provider "+slug, "custom provider "+slug, "key "+slug)})
	}
	part("Providers", "No providers.", []string{"Provider", "Policy", "Key", "Address", "Set by"}, rows)

	rows = nil
	for _, m := range aiFirewallList(data["models"]) {
		name := pfwText(m, "provider") + "/" + pfwText(m, "slug")
		rows = append(rows, []string{name, pfwText(m, "action"), aifwFrom(fromFile, "model "+name)})
	}
	part("Models", "No decisions: every model is usable.", []string{"Model", "Policy", "Set by"}, rows)

	rows = nil
	for _, r := range aiFirewallList(data["rules"]) {
		matches := pfwText(r, "pattern")
		if when := pfwString(r, "when"); when != "" {
			matches = strings.TrimPrefix(matches+" when "+pfwText(r, "when"), "- ")
		}
		ruleType := pfwText(r, "ruleType")
		if reads := pfwString(r, "direction"); reads != "" && reads != "request" {
			ruleType += " (" + pfwText(r, "direction") + ")"
		}
		by := pfwString(r, "owner")
		if by != "" {
			by = "policy file"
		}
		rows = append(rows, []string{pfwInt(r, "priority"), pfwText(r, "name"), ruleType, pfwText(r, "action"), pfwBool(r, "enabled"), matches, by, pfwText(r, "uuid")})
	}
	part("Rules", "No rules.", []string{"Priority", "Name", "Type", "Action", "On", "Matches", "Set by", "ID"}, rows)
	return b.String()
}

func renderAifwHolds(ctx *display.Context, data map[string]any) string {
	var rows [][]string
	for _, h := range aiFirewallList(data["holds"]) {
		rows = append(rows, []string{pfwTime(h, "heldAt"), pfwText(h, "state"), pfwText(h, "kind"), pfwText(h, "identity"), pfwText(h, "client"), pfwText(h, "decidedBy")})
	}
	if len(rows) == 0 {
		return "Nothing is held."
	}
	return aifwTable(ctx, []string{"Held (UTC)", "State", "Kind", "Name", "Client", "Decided by"}, rows)
}

func renderAifwRequests(ctx *display.Context, data map[string]any) string {
	var rows [][]string
	for _, r := range aiFirewallList(data["requests"]) {
		rows = append(rows, []string{pfwTime(r, "at"), pfwText(r, "decision"), pfwText(r, "provider") + "/" + pfwText(r, "model"), pfwText(r, "client"),
			pfwInt(r, "status"), pfwInt(r, "promptTokens") + "/" + pfwInt(r, "completionTokens"), pfwText(r, "blockedBy")})
	}
	if len(rows) == 0 {
		return "No requests in the log. It is written while logsEnabled is on."
	}
	return aifwTable(ctx, []string{"Time (UTC)", "Decision", "Model", "Client", "Status", "Tokens in/out", "Blocked by"}, rows)
}

func renderAifwStats(ctx *display.Context, data map[string]any) string {
	var b strings.Builder
	b.WriteString("Since " + pfwTime(data, "since") + " UTC: " + pfwInt(data, "promptTokens") + " tokens in, " + pfwInt(data, "completionTokens") + " out")
	any := false
	for _, part := range []struct{ key, title, header string }{
		{"decisions", "Decisions", "Decision"}, {"providers", "By provider", "Provider"}, {"models", "By model", "Model"},
		{"clients", "By client", "Client"}, {"blockedBy", "Blocked by", "Rule"},
	} {
		var rows [][]string
		for _, c := range aiFirewallList(data[part.key]) {
			rows = append(rows, []string{pfwText(c, "name"), pfwInt(c, "count")})
		}
		if len(rows) > 0 {
			any = true
			b.WriteString("\n\n" + display.Subheader(ctx.Term, part.title) + "\n" + aifwTable(ctx, []string{part.header, "Count"}, rows))
		}
	}
	if !any {
		b.WriteString("\nNo requests in the log. It is written while logsEnabled is on.")
	}
	return b.String()
}
