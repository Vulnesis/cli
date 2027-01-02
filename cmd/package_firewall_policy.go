package cmd

import (
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/vulnesis/cli/internal/display"
	"github.com/vulnesis/cli/pkg/vdb"
)

// `package-firewall policy` manages everything the Package Firewall decides by: its
// settings, mirrors and lists, and the decisions it made. The words are those of
// `vdb-firewall policy`, the command inside the self-hosted service, so what is written
// about one is true of the other. The API checks every value; nothing is checked here
// that it would have to repeat.

func newPackageFirewallPolicyCommand() *cobra.Command {
	root := &cobra.Command{
		Use:   "policy",
		Short: "Manage the Package Firewall's policy, lists and decisions",
		Long: `Manage what the Package Firewall blocks for your organization: its settings, the
upstream mirrors, the allow and deny lists, and the log of its decisions.

A package is a purl (pkg:npm/lodash@4.17.21) or ecosystem/name[@version]
(helm/argo-cd). Without a version it is every version. An allow entry
waives the policy, never known malware, and a deny entry always wins. A running
firewall follows a change within 15 seconds.

What a policy file sets is refused here: change it in the file and apply the file.

--permission-set UUID does the same for one permission set: a group of people and
service accounts with settings and lists of its own. "inherit" as a value gives a
setting back to the organization. The entries of both lists count, and a deny entry
of either wins.`,
	}
	add := func(parent, c *cobra.Command) *cobra.Command {
		c.Flags().String("base-url", "", baseURLFlagHelp)
		c.Flags().StringP("output", "o", "pretty", "Output format (pretty, json)")
		_ = c.RegisterFlagCompletionFunc("output", cobra.FixedCompletions([]string{"pretty", "json"}, cobra.ShellCompDirectiveNoFileComp))
		parent.AddCommand(c)
		return c
	}

	onPermissionSet(add(root, &cobra.Command{
		Use:   "show",
		Short: "Show every setting, the mirrors, and what a policy file sets",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runPfwPolicy(cmd, (*vdb.Client).CliPackageFirewallPolicyGet, renderPfwPolicy)
		},
	}), func(cmd *cobra.Command, _ []string, s *pfwSet) error { return s.show(cmd) })
	onPermissionSet(add(root, &cobra.Command{
		Use:   "set NAME=VALUE...",
		Short: "Change settings",
		Long: `Change the settings named; the others keep their value. All are saved, or none.

Settings: mode (enforce, warn, allowlist_only), thresholds.cvss, thresholds.epss,
thresholds.cess, block.malware, block.eol, block.kev, block.weaponized,
block.active, block.poc, block.badActors, cooldownDays, versionLag,
review.staleDecisionDays, review.staleUsageDays, and ecosystems.<ecosystem> for a
mode of its own ("inherit" takes it away again).`,
		Example: `  vulnesis package-firewall policy set block.kev=true thresholds.cvss=7.5
  vulnesis package-firewall policy set ecosystems.npm=warn
  vulnesis package-firewall policy set cooldownDays=inherit --permission-set 5f0c…`,
		Args: cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			req, err := parsePfwSettings(args)
			if err != nil {
				return err
			}
			return runPfwPolicy(cmd, func(c *vdb.Client, env vdb.CliEnv) (*vdb.CliResponse[map[string]any], error) {
				return c.CliPackageFirewallPolicySet(env, req)
			}, renderPfwPolicy)
		},
	}), func(cmd *cobra.Command, args []string, s *pfwSet) error {
		req, err := parsePfwSettings(args)
		if err != nil {
			return err
		}
		if err := s.set(cmd.Context(), req); err != nil {
			return err
		}
		return s.show(cmd)
	})

	mirror := &cobra.Command{Use: "mirror", Short: "Add, change or remove an upstream mirror"}
	root.AddCommand(mirror)
	mirrorAdd := onPermissionSet(add(mirror, &cobra.Command{
		Use:   "add ECOSYSTEM URL",
		Short: "Add a mirror, or change the one with this address",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			req := pfwMirrorRequest(cmd, args)
			return runPfwPolicy(cmd, func(c *vdb.Client, env vdb.CliEnv) (*vdb.CliResponse[map[string]any], error) {
				return c.CliPackageFirewallMirror(env, req)
			}, func(ctx *display.Context, _ map[string]any) string {
				return display.CheckMark(ctx.Term) + " The " + req.Ecosystem + " mirror is saved"
			})
		},
	}), func(cmd *cobra.Command, args []string, s *pfwSet) error {
		if err := s.putMirror(cmd.Context(), pfwMirrorRequest(cmd, args)); err != nil {
			return err
		}
		return s.show(cmd)
	})
	mirrorAdd.Flags().Int("priority", 0, "Order among the ecosystem's mirrors, lowest first (a new one goes last)")
	mirrorAdd.Flags().Bool("active", true, "Whether the mirror is used")
	onPermissionSet(add(mirror, &cobra.Command{
		Use:   "remove ECOSYSTEM URL | ID",
		Short: "Remove a mirror by its address, or by its id (show -o json)",
		Args:  cobra.RangeArgs(1, 2),
		RunE: func(cmd *cobra.Command, args []string) error {
			req := vdb.CliPackageFirewallMirrorRemoveRequest{ID: args[0]}
			if len(args) == 2 {
				req = vdb.CliPackageFirewallMirrorRemoveRequest{Ecosystem: args[0], URL: args[1]}
			}
			return runPfwPolicy(cmd, func(c *vdb.Client, env vdb.CliEnv) (*vdb.CliResponse[map[string]any], error) {
				return c.CliPackageFirewallMirrorRemove(env, req)
			}, renderPfwPolicy)
		},
	}), func(cmd *cobra.Command, args []string, s *pfwSet) error {
		if err := s.removeMirror(cmd.Context(), args); err != nil {
			return err
		}
		return s.show(cmd)
	})

	list := add(root, &cobra.Command{
		Use:       "list [allow|deny]",
		Short:     "List the allow and deny entries",
		Args:      cobra.MatchAll(cobra.MaximumNArgs(1), cobra.OnlyValidArgs),
		ValidArgs: []string{"allow", "deny"},
		RunE: func(cmd *cobra.Command, args []string) error {
			req := vdb.CliPackageFirewallListGetRequest{}
			if len(args) == 1 {
				req.List = args[0]
			}
			req.Ecosystem, _ = cmd.Flags().GetString("ecosystem")
			req.Query, _ = cmd.Flags().GetString("package")
			req.Limit, _ = cmd.Flags().GetInt("limit")
			req.Offset, _ = cmd.Flags().GetInt("offset")
			return runPfwPolicy(cmd, func(c *vdb.Client, env vdb.CliEnv) (*vdb.CliResponse[map[string]any], error) {
				return c.CliPackageFirewallListGet(env, req)
			}, renderPfwEntries)
		},
	})
	onPermissionSet(list, func(cmd *cobra.Command, args []string, s *pfwSet) error { return s.showList(cmd, args) })
	pfwFilterFlags(list)
	list.Flags().Int("offset", 0, "How many entries to skip")

	for _, name := range []string{"allow", "deny"} {
		c := add(root, &cobra.Command{
			Use:     name + " PACKAGE",
			Short:   map[string]string{"allow": "Let a package through the policy", "deny": "Block a package, whatever else allows it"}[name],
			Example: "  vulnesis package-firewall policy " + name + ` pkg:npm/lodash@4.17.21 --reason "..."`,
			Args:    cobra.ExactArgs(1),
			RunE: func(cmd *cobra.Command, args []string) error {
				req := vdb.CliPackageFirewallListPutRequest{List: name, Package: args[0]}
				req.Reason, _ = cmd.Flags().GetString("reason")
				req.When, _ = cmd.Flags().GetString("when")
				if name == "allow" {
					req.Scope, _ = cmd.Flags().GetString("scope")
				}
				return runPfwPolicy(cmd, func(c *vdb.Client, env vdb.CliEnv) (*vdb.CliResponse[map[string]any], error) {
					return c.CliPackageFirewallListPut(env, req)
				}, renderPfwPut)
			},
		})
		onPermissionSet(c, func(cmd *cobra.Command, args []string, s *pfwSet) error { return s.putEntry(cmd, name, args[0]) })
		c.Flags().String("reason", "", "Why, for the people who review the list")
		c.Flags().String("when", "", "A condition (CEL) under which the entry applies, e.g. 'ageDays < 30'")
		if name == "allow" {
			c.Flags().String("scope", "", "What the entry waives: full (every rule, the default) or bad_actor")
		}
	}
	remove := add(root, &cobra.Command{
		Use:   "remove allow|deny PACKAGE",
		Short: "Take a package off a list",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			req := vdb.CliPackageFirewallListRemoveRequest{List: args[0], Package: args[1]}
			req.Reason, _ = cmd.Flags().GetString("reason")
			return runPfwPolicy(cmd, func(c *vdb.Client, env vdb.CliEnv) (*vdb.CliResponse[map[string]any], error) {
				return c.CliPackageFirewallListRemove(env, req)
			}, func(ctx *display.Context, _ map[string]any) string {
				return display.CheckMark(ctx.Term) + " " + req.Package + " is off the " + req.List + " list"
			})
		},
	})
	onPermissionSet(remove, func(cmd *cobra.Command, args []string, s *pfwSet) error { return s.removeEntry(cmd, args[0], args[1]) })
	remove.Flags().String("reason", "", "Why, for the history")

	logs := add(root, &cobra.Command{
		Use:   "logs",
		Short: "Show what the firewall decided, newest first",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			since, err := pfwSince(cmd)
			if err != nil {
				return err
			}
			req := vdb.CliPackageFirewallLogsRequest{Since: since}
			req.Action, _ = cmd.Flags().GetString("action")
			req.Ecosystem, _ = cmd.Flags().GetString("ecosystem")
			req.Query, _ = cmd.Flags().GetString("package")
			req.Limit, _ = cmd.Flags().GetInt("limit")
			return runPfwPolicy(cmd, func(c *vdb.Client, env vdb.CliEnv) (*vdb.CliResponse[map[string]any], error) {
				return c.CliPackageFirewallLogs(env, req)
			}, renderPfwDecisions)
		},
	})
	pfwFilterFlags(logs)
	logs.Flags().String("action", "", "Only this action: block, warn, pass or error")
	logs.Flags().String("since", "", "Only the last period, e.g. 24h or 7d")
	stats := add(root, &cobra.Command{
		Use:   "stats",
		Short: "Count the decisions by action, ecosystem, reason and package",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			since, err := pfwSince(cmd)
			if err != nil {
				return err
			}
			return runPfwPolicy(cmd, func(c *vdb.Client, env vdb.CliEnv) (*vdb.CliResponse[map[string]any], error) {
				return c.CliPackageFirewallStats(env, vdb.CliPackageFirewallStatsRequest{Since: since})
			}, renderPfwStats)
		},
	})
	stats.Flags().String("since", "7d", "The period to count, e.g. 24h or 7d")

	return root
}

func init() { packageFirewallCmd.AddCommand(newPackageFirewallPolicyCommand()) }

// pfwMirrorRequest is a mirror as the flags give it. What they do not name is left out: a mirror
// that is there keeps it.
func pfwMirrorRequest(cmd *cobra.Command, args []string) vdb.CliPackageFirewallMirrorRequest {
	req := vdb.CliPackageFirewallMirrorRequest{Ecosystem: args[0], URL: args[1]}
	if cmd.Flags().Changed("priority") {
		n, _ := cmd.Flags().GetInt("priority")
		req.Priority = &n
	}
	if cmd.Flags().Changed("active") {
		on, _ := cmd.Flags().GetBool("active")
		req.IsActive = &on
	}
	return req
}

func pfwFilterFlags(c *cobra.Command) {
	c.Flags().String("ecosystem", "", "Only this ecosystem")
	c.Flags().String("package", "", "Only packages with this in their name")
	c.Flags().Int("limit", 0, "How many to show, up to 500 (default 100)")
}

// pfwSince is the time --since names, in Unix milliseconds; 0 when it is not given.
func pfwSince(cmd *cobra.Command) (int64, error) {
	s, _ := cmd.Flags().GetString("since")
	if s == "" {
		return 0, nil
	}
	d, err := parseDayDuration(s)
	if err != nil || d <= 0 {
		return 0, fmt.Errorf("--since %q: want a period such as 24h or 7d", s)
	}
	return time.Now().Add(-d).UnixMilli(), nil
}

// parsePfwSettings reads name=value words. true and false are booleans and a number is a
// number, as in a policy file; the API knows which one each setting takes.
func parsePfwSettings(words []string) (vdb.CliPackageFirewallPolicySetRequest, error) {
	req := vdb.CliPackageFirewallPolicySetRequest{}
	seen := map[string]bool{}
	for _, w := range words {
		name, raw, ok := strings.Cut(w, "=")
		if !ok || name == "" {
			return req, fmt.Errorf("%q: want name=value", w)
		}
		if seen[name] {
			return req, fmt.Errorf("%s is given twice", name)
		}
		seen[name] = true
		if eco, ok := strings.CutPrefix(name, "ecosystems."); ok {
			if req.Ecosystems == nil {
				req.Ecosystems = map[string]string{}
			}
			req.Ecosystems[eco] = raw
			continue
		}
		if req.Settings == nil {
			req.Settings = map[string]any{}
		}
		var v any = raw
		if raw == "true" || raw == "false" {
			v = raw == "true"
		} else if n, err := strconv.ParseFloat(raw, 64); err == nil && !math.IsNaN(n) && !math.IsInf(n, 0) {
			v = n
		}
		req.Settings[name] = v
	}
	return req, nil
}

func runPfwPolicy(cmd *cobra.Command, call func(*vdb.Client, vdb.CliEnv) (*vdb.CliResponse[map[string]any], error),
	render func(*display.Context, map[string]any) string) error {
	output, _ := cmd.Flags().GetString("output")
	switch output {
	case "", "pretty":
		initDisplayContext(cmd, display.ModeText)
	case "json":
		initDisplayContext(cmd, display.ModeJSON)
	default:
		return fmt.Errorf("--output must be one of: pretty, json")
	}
	client, err := newPackageFirewallConfigClient(cmd)
	if err != nil {
		return err
	}
	resp, err := call(client, envForCli())
	if err != nil {
		return err
	}
	ctx := display.FromCommand(cmd)
	if ctx.IsJSON() {
		return ctx.Logger.ResultJSON(resp.Data)
	}
	ctx.Logger.Result(render(ctx, resp.Data))
	return nil
}
