package cmd

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/spf13/cobra"

	"github.com/vulnesis/cli/internal/display"
	"github.com/vulnesis/cli/internal/fix"
	"github.com/vulnesis/cli/pkg/vdb"
)

// A permission set is a group of people and service accounts with Package Firewall settings,
// mirrors and lists of its own. --permission-set sends a command to the set in place of the
// organization. The routes are the console's (site API), and there is no fallback to another
// endpoint: the others know the organization only, so a fallback would change the policy of
// everybody.

const permissionSetHelp = "Act on this permission set (its UUID, see 'config get permission-sets') in place of the organization"

// pfwSetColumns are the settings a permission set can have, as the site API names them.
var pfwSetColumns = map[string]string{
	"mode": "enforcementMode", "thresholds.cvss": "cvssThreshold", "thresholds.epss": "epssThreshold", "thresholds.cess": "cessThreshold",
	"block.malware": "blockMalware", "block.eol": "blockEol", "block.kev": "blockKev", "block.weaponized": "blockWeaponized",
	"block.active": "blockActive", "block.poc": "blockPoc", "block.badActors": "blockBadActors",
	"cooldownDays": "cooldownDays", "versionLag": "versionLag",
}

var uuidPattern = regexp.MustCompile(`(?i)^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$`)

// pfwSet calls the routes of one permission set.
type pfwSet struct {
	*siteClient
	id string
}

// permissionSetOf is the set that --permission-set names, nil when the flag is not given.
func permissionSetOf(cmd *cobra.Command) (*pfwSet, error) {
	if !cmd.Flags().Changed("permission-set") {
		return nil, nil
	}
	id, _ := cmd.Flags().GetString("permission-set")
	if !uuidPattern.MatchString(id) {
		return nil, fmt.Errorf("--permission-set %q: want the UUID of the set, as 'vulnesis config get permission-sets' shows it", id)
	}
	c, err := permissionSetClient(cmd)
	if err != nil {
		return nil, err
	}
	return &pfwSet{siteClient: c, id: strings.ToLower(id)}, nil
}

func permissionSetClient(cmd *cobra.Command) (*siteClient, error) {
	if base, _ := cmd.Flags().GetString("base-url"); base != "" {
		return nil, fmt.Errorf("permission sets are for the hosted Package Firewall only, so --base-url does not go with them")
	}
	a, err := resolveConfigAuth()
	if err != nil {
		return nil, fmt.Errorf("authentication required; run 'vulnesis auth login': %w", err)
	}
	return newSiteClient(a, "package firewall"), nil
}

// onPermissionSet gives a command --permission-set, and run does it for a set.
func onPermissionSet(c *cobra.Command, run func(*cobra.Command, []string, *pfwSet) error) *cobra.Command {
	c.Flags().String("permission-set", "", permissionSetHelp)
	org := c.RunE
	c.RunE = func(cmd *cobra.Command, args []string) error {
		set, err := permissionSetOf(cmd)
		if err != nil {
			return err
		}
		if set == nil {
			return org(cmd, args)
		}
		if err := pfwOutput(cmd); err != nil {
			return err
		}
		return run(cmd, args, set)
	}
	return c
}

func pfwOutput(cmd *cobra.Command) error {
	switch output, _ := cmd.Flags().GetString("output"); output {
	case "", "pretty":
		initDisplayContext(cmd, display.ModeText)
	case "json":
		initDisplayContext(cmd, display.ModeJSON)
	default:
		return fmt.Errorf("--output must be one of: pretty, json")
	}
	return nil
}

// call sends one request below the set.
func (s *pfwSet) call(ctx context.Context, method, path string, query url.Values, body any) (map[string]any, error) {
	return siteJSON(ctx, s.siteClient, method, "/package-firewall/permission-sets/"+s.id+path, query, body)
}

func siteJSON(ctx context.Context, c *siteClient, method, path string, query url.Values, body any) (map[string]any, error) {
	raw, _, err := c.do(ctx, method, path, query, body)
	if err != nil {
		return nil, err
	}
	out := map[string]any{}
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &out); err != nil {
			return nil, fmt.Errorf("%s: read the answer: %w", c.Label, err)
		}
	}
	// A feature that is not in the plan is answered with 200: that must not read as saved.
	if locked, _ := out["planLocked"].(bool); locked {
		return nil, fmt.Errorf("this needs the Package Firewall add-on")
	}
	return out, nil
}

func showResult(cmd *cobra.Command, data map[string]any, render func(*display.Context, map[string]any) string) error {
	ctx := display.FromCommand(cmd)
	if ctx.IsJSON() {
		return ctx.Logger.ResultJSON(data)
	}
	ctx.Logger.Result(render(ctx, data))
	return nil
}

// show prints the set as it is now.
func (s *pfwSet) show(cmd *cobra.Command) error {
	data, err := s.call(cmd.Context(), http.MethodGet, "", nil, nil)
	if err != nil {
		return err
	}
	return showResult(cmd, data, renderPermissionSet)
}

// set changes settings. The value "inherit" gives one back to the organization. The settings are
// saved together, and after them the mode of each ecosystem.
func (s *pfwSet) set(ctx context.Context, req vdb.CliPackageFirewallPolicySetRequest) error {
	body := map[string]any{}
	for name, v := range req.Settings {
		column, ok := pfwSetColumns[name]
		if !ok {
			return fmt.Errorf("a permission set has no setting %q; it has %s and ecosystems.<ecosystem>", name,
				strings.Join(slices.Sorted(maps.Keys(pfwSetColumns)), ", "))
		}
		if v == "inherit" {
			v = nil
		}
		body[column] = v
	}
	if len(body) > 0 {
		if _, err := s.call(ctx, http.MethodPut, "/settings", nil, body); err != nil {
			return err
		}
	}
	for _, eco := range slices.Sorted(maps.Keys(req.Ecosystems)) {
		mode := req.Ecosystems[eco]
		if mode == "inherit" {
			mode = ""
		}
		if _, err := s.call(ctx, http.MethodPut, "/ecosystem-policy", nil, map[string]any{"ecosystem": eco, "enforcementMode": mode}); err != nil {
			return fmt.Errorf("ecosystems.%s: %w", eco, err)
		}
	}
	return nil
}

// pfwFlagSettings are the flags of 'config set package-firewall', as settings.
var pfwFlagSettings = map[string]string{
	"cvss-threshold": "thresholds.cvss", "epss-threshold": "thresholds.epss", "cess-threshold": "thresholds.cess",
	"block-malware": "block.malware", "block-eol": "block.eol", "block-kev": "block.kev",
	"block-weaponized-exploits": "block.weaponized", "block-active-exploits": "block.active", "block-poc-exploits": "block.poc",
	"block-bad-actors": "block.badActors", "cooldown-days": "cooldownDays", "version-lag": "versionLag",
}

// setPermissionSetFirewall is 'config set package-firewall' for a set.
func setPermissionSetFirewall(cmd *cobra.Command, args []string, s *pfwSet) error {
	args = normalizePackageFirewallBoolArgs(cmd, args)
	inherit, _ := cmd.Flags().GetStringSlice("inherit")
	settings := map[string]any{}
	for _, flag := range inherit {
		name, ok := pfwFlagSettings[strings.TrimPrefix(strings.TrimSpace(flag), "--")]
		switch {
		case !ok:
			return fmt.Errorf("--inherit %s: want one of %s", flag, strings.Join(slices.Sorted(maps.Keys(pfwFlagSettings)), ", "))
		case len(args) > 0:
			return fmt.Errorf("--inherit is for settings, not for a mirror")
		case changed(cmd, strings.TrimPrefix(strings.TrimSpace(flag), "--")):
			return fmt.Errorf("--%s is set and inherited at once", strings.TrimSpace(flag))
		}
		settings[name] = "inherit"
	}
	// Flags are checked as for the organization. --inherit alone names no value to check.
	if len(settings) == 0 || firstChanged(cmd, slices.Sorted(maps.Keys(pfwFlagSettings))) != "" {
		built, err := buildPackageFirewallRequest(cmd, args)
		if err != nil {
			return err
		}
		if built.Kind == packageFirewallMirrorRequest {
			if err := s.putMirror(cmd.Context(), built.Mirror); err != nil {
				return err
			}
			return s.show(cmd)
		}
		for flag, name := range pfwFlagSettings {
			if f := cmd.Flags().Lookup(flag); f != nil && f.Changed {
				req, err := parsePfwSettings([]string{name + "=" + f.Value.String()})
				if err != nil {
					return err
				}
				settings[name] = req.Settings[name]
			}
		}
	}
	if err := s.set(cmd.Context(), vdb.CliPackageFirewallPolicySetRequest{Settings: settings}); err != nil {
		return err
	}
	return s.show(cmd)
}

// mirrorID is the id of a mirror, "" when the set has none with this address.
func (s *pfwSet) mirrorID(ctx context.Context, ecosystem, address string) (string, error) {
	data, err := s.call(ctx, http.MethodGet, "", nil, nil)
	if err != nil {
		return "", err
	}
	for _, m := range pfwObjects(data["mirrors"]) {
		if m["ecosystem"] == ecosystem && strings.TrimRight(pfwString(m, "url"), "/") == strings.TrimRight(address, "/") {
			return pfwString(m, "id"), nil
		}
	}
	return "", nil
}

func (s *pfwSet) putMirror(ctx context.Context, req vdb.CliPackageFirewallMirrorRequest) error {
	id, err := s.mirrorID(ctx, req.Ecosystem, req.URL)
	if err != nil {
		return err
	}
	body := map[string]any{"ecosystem": req.Ecosystem, "url": req.URL}
	if req.Priority != nil {
		body["priority"] = *req.Priority
	}
	if req.IsActive != nil {
		body["isActive"] = *req.IsActive
	}
	if id == "" {
		_, err = s.call(ctx, http.MethodPost, "/mirrors", nil, body)
	} else {
		_, err = s.call(ctx, http.MethodPut, "/mirrors/"+url.PathEscape(id), nil, body)
	}
	return err
}

func (s *pfwSet) removeMirror(ctx context.Context, args []string) error {
	id := args[0]
	if len(args) == 2 {
		var err error
		if id, err = s.mirrorID(ctx, args[0], args[1]); err != nil {
			return err
		}
		if id == "" {
			return fmt.Errorf("the permission set has no %s mirror %s", args[0], args[1])
		}
	}
	_, err := s.call(ctx, http.MethodDelete, "/mirrors/"+url.PathEscape(id), nil, nil)
	return err
}

// pfwPackageFields are a package as the site API takes it: a purl as it is, and
// ecosystem/name[@version] in its parts.
func pfwPackageFields(pkg string) (map[string]any, error) {
	if strings.HasPrefix(pkg, "pkg:") {
		return map[string]any{"purl": pkg}, nil
	}
	eco, name, ok := strings.Cut(pkg, "/")
	if !ok || eco == "" || name == "" {
		return nil, fmt.Errorf("%q: want a purl (pkg:npm/lodash@4.17.21) or ecosystem/name[@version]", pkg)
	}
	version := "*"
	// An @ that starts the name is the scope of an npm package.
	if i := strings.LastIndex(name, "@"); i > 0 {
		name, version = name[:i], name[i+1:]
	}
	if version == "" {
		return nil, fmt.Errorf("%q: the version after @ is empty", pkg)
	}
	return map[string]any{"ecosystem": eco, "packageName": name, "version": version}, nil
}

func (s *pfwSet) putEntry(cmd *cobra.Command, list, pkg string) error {
	for _, f := range []string{"when", "scope"} {
		if cmd.Flags().Changed(f) {
			return fmt.Errorf("--%s does not go with --permission-set; declare a PackageList with permissionSet and run 'vulnesis config apply'", f)
		}
	}
	body, err := pfwPackageFields(pkg)
	if err != nil {
		return err
	}
	body["listType"] = list
	if reason, _ := cmd.Flags().GetString("reason"); reason != "" {
		body["reason"] = reason
	}
	data, err := s.call(cmd.Context(), http.MethodPost, "/list", nil, body)
	if err != nil {
		return err
	}
	return showResult(cmd, data, func(ctx *display.Context, _ map[string]any) string {
		return display.CheckMark(ctx.Term) + " " + pkg + " is on the " + list + " list of the permission set"
	})
}

func (s *pfwSet) removeEntry(cmd *cobra.Command, list, pkg string) error {
	if list != "allow" && list != "deny" {
		return fmt.Errorf("%q: want allow or deny", list)
	}
	want, err := pfwPackageFields(pkg)
	if err != nil {
		return err
	}
	q := url.Values{"listType": {list}}
	if purl, ok := want["purl"].(string); ok {
		q.Set("purl", purl)
	} else {
		q.Set("ecosystem", want["ecosystem"].(string))
		q.Set("q", want["packageName"].(string))
		q.Set("perPage", "200")
	}
	data, err := s.call(cmd.Context(), http.MethodGet, "/list", q, nil)
	if err != nil {
		return err
	}
	for _, e := range pfwObjects(data["entries"]) {
		if _, byURL := want["purl"]; !byURL && (e["packageName"] != want["packageName"] || e["version"] != want["version"]) {
			continue
		}
		data, err := s.call(cmd.Context(), http.MethodDelete, "/list/"+url.PathEscape(pfwString(e, "id")), nil, nil)
		if err != nil {
			return err
		}
		return showResult(cmd, data, func(ctx *display.Context, _ map[string]any) string {
			return display.CheckMark(ctx.Term) + " " + pkg + " is off the " + list + " list of the permission set"
		})
	}
	return fmt.Errorf("%s is not on the %s list of the permission set (its organization's list is another one)", pkg, list)
}

func (s *pfwSet) showList(cmd *cobra.Command, args []string) error {
	lists := args
	if len(lists) == 0 {
		lists = []string{"allow", "deny"}
	}
	limit, _ := cmd.Flags().GetInt("limit")
	if limit <= 0 {
		limit = 100
	}
	offset, _ := cmd.Flags().GetInt("offset")
	if offset != 0 {
		return fmt.Errorf("--offset does not go with --permission-set; narrow the list with --ecosystem or --package")
	}
	entries, total := []any{}, 0
	for _, list := range lists {
		q := url.Values{"listType": {list}, "perPage": {strconv.Itoa(min(limit, 200))}}
		for flag, key := range map[string]string{"ecosystem": "ecosystem", "package": "q"} {
			if v, _ := cmd.Flags().GetString(flag); v != "" {
				q.Set(key, v)
			}
		}
		for page := 1; len(entries) < limit; page++ {
			q.Set("page", strconv.Itoa(page))
			data, err := s.call(cmd.Context(), http.MethodGet, "/list", q, nil)
			if err != nil {
				return err
			}
			p, _ := data["pagination"].(map[string]any)
			if page == 1 {
				total += pfwIntValue(p, "totalRows")
			}
			got := pfwObjects(data["entries"])
			for _, e := range got {
				entries = append(entries, e)
			}
			if len(got) == 0 || page >= pfwIntValue(p, "totalPages") {
				break
			}
		}
	}
	entries = entries[:min(len(entries), limit)]
	return showResult(cmd, map[string]any{"entries": entries, "total": total}, renderPermissionSetList)
}

func renderPermissionSetList(ctx *display.Context, data map[string]any) string {
	entries, _ := data["entries"].([]any)
	if len(entries) == 0 {
		return "The permission set has no entries of its own here. Those of the organization count for it too."
	}
	rows := make([][]string, 0, len(entries))
	for _, e := range entries {
		m, _ := e.(map[string]any)
		rows = append(rows, []string{pfwText(m, "listType"), pfwPackage(m, "packageName"), pfwBool(m, "isActive"), pfwText(m, "reason")})
	}
	out := display.Table(ctx.Term, []display.Column{{Header: "List"}, {Header: "Package"}, {Header: "Active"}, {Header: "Reason"}}, rows)
	if total, _ := data["total"].(int); total > len(entries) {
		out += fmt.Sprintf("\n%d of %d shown. Show more with --limit.", len(entries), total)
	}
	return strings.TrimRight(out, "\n")
}

// renderPermissionSet shows each setting with where it comes from.
func renderPermissionSet(ctx *display.Context, data map[string]any) string {
	t := ctx.Term
	source := func(m map[string]any) string {
		if m["source"] == "set" {
			return "this set"
		}
		return "organization"
	}
	settings, _ := data["settings"].(map[string]any)
	rows := [][]string{}
	for _, name := range append([]string{"mode"}, slices.DeleteFunc(slices.Sorted(maps.Keys(pfwSetColumns)), func(n string) bool { return n == "mode" })...) {
		if m, ok := settings[pfwSetColumns[name]].(map[string]any); ok {
			rows = append(rows, []string{name, fix.Printable(fmt.Sprint(m["value"])), source(m)})
		}
	}
	for _, p := range pfwObjects(data["ecosystemPolicies"]) {
		rows = append(rows, []string{"ecosystems." + pfwText(p, "ecosystem"), pfwText(p, "enforcementMode"), "this set"})
	}
	var b strings.Builder
	b.WriteString(display.Subheader(t, "Permission set "+pfwText(data, "name")) + "\n")
	b.WriteString(display.Table(t, []display.Column{{Header: "Setting"}, {Header: "Value"}, {Header: "From"}}, rows))
	b.WriteString("\n" + display.Subheader(t, "Members") + "\n")
	rows = rows[:0:0]
	for _, m := range pfwObjects(data["members"]) {
		role := map[string]string{"service_account": "service account"}[pfwString(m, "kind")]
		if on, _ := m["isSupport"].(bool); on {
			role = "support person"
		}
		rows = append(rows, []string{pfwText(m, "name"), role})
	}
	if len(rows) == 0 {
		b.WriteString("  Nobody is in the set.\n")
	} else {
		b.WriteString(display.Table(t, []display.Column{{Header: "Login"}, {Header: ""}}, rows))
	}
	b.WriteString("\n" + display.Subheader(t, "Mirrors") + "\n")
	rows = rows[:0:0]
	for _, m := range pfwObjects(data["mirrors"]) {
		rows = append(rows, []string{pfwText(m, "ecosystem"), pfwInt(m, "priority"), pfwBool(m, "isActive"), pfwText(m, "url")})
	}
	if len(rows) == 0 {
		b.WriteString("  The set has none of its own, so it uses the organization's.\n")
	} else {
		b.WriteString(display.Table(t, []display.Column{{Header: "Ecosystem"}, {Header: "Priority", Align: display.AlignRight}, {Header: "Active"}, {Header: "URL"}}, rows))
	}
	return strings.TrimRight(b.String(), "\n")
}

func newConfigGetPermissionSetsCommand() *cobra.Command {
	c := &cobra.Command{
		Use:   "permission-sets",
		Short: "List the permission sets of the Package Firewall, with their UUIDs",
		Long: `List the permission sets: groups of people and service accounts with Package
Firewall settings and lists of their own. Use a UUID with --permission-set.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if err := pfwOutput(cmd); err != nil {
				return err
			}
			c, err := permissionSetClient(cmd)
			if err != nil {
				return err
			}
			data, err := siteJSON(cmd.Context(), c, http.MethodGet, "/package-firewall/permission-sets", nil, nil)
			if err != nil {
				return err
			}
			return showResult(cmd, data, renderPermissionSets)
		},
	}
	pfwOutputFlag(c)
	return c
}

func pfwOutputFlag(c *cobra.Command) {
	c.Flags().StringP("output", "o", "pretty", "Output format (pretty, json)")
	_ = c.RegisterFlagCompletionFunc("output", cobra.FixedCompletions([]string{"pretty", "json"}, cobra.ShellCompDirectiveNoFileComp))
}

func renderPermissionSets(ctx *display.Context, data map[string]any) string {
	sets := pfwObjects(data["sets"])
	if len(sets) == 0 {
		return "There are no permission sets: everybody gets the organization's Package Firewall settings."
	}
	rows := make([][]string, len(sets))
	for i, s := range sets {
		name := pfwText(s, "name")
		if mine, _ := s["isMember"].(bool); mine {
			name += " (yours)"
		}
		rows[i] = []string{name, pfwText(s, "id"), pfwInt(s, "members"), pfwText(s, "supportName")}
	}
	return strings.TrimRight(display.Table(ctx.Term, []display.Column{{Header: "Name"}, {Header: "UUID", Width: 36}, {Header: "Members", Align: display.AlignRight}, {Header: "Support person"}}, rows), "\n")
}

func newPackageFirewallRequestCommand() *cobra.Command {
	c := &cobra.Command{
		Use:   "request PACKAGE",
		Short: "Ask for a package that the firewall blocks",
		Long: `Ask the support person of your permission set to allow a package. The credential
you use has to be in a permission set; its owner, admin or developer can answer
too. An approval allows the version you name.

A package is a purl (pkg:npm/lodash@4.17.21) or ecosystem/name[@version].`,
		Example: `  vulnesis package-firewall request pkg:npm/left-pad@1.3.0 --reason "The web shop's build needs it"`,
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := pfwOutput(cmd); err != nil {
				return err
			}
			body, err := pfwPackageFields(args[0])
			if err != nil {
				return err
			}
			if reason, _ := cmd.Flags().GetString("reason"); reason != "" {
				body["reason"] = reason
			}
			c, err := permissionSetClient(cmd)
			if err != nil {
				return err
			}
			data, err := siteJSON(cmd.Context(), c, http.MethodPost, "/package-firewall/allow-requests", nil, body)
			if err != nil {
				return err
			}
			return showResult(cmd, data, func(ctx *display.Context, data map[string]any) string {
				req, _ := data["request"].(map[string]any)
				who := "an owner, admin or developer of your organization"
				if s := pfwString(data, "supportName"); s != "" {
					who = fix.Printable(s)
				}
				return fmt.Sprintf("%s %s is requested for %s. %s can allow it.", display.CheckMark(ctx.Term), pfwPackage(req, "packageName"), pfwText(req, "setName"), who)
			})
		},
	}
	c.Flags().String("reason", "", "Why you need it, for the person who answers")
	pfwOutputFlag(c)
	return c
}

func init() {
	packageFirewallCmd.AddCommand(newPackageFirewallRequestCommand())
	configGetCmd.AddCommand(newConfigGetPermissionSetsCommand())
}
