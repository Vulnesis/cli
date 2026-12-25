package cmd

import (
	"fmt"
	"os"
	"strings"

	"github.com/vulnesis/cli/internal/display"
	"github.com/vulnesis/cli/pkg/auth"
	"github.com/vulnesis/cli/pkg/vdb"
)

// authStatusView is everything `auth status` prints, gathered before anything
// is rendered.
type authStatusView struct {
	creds     *auth.Credentials
	source    string
	plan      string
	apiBase   string
	apiSource string
	sources   []auth.SourceStatus
	groups    EcoGroups
	groupsErr error
	addons    addonStatus
	home      string
}

func renderAuthStatus(t *display.Terminal, v authStatusView) string {
	var b strings.Builder
	b.WriteString("\n")
	const keys = 12
	if v.creds != nil {
		b.WriteString(display.Headline(t, display.CheckMark(t), "Signed in", planLabel(v.plan)+" plan") + "\n")
		secretLabel, secret := "Secret", v.creds.Secret
		switch v.creds.Method {
		case auth.Token:
			secretLabel, secret = "Bearer token", v.creds.Token
		case auth.DirectAPIKey:
			secretLabel, secret = "ApiKey", v.creds.APIKey
		}
		b.WriteString(display.Field(t, "Organization", v.creds.OrgID, keys) + "\n")
		b.WriteString(display.Field(t, "Method", string(v.creds.Method), keys) + "\n")
		b.WriteString(display.Field(t, "Source", authSourceLabel(v.source), keys) + "\n")
		b.WriteString(display.Field(t, secretLabel, maskSecret(secret), keys) + "\n")
	} else {
		b.WriteString(display.Headline(t, display.WarningMark(t), "Community, not signed in", "VDB lookups only") + "\n")
	}
	b.WriteString(display.Field(t, "API", display.Link(t, vdb.MaskLogin(v.apiBase))+" "+display.Muted(t, "("+v.apiSource+")"), keys) + "\n\n")

	set := 0
	for _, s := range v.sources {
		if s.State == "set" {
			set++
		}
	}
	b.WriteString(display.SectionHead(t, "Credential sources", fmt.Sprintf("%d of %d set", set, len(v.sources))) + "\n\n")
	for _, s := range v.sources {
		b.WriteString(authSourceRow(t, s, v.home) + "\n")
	}

	total := len(v.groups.Configured) + len(v.groups.Available)
	b.WriteString("\n" + display.SectionHead(t, "Package firewall",
		fmt.Sprintf("%d of %s configured", len(v.groups.Configured), pluralise("ecosystem", total))) + "\n\n")
	if v.groupsErr != nil {
		b.WriteString("    " + display.WarningMark(t) + " " + display.Muted(t, v.groupsErr.Error()) + "\n")
	}
	b.WriteString(firewallEcosystems(t, v))

	var next []display.CommandRow
	if v.creds == nil {
		next = append(next, display.CommandRow{Command: "vulnesis auth login", Why: "sign in for your own quota and snapshots"})
	} else {
		next = append(next, display.CommandRow{Command: "vulnesis auth verify", Why: "check the credential with the server"})
		if len(v.groups.Available) > 0 {
			next = append(next, display.CommandRow{Command: "vulnesis package-firewall", Why: "configure an ecosystem"})
		}
	}
	b.WriteString("\n" + display.Next(t, next))
	return b.String()
}

func planLabel(plan string) string {
	plan = strings.ToLower(strings.TrimSpace(plan))
	if plan == "" {
		return "Unknown"
	}
	return strings.ToUpper(plan[:1]) + plan[1:]
}

// authSourceRow is one credential source. A source that is not set is normal,
// so it is muted rather than marked as a failure.
func authSourceRow(t *display.Terminal, s auth.SourceStatus, home string) string {
	kind, name, _ := strings.Cut(s.Label, " ")
	if home != "" {
		name = strings.ReplaceAll(name, home+string(os.PathSeparator), "~"+string(os.PathSeparator))
	}
	mark, state := display.UnsetMark(t), display.Muted(t, s.State)
	switch {
	case s.Active:
		mark, state = display.CheckMark(t), display.Success(t, "active")
	case s.State == "set", s.State == "verified", s.State == "available":
		mark, state = display.CheckMark(t), display.Success(t, s.State)
	case s.State == "unusable":
		mark, state = display.WarningMark(t), display.Bold(t, s.State)
	}
	label := display.PadRight(kind, 7) + "  " + name
	if s.State == "not set" {
		label = display.Muted(t, label)
	}
	row := display.Ends(t, "    "+display.MarkCell(t, mark)+" "+label, state)
	if s.Detail != "" {
		row += "\n               " + display.Muted(t, s.Detail)
	}
	return row
}

func firewallEcosystems(t *display.Terminal, v authStatusView) string {
	var b strings.Builder
	for _, eco := range v.groups.Configured {
		badge := "add-on"
		if eco.Ecosystem.Free {
			badge = "free"
		}
		b.WriteString(display.Ends(t, "    "+display.CheckMark(t)+" "+display.PadRight(eco.Ecosystem.DisplayName, 16)+"  "+
			display.Teal(t, eco.Path), display.Muted(t, badge)) + "\n")
	}
	var free, paid []string
	hint := ""
	for _, eco := range v.groups.Available {
		if eco.Ecosystem.Free {
			free = append(free, eco.Ecosystem.DisplayName)
			continue
		}
		paid = append(paid, eco.Ecosystem.DisplayName)
		if h := addonRequires(eco.Ecosystem, v.plan, v.addons); h != "" {
			hint = h
		}
	}
	list := func(label string, items []string) {
		if len(items) == 0 {
			return
		}
		flow := display.Flow(t, items, strings.Repeat(" ", 14))
		b.WriteString("    " + display.Muted(t, display.PadRight(label, 10)) + strings.TrimLeft(flow, " ") + "\n")
	}
	list("Free", free)
	list("Add-on", paid)
	if hint != "" {
		b.WriteString("              " + display.Muted(t, hint) + "\n")
	}
	return b.String()
}
