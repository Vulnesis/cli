package cmd

import (
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/vulnesis/cli/internal/display"
	"github.com/vulnesis/cli/internal/fix"
)

// pfwText is a value as one safe line: package names in the log come from whoever sent
// the request, so they must not reach the terminal as control characters.
func pfwText(m map[string]any, key string) string {
	if s := fix.Printable(pfwString(m, key)); s != "" {
		return s
	}
	return "-"
}

func pfwTime(m map[string]any, key string) string {
	ms, _ := m[key].(float64)
	if ms <= 0 {
		return "never"
	}
	return time.UnixMilli(int64(ms)).UTC().Format("2006-01-02 15:04:05")
}

func pfwPackage(m map[string]any, nameKey string) string {
	s := pfwString(m, "ecosystem") + "/" + pfwString(m, nameKey)
	if v := pfwString(m, "version"); v != "" && v != "*" {
		s += "@" + v
	}
	return fix.Printable(s)
}

func renderPfwPolicy(ctx *display.Context, data map[string]any) string {
	var fromFile []string
	if names, ok := data["fromFile"].([]any); ok {
		for _, n := range names {
			if s, ok := n.(string); ok {
				fromFile = append(fromFile, s)
			}
		}
	}
	from := func(name string) string {
		if slices.Contains(fromFile, name) {
			return "policy file"
		}
		return ""
	}
	settings, _ := data["settings"].(map[string]any)
	names := make([]string, 0, len(settings))
	for name := range settings {
		names = append(names, name)
	}
	// The mode first, then as grouped by their names.
	sort.Slice(names, func(i, j int) bool {
		if (names[i] == "mode") != (names[j] == "mode") {
			return names[i] == "mode"
		}
		return names[i] < names[j]
	})
	rows := make([][]string, 0, len(names))
	for _, name := range names {
		rows = append(rows, []string{name, fmt.Sprint(settings[name]), from(name)})
	}
	ecosystems, _ := data["ecosystems"].(map[string]any)
	ecos := make([]string, 0, len(ecosystems))
	for eco := range ecosystems {
		ecos = append(ecos, eco)
	}
	sort.Strings(ecos)
	for _, eco := range ecos {
		rows = append(rows, []string{"ecosystems." + eco, fmt.Sprint(ecosystems[eco]), from("ecosystems")})
	}

	t := ctx.Term
	var b strings.Builder
	b.WriteString(display.Subheader(t, "Package Firewall policy") + "\n")
	if exists, _ := data["exists"].(bool); !exists {
		b.WriteString("  Nothing is configured: these are the defaults.\n")
	}
	b.WriteString(display.Table(t, []display.Column{{Header: "Setting"}, {Header: "Value"}, {Header: "Set by"}}, rows))
	b.WriteString("\n" + display.Subheader(t, "Mirrors") + "\n")
	rows = rows[:0:0]
	for _, m := range pfwObjects(data["mirrors"]) {
		rows = append(rows, []string{pfwText(m, "ecosystem"), pfwInt(m, "priority"), pfwBool(m, "active"), pfwText(m, "url"), from("mirrors")})
	}
	if len(rows) == 0 {
		b.WriteString("  No mirrors configured.")
		return b.String()
	}
	b.WriteString(display.Table(t, []display.Column{{Header: "Ecosystem"}, {Header: "Priority", Align: display.AlignRight}, {Header: "Active"}, {Header: "URL"}, {Header: "Set by"}}, rows))
	return strings.TrimRight(b.String(), "\n")
}

func renderPfwEntries(ctx *display.Context, data map[string]any) string {
	entries := pfwObjects(data["entries"])
	if len(entries) == 0 {
		return "No entries."
	}
	rows := make([][]string, 0, len(entries))
	for _, e := range entries {
		applies := "always"
		if pfwString(e, "scope") == "bad_actor" {
			applies = "bad actor only"
		}
		if when := pfwString(e, "when"); when != "" {
			applies = "when " + fix.Printable(when)
		}
		if active, _ := e["active"].(bool); !active {
			applies = "off"
		}
		by := pfwText(e, "owner")
		if by == "-" {
			by = pfwText(e, "createdBy")
		}
		rows = append(rows, []string{pfwText(e, "list"), pfwPackage(e, "packageName"), applies, by, pfwTime(e, "lastUsedAt"), pfwText(e, "reason")})
	}
	out := strings.TrimRight(display.Table(ctx.Term, []display.Column{{Header: "List"}, {Header: "Package"}, {Header: "Applies"}, {Header: "Added by"}, {Header: "Last used"}, {Header: "Reason"}}, rows), "\n")
	if total := pfwIntValue(data, "total"); len(entries) < total {
		out += fmt.Sprintf("\n%d of %d entries; --limit and --offset show the others", len(entries), total)
	}
	return out
}

func renderPfwPut(ctx *display.Context, data map[string]any) string {
	e, _ := data["entry"].(map[string]any)
	out := display.CheckMark(ctx.Term) + " " + pfwPackage(e, "packageName") + " is on the " + pfwString(e, "list") + " list"
	if other, _ := data["otherList"].(map[string]any); other != nil {
		out += "\nIt is on the " + pfwString(other, "list") + " list too, and the deny list wins."
	}
	return out
}

func renderPfwDecisions(ctx *display.Context, data map[string]any) string {
	decisions := pfwObjects(data["decisions"])
	if len(decisions) == 0 {
		return "No decisions."
	}
	rows := make([][]string, 0, len(decisions))
	for _, d := range decisions {
		why := pfwText(d, "reason")
		if why == "-" {
			why = pfwText(d, "reasonCode")
		}
		rows = append(rows, []string{pfwTime(d, "at"), pfwText(d, "action"), pfwPackage(d, "package"), pfwText(d, "repository"), why})
	}
	return strings.TrimRight(display.Table(ctx.Term, []display.Column{{Header: "Time (UTC)"}, {Header: "Action"}, {Header: "Package"}, {Header: "Repository"}, {Header: "Reason"}}, rows), "\n")
}

func renderPfwStats(ctx *display.Context, data map[string]any) string {
	var b strings.Builder
	b.WriteString("Since " + pfwTime(data, "since") + " UTC\n")
	for _, part := range []struct{ key, title, header string }{
		{"actions", "Decisions", "Action"}, {"ecosystems", "By ecosystem", "Ecosystem"},
		{"reasons", "Why blocked or warned", "Reason"}, {"blocked", "Blocked most", "Package"},
	} {
		counts := pfwObjects(data[part.key])
		if len(counts) == 0 {
			if part.key == "actions" {
				b.WriteString("No decisions.\n")
			}
			continue
		}
		rows := make([][]string, 0, len(counts))
		for _, c := range counts {
			rows = append(rows, []string{pfwText(c, "name"), pfwInt(c, "count")})
		}
		b.WriteString("\n" + display.Subheader(ctx.Term, part.title) + "\n")
		b.WriteString(strings.TrimRight(display.Table(ctx.Term, []display.Column{{Header: part.header}, {Header: "Count", Align: display.AlignRight}}, rows), "\n") + "\n")
	}
	return strings.TrimRight(b.String(), "\n")
}
