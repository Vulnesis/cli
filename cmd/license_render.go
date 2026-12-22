package cmd

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/charmbracelet/lipgloss"
	"github.com/vulnesis/cli/internal/display"
	"github.com/vulnesis/cli/internal/license"
	"github.com/vulnesis/cli/internal/memory"
	"github.com/vulnesis/cli/internal/tui"
)

// licenseCategories is the order the categories are listed in: the ones that
// ask nothing of you first, the ones that do after.
var licenseCategories = []license.Category{
	license.CategoryPermissive,
	license.CategoryPublicDomain,
	license.CategoryWeakCopyleft,
	license.CategoryStrongCopyleft,
	license.CategoryProprietary,
	license.CategoryUnknown,
}

// licenseRuleLabels names each rule as a heading for the findings it raised.
var licenseRuleLabels = map[string]string{
	"unknown-license":        "Unknown licence",
	"lookup-incomplete":      "Lookup incomplete",
	"non-standard-license":   "Non-standard licence",
	"deprecated-license":     "Deprecated licence",
	"not-osi-approved":       "Not OSI approved",
	"copyleft-in-production": "In production",
	"not-in-allowlist":       "Not on the allow list",
	"license-conflict":       "Licence conflict",
}

// licenseListed is how many packages a group that needs action names before
// it falls back to a count.
const licenseListed = 10

// printPrettyLicenseSummary prints the licence result for a person.
func printPrettyLicenseSummary(result *license.AnalysisResult, sbomPath, vulnetixDir string, resultsOnly ...bool) {
	compact := len(resultsOnly) > 0 && resultsOnly[0]
	// In results-only mode, suppress all output when there are no issues.
	if compact && len(result.Findings) == 0 && len(result.Conflicts) == 0 {
		return
	}
	t := display.NewTerminal()
	fmt.Fprint(os.Stdout, renderLicenseSummary(t, result, compact, verboseLevel > 0))
	fmt.Fprintln(os.Stdout, display.Wrote(t, sbomPath, ""))
	if !disableMemory {
		fmt.Fprintln(os.Stdout, display.Wrote(t, filepath.Join(vulnetixDir, memory.FileName), ""))
	}
	fmt.Fprintln(os.Stdout)
}

func renderLicenseSummary(t *display.Terminal, result *license.AnalysisResult, compact, full bool) string {
	var b strings.Builder
	s := result.Summary

	b.WriteString("\n" + licenseHeadline(t, result) + "\n")
	// An expired exception is why a finding came back. Saying so is the whole
	// reason the expiry was worth writing down.
	if s.ExpiredExceptions > 0 {
		fmt.Fprintf(&b, "  %s %s expired and no longer apply\n", display.WarningMark(t),
			pluralise("licence exception", s.ExpiredExceptions))
	}
	b.WriteString("\n")

	if cats := licenseCategoryBars(t, s); cats != "" {
		b.WriteString(display.SectionHead(t, "Categories", "") + "\n\n" + cats + "\n")
	}
	if badges := licenseStatusBadges(t, s); badges != "" {
		b.WriteString(display.SectionHead(t, "Checks", "") + "\n\n" + badges + "\n")
	}
	if full && !compact && len(result.Packages) > 0 {
		b.WriteString(display.SectionHead(t, "Packages", fmt.Sprint(len(result.Packages))) + "\n\n")
		b.WriteString(licensePackageTable(t, result.Packages) + "\n")
	}
	if len(result.Conflicts) > 0 {
		b.WriteString(display.SectionHead(t, "Conflicts", fmt.Sprint(len(result.Conflicts))) + "\n\n")
		b.WriteString(licenseConflictRows(t, result.Conflicts) + "\n")
	}
	if len(result.Findings) > 0 {
		b.WriteString(display.SectionHead(t, "Findings", fmt.Sprint(len(result.Findings))) + "\n\n")
		if full {
			b.WriteString(licenseFindingTable(t, result.Findings) + "\n")
		} else {
			b.WriteString(licenseFindingGroups(t, result.Findings) + "\n")
		}
	}

	var next []display.CommandRow
	if !full {
		next = append(next, display.CommandRow{Command: "vulnesis license -v", Why: "every package with its licence and source"})
	}
	if s.ExpiredExceptions > 0 {
		next = append(next, display.CommandRow{Command: "vulnesis license exceptions check", Why: "see which exceptions expired"})
	}
	if len(result.Findings) > 0 {
		next = append(next, display.CommandRow{Command: "vulnesis license policy init", Why: "write a policy to allow or deny licences"})
	}
	if len(next) > 0 {
		b.WriteString(display.Next(t, next) + "\n")
	}
	return b.String()
}

func licenseHeadline(t *display.Terminal, result *license.AnalysisResult) string {
	s := result.Summary
	mark := display.CheckMark(t)
	text := "No licence findings in " + pluralise("package", s.TotalPackages)
	if n := len(result.Findings); n > 0 {
		mark = display.WarningMark(t)
		text = fmt.Sprintf("%s in %s", pluralise("finding", n), pluralise("package", s.TotalPackages))
		for _, f := range result.Findings {
			if !f.Exempted && severityOrd(f.Severity) <= 1 {
				mark = display.CrossMark(t)
				break
			}
		}
	}
	line := display.Headline(t, mark, text, pluralise("conflict", s.ConflictCount))
	detail := pluralise("distinct licence", len(s.LicenseCounts))
	// The exempted count belongs beside the finding count. Without it, a number
	// that fell because somebody wrote an exception is indistinguishable from
	// one that fell because the dependency was removed.
	if s.Exempted > 0 {
		detail += fmt.Sprintf(" · %d exempted", s.Exempted)
	}
	return line + "\n    " + display.Muted(t, detail)
}

func licenseCategoryBars(t *display.Terminal, s license.AnalysisSummary) string {
	most := 0
	for _, n := range s.CategoryCounts {
		most = max(most, n)
	}
	const barWidth = 26
	var b strings.Builder
	for _, cat := range licenseCategories {
		n := s.CategoryCounts[cat]
		if n <= 0 {
			continue
		}
		cells := max(1, n*barWidth/most)
		glyph, colour := licenseCategoryLook(cat)
		bar := strings.Repeat("#", cells)
		lead := ""
		if t.HasColor() {
			paint := lipgloss.NewStyle().Foreground(colour)
			bar = paint.Render(strings.Repeat("━", cells))
			lead = paint.Render(glyph) + " "
		}
		name := strings.ReplaceAll(string(cat), "-", " ")
		fmt.Fprintf(&b, "    %s%s %4d  %s\n", lead, display.PadRight(name, 15), n, bar)
	}
	return b.String()
}

func licenseCategoryLook(cat license.Category) (string, lipgloss.TerminalColor) {
	switch cat {
	case license.CategoryPermissive:
		return "●", tui.ColorSuccess
	case license.CategoryPublicDomain:
		return "●", tui.ColorAccent
	case license.CategoryWeakCopyleft:
		return "●", tui.ColorMedium
	case license.CategoryStrongCopyleft:
		return "▲", tui.ColorHigh
	case license.CategoryProprietary:
		return "◆", tui.ColorCritical
	default:
		return "○", tui.ColorMuted
	}
}

// licenseStatusBadges renders the OSI/FSF/deprecated/unresolved counts. The
// unresolved count is packages for which no source named a licence; the
// "unknown" category above also holds packages whose licence was found but
// could not be classified (an unrecognised id or expression), so the two
// numbers differ. Both used to be labelled "Unknown" (42 vs 41 in the UAT).
func licenseStatusBadges(t *display.Terminal, s license.AnalysisSummary) string {
	var b strings.Builder
	row := func(mark, label string, n int, note string) {
		if n <= 0 {
			return
		}
		fmt.Fprintf(&b, "    %s %s %4d", display.MarkCell(t, mark), display.PadRight(label, 19), n)
		if note != "" {
			b.WriteString("  " + display.Muted(t, note))
		}
		b.WriteString("\n")
	}
	row(display.CheckMark(t), "OSI approved", s.OsiApproved, "")
	row(display.CheckMark(t), "FSF libre", s.FsfLibre, "")
	row(display.WarningMark(t), "deprecated", s.Deprecated, "")
	// A licence nobody could look up (the GitHub quota ran out, say) is a gap
	// in this run, not a licence nobody names, so it is counted apart.
	row(display.CrossMark(t), "no licence found", s.Unknown-s.Unchecked, "")
	row(display.WarningMark(t), "licence not checked", s.Unchecked, "the lookup did not finish; run again")
	return b.String()
}

func sortedLicenseFindings(findings []license.Finding) []license.Finding {
	// Exempted last: they are recorded rather than actionable, and mixing them
	// through the list buries the ones a reviewer has to do something about.
	sorted := append([]license.Finding(nil), findings...)
	sort.SliceStable(sorted, func(i, j int) bool {
		if sorted[i].Exempted != sorted[j].Exempted {
			return !sorted[i].Exempted
		}
		return severityOrd(sorted[i].Severity) < severityOrd(sorted[j].Severity)
	})
	return sorted
}

// licenseFindingGroups folds findings that say the same thing about different
// packages into one row. Critical and high groups also name their packages,
// because those are the ones to act on.
func licenseFindingGroups(t *display.Terminal, findings []license.Finding) string {
	type group struct {
		key      string
		findings []license.Finding
	}
	var groups []*group
	byKey := map[string]*group{}
	for _, f := range sortedLicenseFindings(findings) {
		key := strings.Join([]string{strings.ToLower(f.Severity), f.Category, licenseFindingStatus(f)}, "|")
		if licenseRuleLabels[f.Category] == "" {
			key += "|" + f.Title
		}
		g := byKey[key]
		if g == nil {
			g = &group{key: key}
			byKey[key] = g
			groups = append(groups, g)
		}
		g.findings = append(g.findings, f)
	}

	var b strings.Builder
	for _, g := range groups {
		f := g.findings[0]
		label := licenseRuleLabels[f.Category]
		if label == "" {
			label = f.Title
		}
		if s := licenseFindingStatus(f); s != "open" {
			label += " (" + strings.ToLower(s) + ")"
		}
		left := "  " + display.Severity(t, f.Severity)
		left += strings.Repeat(" ", max(1, 14-lipgloss.Width(left))) + display.PadRight(label, 22)
		room := display.ContentWidth(t) - 2 - lipgloss.Width(left) - 2
		b.WriteString(strings.TrimRight(display.Ends(t, left, licenseGroupSummary(t, g.findings, room)), " ") + "\n")
		if len(g.findings) > 1 && severityOrd(f.Severity) <= 1 && !f.Exempted {
			for i, item := range g.findings {
				if i == licenseListed {
					fmt.Fprintf(&b, "              %s\n", display.Muted(t, fmt.Sprintf("+ %d more", len(g.findings)-i)))
					break
				}
				b.WriteString(display.Ends(t, "              "+licensePackageName(item.Package), display.Muted(t, item.Package.LicenseSpdxID)) + "\n")
			}
		}
		for _, item := range g.findings {
			b.WriteString(licenseFindingNotes(t, item))
		}
	}
	return b.String()
}

// licenseGroupSummary is the right-hand side of a group's row: the one package
// and its licence, or the count and as many names as fit.
func licenseGroupSummary(t *display.Terminal, findings []license.Finding, room int) string {
	if len(findings) == 1 {
		p := findings[0].Package
		name := licensePackageName(p)
		if display.Width(name) > room {
			// The end of a module path is the part that names it.
			r := []rune(name)
			name = "…" + string(r[len(r)-max(8, room-1):])
		}
		id := p.LicenseSpdxID
		if id == "" || strings.EqualFold(id, "UNKNOWN") || strings.EqualFold(id, "non-standard") ||
			display.Width(id)+2+display.Width(name) > room {
			return name
		}
		return display.Muted(t, id) + "  " + name
	}
	count := pluralise("package", len(findings))
	if severityOrd(findings[0].Severity) <= 1 && !findings[0].Exempted {
		return count
	}
	names := ""
	for i, f := range findings {
		next := f.Package.PackageName
		if names != "" {
			next = names + ", " + next
		}
		tail := ""
		if left := len(findings) - i - 1; left > 0 {
			tail = fmt.Sprintf(", + %d", left)
		}
		if display.Width(count)+2+display.Width(next)+display.Width(tail) > room {
			if names != "" {
				names += fmt.Sprintf(", + %d", len(findings)-i)
			}
			break
		}
		names = next
	}
	if names == "" {
		return count
	}
	return count + "  " + display.Muted(t, names)
}

func licensePackageName(p license.PackageLicense) string {
	if p.PackageVersion == "" {
		return p.PackageName
	}
	return p.PackageName + " " + p.PackageVersion
}

// licenseFindingNotes is what has to sit beside a finding. A suppressed
// violation whose approver and expiry are not visible is not an audit trail, it
// is a smaller number.
func licenseFindingNotes(t *display.Terminal, f license.Finding) string {
	if !f.Exempted && !f.ExemptionExpired {
		return ""
	}
	note := f.Package.PackageName + ": " + f.ExemptionLabel
	if f.ExemptionReason != "" {
		note += " · " + f.ExemptionReason
	}
	return "              " + display.Muted(t, note) + "\n"
}

func licenseConflictRows(t *display.Terminal, conflicts []license.LicenseConflict) string {
	var b strings.Builder
	for _, c := range conflicts {
		left := "  " + display.Severity(t, c.Severity)
		left += strings.Repeat(" ", max(1, 14-lipgloss.Width(left)))
		b.WriteString(left + display.Bold(t, c.License1) + " with " + display.Bold(t, c.License2) + "\n")
		b.WriteString("              " + c.Package1 + " with " + c.Package2 + "\n")
		if c.Description != "" {
			b.WriteString("              " + display.Muted(t, c.Description) + "\n")
		}
		b.WriteString(licensePaths(t, c.Package1, c.Package1Paths))
		b.WriteString(licensePaths(t, c.Package2, c.Package2Paths))
	}
	return b.String()
}

func licensePaths(t *display.Terminal, name string, paths [][]string) string {
	var b strings.Builder
	for _, chain := range paths {
		fmt.Fprintf(&b, "              %s\n", display.Muted(t, name+" via "+strings.Join(chain, " → ")))
	}
	return b.String()
}

// licenseFindingTable is the ungrouped list, with the ids an exception names.
func licenseFindingTable(t *display.Terminal, findings []license.Finding) string {
	sorted := sortedLicenseFindings(findings)
	cols := []display.Column{
		{Header: "Severity", MinWidth: 8, MaxWidth: 10, Color: func(s string) string { return display.SeverityText(t, s) }},
		{Header: "ID", MinWidth: 16, MaxWidth: 28},
		{Header: "Package", MinWidth: 14, MaxWidth: 36},
		{Header: "Title", MinWidth: 20, MaxWidth: 48},
		{Header: "Status", MinWidth: 10},
	}
	var rows [][]string
	for _, f := range sorted {
		rows = append(rows, []string{f.Severity, f.ID, f.Package.PackageName, f.Title, licenseFindingStatus(f)})
	}
	var b strings.Builder
	b.WriteString(display.Table(t, cols, rows) + "\n")
	for _, f := range sorted {
		b.WriteString(licenseFindingNotes(t, f))
		b.WriteString(licensePaths(t, f.Package.PackageName, f.IntroducedPaths))
	}
	return b.String()
}

func licensePackageTable(t *display.Terminal, packages []license.PackageLicense) string {
	cols := []display.Column{
		{Header: "File", MinWidth: 15, MaxWidth: 40, Color: func(s string) string {
			if strings.TrimSpace(s) == "" {
				return s
			}
			return display.Teal(t, s)
		}},
		{Header: "Package", MinWidth: 14, MaxWidth: 36},
		{Header: "Version", MinWidth: 8, MaxWidth: 16},
		{Header: "Ecosystem", MinWidth: 6, MaxWidth: 12},
		{Header: "License", MinWidth: 8, MaxWidth: 24},
		{Header: "Category", MinWidth: 10, MaxWidth: 18, Color: func(s string) string { return categoryColor(t, s) }},
		{Header: "Source", MinWidth: 6, MaxWidth: 14},
	}
	byFile := map[string][]license.PackageLicense{}
	var files []string
	for _, p := range packages {
		if _, seen := byFile[p.SourceFile]; !seen {
			files = append(files, p.SourceFile)
		}
		byFile[p.SourceFile] = append(byFile[p.SourceFile], p)
	}
	var rows [][]string
	for _, file := range files {
		pkgs := byFile[file]
		sort.Slice(pkgs, func(i, j int) bool { return pkgs[i].PackageName < pkgs[j].PackageName })
		for i, p := range pkgs {
			cell := ""
			if i == 0 {
				cell = file
			}
			cat := string(license.CategoryUnknown)
			if p.Record != nil {
				cat = string(p.Record.Category)
			}
			rows = append(rows, []string{display.ShortPath(cell), p.PackageName, p.PackageVersion, p.Ecosystem, p.LicenseSpdxID, cat, p.LicenseSource})
		}
	}
	return display.Table(t, cols, rows) + "\n"
}
