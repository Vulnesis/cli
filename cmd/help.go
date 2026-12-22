package cmd

import (
	"fmt"
	"io"
	"regexp"
	"strings"

	"github.com/spf13/cobra"
	"github.com/vulnesis/cli/internal/display"
	"github.com/vulnesis/cli/pkg/brand"
)

// helpAll makes `vulnesis help --all` print every command and global flag.
var helpAll bool

type helpRow struct{ name, what string }

// helpSections is the root help: what most people come for, in the order they
// need it. The full list is one flag away (help --all).
var helpSections = []struct {
	title string
	rows  []helpRow
}{
	{"Start", []helpRow{
		{"auth login", "Sign in, or skip it to scan in community mode"},
		{"scan", "Scan the current directory"},
	}},
	{"Scan", []helpRow{
		{"sca", "Vulnerable dependencies"},
		{"sast", "Code flaws"},
		{"secrets", "Committed credentials"},
		{"iac", "Infrastructure as code"},
		{"containers", "Container files"},
		{"license", "Licence conflicts and policy"},
		{"malscan", "Malware in installed dependencies"},
		{"fix", "Apply validated dependency fixes, then rescan"},
		{"report", "Render the stored results without rescanning"},
		{"ignore", "Manage suppression rules"},
		{"cdx · bom · vex", "Write, read and apply SBOM and VEX documents"},
	}},
	{"Look up", []helpRow{
		{"vdb", "Query the vulnerability database"},
		{"triage", "Triage GitHub alerts or VDB findings"},
	}},
	{"Platform", []helpRow{
		{"upload", "Publish a scanner report to Resolve"},
		{"gha", "Publish reports from GitHub Actions"},
		{"package-firewall", "Configure the Package Firewall"},
		{"ai-firewall", "Wire AI clients to the AI Firewall"},
		{"agent", "Wire AI coding agents to Vulnesis"},
		{"config", "Manage configuration"},
	}},
}

// helpFlags are the global flags worth knowing on day one.
var helpFlags = []helpRow{
	{"-v, --verbose", "More detail; -vv adds the raw evidence"},
	{"--silent", "Print only the final result"},
	{"--no-banner", "Skip the startup banner"},
	{"--no-progress", "Skip the progress line"},
}

// installHelp puts the short root help and the coloured headings in place.
func installHelp() {
	rootCmd.SetHelpCommand(newHelpCommand())
	rootCmd.SetHelpFunc(func(c *cobra.Command, _ []string) {
		t := display.NewTerminal()
		if c == rootCmd && !helpAll {
			fmt.Fprint(c.OutOrStdout(), rootHelp(t))
			return
		}
		fullHelp(c.OutOrStdout(), t, c)
	})
}

func newHelpCommand() *cobra.Command {
	c := &cobra.Command{
		Use:   "help [command]",
		Short: "Help about any command",
		Long:  "Show how a command is used. With --all, list every command and global flag.",
		// Help must work anywhere: no banner, no health check, no telemetry.
		PersistentPreRun:  func(*cobra.Command, []string) {},
		PersistentPostRun: func(*cobra.Command, []string) {},
		ValidArgsFunction: func(_ *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
			at, _, err := rootCmd.Find(args)
			if err != nil || at == nil {
				return nil, cobra.ShellCompDirectiveNoFileComp
			}
			var names []string
			for _, s := range at.Commands() {
				if s.IsAvailableCommand() && strings.HasPrefix(s.Name(), toComplete) {
					names = append(names, s.Name()+"\t"+s.Short)
				}
			}
			return names, cobra.ShellCompDirectiveNoFileComp
		},
		RunE: func(_ *cobra.Command, args []string) error {
			target, rest, err := rootCmd.Find(args)
			if err != nil || target == nil || (target == rootCmd && len(rest) > 0) {
				return fmt.Errorf("unknown help topic %q", strings.Join(args, " "))
			}
			target.InitDefaultHelpFlag()
			target.InitDefaultVersionFlag()
			return target.Help()
		},
	}
	c.Flags().BoolVar(&helpAll, "all", false, "List every command and global flag")
	return c
}

func rootHelp(t *display.Terminal) string {
	var b strings.Builder
	b.WriteString("\n  Vulnesis scans a repository for vulnerable dependencies, code flaws,\n" +
		"  secrets, IaC and container misconfigurations, licences and malware.\n" +
		"  It tells you which findings affect the version you run, and what to change.\n")
	section := func(title string, rows []helpRow) {
		b.WriteString("\n" + display.SectionHead(t, title, "") + "\n\n")
		for _, r := range rows {
			b.WriteString("    " + display.Bold(t, display.PadRight(r.name, 16)) + "  " + r.what + "\n")
		}
	}
	for _, s := range helpSections {
		section(s.title, s.rows)
	}
	section("Flags", helpFlags)
	b.WriteString("\n  " + display.Muted(t, "One command:") + "    vulnesis help scan\n")
	b.WriteString("  " + display.Muted(t, "Every command:") + "  vulnesis help --all\n")
	b.WriteString("  " + display.Muted(t, "Docs:") + "           " + display.Link(t, brand.URL("https://docs.vulnetix.com/cli/")) + "\n\n")
	return b.String()
}

// helpHeading matches the headings in cobra's usage text and in the command
// groups: a line of its own that ends in a colon.
var helpHeading = regexp.MustCompile(`(?m)^[A-Z][A-Za-z ]*:$`)

// fullHelp is cobra's own help text, with its headings in the brand colour.
func fullHelp(w io.Writer, t *display.Terminal, c *cobra.Command) {
	text := c.Long
	if text == "" {
		text = c.Short
	}
	if text = strings.TrimRight(text, " \n"); text != "" {
		text += "\n\n"
	}
	if c.Runnable() || c.HasSubCommands() {
		text += c.UsageString()
	}
	if t.HasColor() {
		text = helpHeading.ReplaceAllStringFunc(text, func(h string) string { return display.Subheader(t, h) })
	}
	fmt.Fprint(w, text)
}
