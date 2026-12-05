package cmd

import (
	"fmt"
	"strings"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

// Cobra rejects an unknown subcommand only at the root. Below it, a parent
// with no Run of its own prints its help and exits 0 on "vulnesis gha
// publsh", and a parent with a Run gets the word as an argument: "vulnesis
// auth statuss" started the browser login. checkUnknownSubcommand closes both
// for every parent at once, before cobra runs anything.
//
// A parent that declares Args (triage [vuln-id...], vdb scorecard <vuln-id>,
// jail, completion) owns its positional arguments and is left alone; so is
// the root, which cobra already checks.
func checkUnknownSubcommand(root *cobra.Command, args []string) error {
	c, rest, err := root.Find(args)
	if err != nil || c == nil || c == root || !c.HasSubCommands() || c.Args != nil {
		return nil
	}
	word, ok := firstPositional(c, rest)
	if !ok || word == "help" {
		return nil
	}
	return unknownSubcommandError(c, word)
}

// rejectUnknownSubcommand is cobra.PositionalArgs for a runnable parent that
// takes no arguments of its own, so the check holds when a test drives the
// command with SetArgs rather than through Execute.
func rejectUnknownSubcommand(cmd *cobra.Command, args []string) error {
	if len(args) == 0 {
		return nil
	}
	return unknownSubcommandError(cmd, args[0])
}

func unknownSubcommandError(c *cobra.Command, word string) error {
	var b strings.Builder
	fmt.Fprintf(&b, "unknown command %q for %q", word, c.CommandPath())
	if c.SuggestionsMinimumDistance <= 0 {
		c.SuggestionsMinimumDistance = 2 // cobra's default, set only in its own Find
	}
	if s := c.SuggestionsFor(word); len(s) > 0 {
		b.WriteString("\n\nDid you mean this?\n")
		for _, name := range s {
			fmt.Fprintf(&b, "\t%s\n", name)
		}
	}
	fmt.Fprintf(&b, "\nRun '%s --help' for usage.", c.CommandPath())
	return fmt.Errorf("%s", b.String())
}

// firstPositional returns the first argument that is neither a flag nor a
// flag's value, the way cobra's own stripFlags reads them.
func firstPositional(c *cobra.Command, args []string) (string, bool) {
	flags := pflag.NewFlagSet(c.Name(), pflag.ContinueOnError)
	flags.AddFlagSet(c.Flags())
	flags.AddFlagSet(c.InheritedFlags())
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--":
			if i+1 < len(args) {
				return args[i+1], true
			}
			return "", false
		case strings.HasPrefix(a, "--"):
			if strings.Contains(a, "=") {
				continue
			}
			if f := flags.Lookup(a[2:]); f != nil && f.NoOptDefVal == "" {
				i++ // the flag's value
			}
		case strings.HasPrefix(a, "-") && len(a) > 1:
			if len(a) == 2 {
				if f := flags.ShorthandLookup(a[1:]); f != nil && f.NoOptDefVal == "" {
					i++
				}
			}
		default:
			return a, true
		}
	}
	return "", false
}
