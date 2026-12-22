package cmd

import (
	"strings"
	"testing"

	"github.com/vulnesis/cli/internal/display"
)

func TestRootHelpNamesRealCommandsAndFlags(t *testing.T) {
	for _, s := range helpSections {
		for _, r := range s.rows {
			for _, name := range strings.Split(r.name, " · ") {
				c, rest, err := rootCmd.Find(strings.Fields(name))
				if err != nil || c == rootCmd || len(rest) > 0 {
					t.Errorf("help lists %q, which is not a command", name)
				}
			}
		}
	}
	for _, f := range helpFlags {
		name := f.name[strings.Index(f.name, "--")+2:]
		if rootCmd.PersistentFlags().Lookup(name) == nil {
			t.Errorf("help lists --%s, which is not a global flag", name)
		}
	}
}

func TestRootHelpFitsAndPointsToTheRest(t *testing.T) {
	out := rootHelp(&display.Terminal{Width: 80})
	for _, want := range []string{"vulnesis help --all", "https://", "auth login", "SCAN"} {
		if !strings.Contains(out, want) {
			t.Errorf("root help is missing %q", want)
		}
	}
	for _, line := range strings.Split(out, "\n") {
		if display.Width(line) > 80 {
			t.Errorf("line is wider than 80 columns: %q", line)
		}
	}
}
