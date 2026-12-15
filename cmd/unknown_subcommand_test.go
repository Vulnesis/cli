package cmd

import (
	"strings"
	"testing"

	"github.com/spf13/cobra"
)

// Every parent that does not own positional arguments rejects a word that
// names none of its subcommands, and names the closest one; a real
// subcommand, a flag and help still pass.
func TestUnknownSubcommandIsRejectedForEveryParent(t *testing.T) {
	var parents []*cobra.Command
	var walk func(c *cobra.Command)
	walk = func(c *cobra.Command) {
		if c != rootCmd && c.HasSubCommands() && c.Args == nil {
			parents = append(parents, c)
		}
		for _, s := range c.Commands() {
			walk(s)
		}
	}
	walk(rootCmd)
	if len(parents) < 10 {
		t.Fatalf("found only %d parents", len(parents))
	}
	for _, p := range parents {
		path := strings.Fields(p.CommandPath())[1:]
		err := checkUnknownSubcommand(rootCmd, append(append([]string{}, path...), "zzbogus"))
		if err == nil || !strings.Contains(err.Error(), "unknown command \"zzbogus\"") {
			t.Errorf("%s zzbogus: err = %v", p.CommandPath(), err)
		}
		sub := p.Commands()[0]
		if err := checkUnknownSubcommand(rootCmd, append(append([]string{}, path...), sub.Name())); err != nil {
			t.Errorf("%s %s: %v", p.CommandPath(), sub.Name(), err)
		}
		if err := checkUnknownSubcommand(rootCmd, append(append([]string{}, path...), "help")); err != nil {
			t.Errorf("%s help: %v", p.CommandPath(), err)
		}
	}
}

func TestUnknownSubcommandSuggestsAndSkipsFlagValues(t *testing.T) {
	err := checkUnknownSubcommand(rootCmd, []string{"gha", "publsh"})
	if err == nil || !strings.Contains(err.Error(), "publish") {
		t.Errorf("gha publsh: %v", err)
	}
	// A flag's value is not a subcommand.
	if err := checkUnknownSubcommand(rootCmd, []string{"vdb", "--output", "json", "iocs"}); err != nil {
		t.Errorf("vdb --output json iocs: %v", err)
	}
	// Parents that own positional arguments are left alone.
	for _, args := range [][]string{{"triage", "CVE-2024-0001"}, {"vdb", "scorecard", "CVE-2024-0001"}, {"completion", "bash"}} {
		if err := checkUnknownSubcommand(rootCmd, args); err != nil {
			t.Errorf("%v: %v", args, err)
		}
	}
}

// "auth statuss" started the browser device login; it must be an error that
// suggests "status", before anything runs.
func TestAuthTypoDoesNotLogIn(t *testing.T) {
	err := authCmd.Args(authCmd, []string{"statuss"})
	if err == nil || !strings.Contains(err.Error(), "status") {
		t.Fatalf("auth statuss: %v", err)
	}
	if err := authCmd.Args(authCmd, nil); err != nil {
		t.Fatalf("bare auth: %v", err)
	}
}
