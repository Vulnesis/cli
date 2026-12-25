package cmd

import (
	"io"

	"github.com/spf13/cobra"
	"github.com/vulnesis/cli/internal/notice"
	"github.com/vulnesis/cli/internal/retiredenv"
)

// reportRetiredEnv says once per run what became of the variables under their
// names from before v0.2.0. internal/retiredenv has already applied them.
func reportRetiredEnv(w io.Writer, args []string) {
	if len(args) > 0 && (args[0] == cobra.ShellCompRequestCmd || args[0] == cobra.ShellCompNoDescRequestCmd) {
		return // the shell asks for completions
	}
	for _, m := range retiredenv.Warnings() {
		notice.Warnf(w, "%s", m)
	}
}
