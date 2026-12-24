package cmd

import (
	"io"
	"os"
	"strings"
	"sync"

	"github.com/spf13/cobra"
	"github.com/vulnesis/cli/internal/agent"
	"github.com/vulnesis/cli/internal/notice"
	"github.com/vulnesis/cli/internal/retiredenv"
	"github.com/vulnesis/cli/pkg/vdb"
)

// stopOnOldAddress is the one switch for an address of a server that is given only under
// its old name: true ends the command before a request, false warns and goes on with the
// built-in address.
var stopOnOldAddress = false

var (
	exitForOldAddress = os.Exit
	oldAddressWarned  sync.Map
)

// oldAPIAddress reports whether the API address is given only under its old name. One given
// with --api-url, or as api_url in config.json, is a choice too.
func oldAPIAddress() bool {
	return retiredenv.Only("API_URL") && strings.TrimSpace(apiURL) == "" && vdb.ConfigAPIURL() == ""
}

// checkOldWebAddress is called before a request to the console: sign-in and the site client.
func checkOldWebAddress() {
	if retiredenv.Only("WEB_URL") {
		reportOldAddress(os.Stderr, "WEB_URL")
	}
}

func reportOldAddress(w io.Writer, setting string) {
	if stopOnOldAddress {
		notice.Error(w, retiredenv.Error(setting))
		exitForOldAddress(ExitUsage)
		return
	}
	if _, seen := oldAddressWarned.LoadOrStore(setting, true); !seen {
		notice.Warnf(w, "%s. This run does NOT use your server: requests go to the built-in address", retiredenv.Message(setting))
	}
}

// reportRetiredEnv runs before every command.
func reportRetiredEnv(w io.Writer, args []string) {
	for _, m := range retiredenv.Messages("NO_TOKEN_CACHE", "CREDENTIALS_DIR") {
		notice.Warnf(w, "%s", m)
	}
	// A hook answers for itself, see oldAddressAnswer.
	if oldAPIAddress() && !commandIsLocal(args) && (!AgentHookActive() || !stopOnOldAddress) {
		reportOldAddress(w, "API_URL")
	}
}

// commandIsLocal names the commands that never send anything to the API.
func commandIsLocal(args []string) bool {
	if len(args) > 0 && (args[0] == cobra.ShellCompRequestCmd || args[0] == cobra.ShellCompNoDescRequestCmd) {
		return true // the shell asks for completions
	}
	c, _, err := rootCmd.Find(args)
	if err != nil || c == nil {
		return false
	}
	path := c.CommandPath()
	if completion := rootCmd.Name() + " completion"; path == completion || strings.HasPrefix(path, completion+" ") {
		return true
	}
	switch path {
	case rootCmd.Name(), rootCmd.Name() + " version", rootCmd.Name() + " help",
		rootCmd.Name() + " auth logout", rootCmd.Name() + " config", rootCmd.Name() + " config validate",
		rootCmd.Name() + " config kinds", rootCmd.Name() + " config schema":
		return true
	}
	return false
}

// oldAddressAnswer is what a hook says instead of its check, or false when it can check. A
// hook exits with 0 whatever happens, so without this nobody would see that it did nothing.
func oldAddressAnswer(event agent.Event) (agent.Response, bool) {
	if !stopOnOldAddress || !oldAPIAddress() {
		return agent.Response{}, false
	}
	return agent.Response{Event: event, Decision: agent.Inform,
		Message: "Vulnesis did not check this. " + retiredenv.Message("API_URL") + "."}, true
}
