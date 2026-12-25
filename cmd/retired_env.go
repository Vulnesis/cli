package cmd

import (
	"context"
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
// with --api-url or --base-url, or as api_url in config.json, is a choice too. An api_url that
// is no address is none: it is ignored.
func oldAPIAddress(args []string) bool {
	if !retiredenv.Only("API_URL") || strings.TrimSpace(apiURL) != "" || baseURLGiven(args) {
		return false
	}
	_, err := vdb.ValidateBaseURL(vdb.ConfigAPIURL())
	return err != nil
}

// baseURLGiven reports whether the command got its API address with --base-url. The TEA
// commands have a flag of the same name for the address that files are downloaded from.
func baseURLGiven(args []string) bool {
	c, _, err := rootCmd.Find(args)
	if err != nil || c == nil {
		return false
	}
	f := c.Flag("base-url")
	return f != nil && f.Usage == baseURLFlagHelp && strings.TrimSpace(f.Value.String()) != ""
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
		to := "the built-in address"
		if setting == "API_URL" {
			to += " " + vdb.BaseURL() + ", with the data they carry"
		}
		notice.Warnf(w, "%s. This run does NOT use your server: requests go to %s", retiredenv.Message(setting), to)
	}
}

// reportRetiredEnv runs before every command.
func reportRetiredEnv(w io.Writer, args []string) {
	if commandIsCompletion(args) {
		return
	}
	// One line for every old name that is set. A name is left out only when this run prints a
	// line of its own for it below. The line for WEB_URL comes later, only before a request to
	// the console, so it is named here in every command.
	var said []string
	for _, s := range []string{"NO_TOKEN_CACHE", "CREDENTIALS_DIR"} {
		if retiredenv.Only(s) {
			said = append(said, s)
			notice.Warnf(w, "%s", retiredenv.Message(s))
		}
	}
	// A hook answers for itself, see oldAddressAnswer.
	address := oldAPIAddress(args) && !commandIsLocal(args) && (!AgentHookActive() || !stopOnOldAddress)
	if address {
		said = append(said, "API_URL")
	}
	for _, m := range retiredenv.Rest(os.Environ(), said...) {
		notice.Warnf(w, "%s", m)
	}
	if address {
		reportOldAddress(w, "API_URL")
	}
}

// commandIsCompletion reports whether a shell is asking for its completion script or for
// completions. Both run at every shell start or key press, so nothing is said there.
func commandIsCompletion(args []string) bool {
	if len(args) > 0 && (args[0] == cobra.ShellCompRequestCmd || args[0] == cobra.ShellCompNoDescRequestCmd) {
		return true
	}
	c, _, err := rootCmd.Find(args)
	if err != nil || c == nil {
		return false
	}
	completion := rootCmd.Name() + " completion"
	return c.CommandPath() == completion || strings.HasPrefix(c.CommandPath(), completion+" ")
}

// commandIsLocal names the commands that never send anything to the API. The command without
// arguments is not one of them: it checks the credentials that it finds.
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
	case rootCmd.Name() + " version", rootCmd.Name() + " help",
		rootCmd.Name() + " auth logout", rootCmd.Name() + " config", rootCmd.Name() + " config validate",
		rootCmd.Name() + " config kinds", rootCmd.Name() + " config schema":
		return true
	}
	return false
}

// oldAddressAnswer is what a hook says instead of its check, or false when it can check. A
// hook exits with 0 whatever happens, so without this nobody would see that it did nothing.
func oldAddressAnswer(event agent.Event) (agent.Response, bool) {
	if !stopOnOldAddress || !oldAPIAddress(os.Args[1:]) {
		return agent.Response{}, false
	}
	return agent.Response{Event: event, Decision: agent.Inform,
		Message: "Vulnesis did not check this. " + retiredenv.Message("API_URL") + "."}, true
}

// askedLookup remembers whether a hook asked the API.
type askedLookup struct {
	agent.Lookup
	asked bool
}

func (l *askedLookup) Assess(ctx context.Context, c []agent.Candidate) []agent.Assessment {
	l.asked = l.asked || len(c) > 0
	return l.Lookup.Assess(ctx, c)
}

// withOldAddress adds the warning to the answer of a hook, because agents do not show what a
// hook writes to stderr. It is added when a session starts and when the API was asked, so a
// hook that had nothing to do stays silent.
func withOldAddress(resp agent.Response, asked bool) agent.Response {
	if !oldAPIAddress(os.Args[1:]) || (!asked && resp.Event != agent.EventSessionStart) {
		return resp
	}
	warning := retiredenv.Message("API_URL") + ". Vulnesis does NOT use your server: requests go to the built-in address " + vdb.BaseURL() + ", with the data they carry."
	if resp.Decision == agent.Silent || strings.TrimSpace(resp.Message) == "" {
		resp.Decision, resp.Message = agent.Inform, warning
		return resp
	}
	resp.Message += "\n\n" + warning
	return resp
}
