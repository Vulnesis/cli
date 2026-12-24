package cmd

import (
	"io"
	"os"
	"strings"

	"github.com/vulnesis/cli/internal/notice"
	"github.com/vulnesis/cli/internal/retiredenv"
	"github.com/vulnesis/cli/pkg/vdb"
)

// reportRetiredEnv writes to w what is set only under an old name, and reports whether
// the run must stop: an address under its old name means the user chose another server,
// and going on would send their data to ours. An address given in another way (--api-url,
// or api_url in config.json) is a choice too.
func reportRetiredEnv(w io.Writer, args []string) (stop bool) {
	for _, m := range retiredenv.Messages("NO_TOKEN_CACHE", "CREDENTIALS_DIR") {
		notice.Warnf(w, "%s", m)
	}
	if contactsNoServer(args) {
		return false
	}
	settings := []string{"WEB_URL"}
	if strings.TrimSpace(apiURL) == "" && vdb.ConfigAPIURL() == "" {
		settings = append([]string{"API_URL"}, settings...)
	}
	if err := retiredenv.Error(settings...); err != nil {
		notice.Error(w, err)
		return true
	}
	return false
}

// contactsNoServer names the commands that people use to look at the installation itself.
func contactsNoServer(args []string) bool {
	c, _, err := rootCmd.Find(args)
	if err != nil || c == nil {
		return false
	}
	return c == rootCmd || c.Name() == "version" || c.Name() == "help"
}

// stopForRetiredEnv ends the process. A hook always exits with 0: it stands between an
// agent and its tool.
func stopForRetiredEnv() {
	if !reportRetiredEnv(os.Stderr, os.Args[1:]) {
		return
	}
	if AgentHookActive() {
		os.Exit(ExitOK)
	}
	os.Exit(ExitUsage)
}
