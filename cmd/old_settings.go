package cmd

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/spf13/cobra"

	"github.com/vulnesis/cli/internal/notice"
	"github.com/vulnesis/cli/internal/update"
	aifw "github.com/vulnesis/cli/pkg/aifirewall"
	"github.com/vulnesis/cli/pkg/auth"
	"github.com/vulnesis/cli/pkg/brand"
	pfw "github.com/vulnesis/cli/pkg/packagefirewall"
)

// oldSetting is a place that still names an earlier address: a file with its line, or an
// environment variable. It never holds the value, which can contain a key.
type oldSetting struct {
	Where  string
	Repair string
}

// earlierHost finds a hostname below an earlier domain. The domain by itself is not one:
// apiVersion and mail addresses use it as a name.
var earlierHost = regexp.MustCompile(`(?i)([a-z0-9-]+\.)+vulnetix\.(com|app)\b`)

const (
	repairPackages = "vulnesis package-firewall "
	repairAI       = "vulnesis ai-firewall install"
	repairByHand   = "edit it by hand"
	maxSettingFile = 1 << 20
)

// findOldSettings looks through the files that the setup commands write, and the
// environment. It reads only: no request, no change.
func findOldSettings(home, root string, environ []string) []oldSetting {
	repairs := map[string]string{}
	add := func(path, repair string) {
		if path != "" && repairs[path] == "" {
			repairs[path] = repair
		}
	}
	for _, eco := range pfw.All() {
		files, err := pfw.ConfigFiles(eco, pfw.ConfigOptions{HomeDir: home, ProxyURL: brand.URL(packageFirewallDefaultProxy)})
		if err != nil {
			continue // nothing writes a file for this one
		}
		for _, f := range files {
			add(f.Path, repairPackages+eco.Command)
		}
	}
	for _, scope := range []aifw.Scope{aifw.ScopeUser, aifw.ScopeProject} {
		for _, c := range aifw.Clients() {
			if c.ID == "shell" || c.ID == "env" {
				continue // shared with the package setup, see below
			}
			p := aifw.ClientPaths(c, scope, home, root)
			add(p.Config, repairAI)
			add(p.Secrets, repairAI)
		}
	}
	if path, err := auth.NetrcPath(); err == nil {
		add(path, "")
		repairs[path] = "netrc"
	}
	shared := []string{}
	if path, _, err := shellConfigPath(); err == nil {
		shared = append(shared, path)
	}
	if root != "" {
		for _, name := range []string{".env", ".envrc", "Makefile"} {
			shared = append(shared, filepath.Join(root, name))
		}
	}
	for _, path := range shared {
		add(path, "shared")
	}

	paths := make([]string, 0, len(repairs))
	for path := range repairs {
		paths = append(paths, path)
	}
	sort.Strings(paths)

	var out []oldSetting
	for _, path := range paths {
		st, err := os.Stat(path)
		if err != nil || !st.Mode().IsRegular() || st.Size() > maxSettingFile {
			continue
		}
		data, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		for i, line := range strings.Split(string(data), "\n") {
			host := earlierHost.FindString(line)
			if host == "" || strings.HasPrefix(strings.TrimSpace(line), "#") {
				continue
			}
			repair := repairs[path]
			switch repair {
			case "netrc":
				repair = repairByHand + ": remove that machine line with its login and password"
				if _, removed := dropOldNetrcEntries(string(data)); len(removed) > 0 {
					repair = "run the \"" + strings.TrimSpace(repairPackages) + "\" setup that you use again"
				}
			case "shared":
				repair = repairFor(host)
			}
			out = append(out, oldSetting{Where: fmt.Sprintf("%s line %d", shortHome(path, home), i+1), Repair: repair})
			break // one line is enough to find the file
		}
	}

	for _, kv := range environ {
		name, value, _ := strings.Cut(kv, "=")
		if name == "PWD" || name == "OLDPWD" {
			continue // a directory can be called like a host
		}
		// The CLI's own variables are reported where they are read.
		if host := earlierHost.FindString(value); host != "" && !strings.HasPrefix(name, "VULNESIS_") && !strings.HasPrefix(name, "VULNETIX_") {
			out = append(out, oldSetting{Where: "the environment variable " + name, Repair: repairFor(host) + ", then open a new shell"})
		}
	}
	return out
}

// repairFor names the setup command that writes a host into a file which both setups use.
func repairFor(host string) string {
	switch host = strings.ToLower(host); {
	case strings.HasPrefix(host, "packages."):
		return repairPackages + "go"
	case strings.HasPrefix(host, "guardrails."):
		return repairAI
	}
	return repairByHand
}

func shortHome(path, home string) string {
	if rel, err := filepath.Rel(home, path); err == nil && home != "" && !strings.HasPrefix(rel, "..") {
		return filepath.Join("~", rel)
	}
	return path
}

// noSettingsWarning turns the warning off.
const noSettingsWarning = "VULNESIS_NO_SETTINGS_WARNING"

// warnOldSettings reports once a day, before a command that a person runs.
func warnOldSettings(w io.Writer, args []string) {
	const stamp = "last-settings-warning"
	if silent || os.Getenv(noSettingsWarning) != "" || !update.Due(stamp) {
		return
	}
	if reportOldSettings(w, args) {
		update.Record(stamp)
	}
}

// reportOldSettings says what it found, and whether it said something.
func reportOldSettings(w io.Writer, args []string) bool {
	if len(args) > 0 {
		switch args[0] {
		case cobra.ShellCompRequestCmd, cobra.ShellCompNoDescRequestCmd, "completion":
			return false
		}
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return false
	}
	found := findOldSettings(home, repositoryRoot(), os.Environ())
	if len(found) == 0 {
		return false
	}
	lines := make([]string, 0, len(found))
	for _, f := range found {
		lines = append(lines, f.Where+": "+f.Repair)
	}
	notice.Warnf(w, "%d setting(s) still name an earlier address that is not in use. To repair: %s. Shown once a day; %s=1 turns it off", len(found), strings.Join(lines, "; "), noSettingsWarning)
	return true
}

// repositoryRoot is the nearest directory above with a .git, or "". It starts no git.
func repositoryRoot() string {
	dir, err := os.Getwd()
	if err != nil {
		return ""
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, ".git")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return ""
		}
		dir = parent
	}
}

var (
	netrcOrg = regexp.MustCompile(`^(?i)[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$`)
	netrcKey = regexp.MustCompile(`^(?i)[0-9a-f]{64}$`)
)

// dropOldNetrcEntries removes the entries that an earlier setup wrote for an earlier host,
// and names those hosts. An entry is ours only in the exact form the setup writes: three
// lines with the machine, an organisation and an API key. Every other line stays.
func dropOldNetrcEntries(existing string) (string, []string) {
	lines := strings.Split(existing, "\n")
	var kept, removed []string
	value := func(i int, key string) string {
		if i < len(lines) {
			if f := strings.Fields(lines[i]); len(f) == 2 && f[0] == key {
				return f[1]
			}
		}
		return ""
	}
	inMacro := false
	for i := 0; i < len(lines); i++ {
		if inMacro {
			inMacro = strings.TrimSpace(lines[i]) != ""
		} else if f := strings.Fields(lines[i]); len(f) > 0 && f[0] == "macdef" {
			inMacro = true
		}
		host := value(i, "machine")
		// Neither a blank line nor a comment ends an entry. If more of it follows, such as
		// "account" or a macro, somebody changed it, and that part would fall to the host above.
		alone := true
		for j := i + 3; j < len(lines); j++ {
			if f := strings.Fields(lines[j]); len(f) > 0 && !strings.HasPrefix(f[0], "#") {
				alone = f[0] == "machine" || f[0] == "default"
				break
			}
		}
		if !inMacro && alone && strings.HasPrefix(strings.ToLower(host), "packages.") && brand.IsFormer(host) &&
			netrcOrg.MatchString(value(i+1, "login")) && netrcKey.MatchString(value(i+2, "password")) {
			removed = append(removed, host)
			i += 2
			if i+1 < len(lines) && strings.TrimSpace(lines[i+1]) == "" && len(kept) > 0 && strings.TrimSpace(kept[len(kept)-1]) == "" {
				i++ // the blank line that separated it
			}
			continue
		}
		kept = append(kept, lines[i])
	}
	if len(removed) == 0 {
		return existing, nil
	}
	return strings.Join(kept, "\n"), removed
}
