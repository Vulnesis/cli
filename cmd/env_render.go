package cmd

import (
	"fmt"
	"os"
	"sort"
	"strings"

	"github.com/vulnesis/cli/internal/display"
	"github.com/vulnesis/cli/internal/scan"
)

func printEnvHumanReadable(env *envFullOutput) {
	home, _ := os.UserHomeDir()
	fmt.Print(renderEnv(display.NewTerminal(), env, home))
}

func renderEnv(t *display.Terminal, env *envFullOutput, home string) string {
	var b strings.Builder
	const keys = 9
	field := func(k, v string) {
		if v != "" {
			b.WriteString(display.Field(t, k, v, keys) + "\n")
		}
	}
	section := func(label, note string) {
		b.WriteString("\n" + display.SectionHead(t, label, note) + "\n\n")
	}

	section("Vulnesis CLI", "")
	field("Version", env.CLI.Version)
	field("Build", display.Muted(t, fmt.Sprintf("commit %s · %s", env.CLI.Commit, env.CLI.BuildDate)))
	field("Platform", env.Platform)
	if env.System != nil {
		system := env.System.OS + "/" + env.System.Arch
		if env.System.Hostname != "" {
			system += " " + display.Muted(t, "("+env.System.Hostname+")")
		}
		field("System", system)
		field("Shell", env.System.Shell)
	}

	if g := env.Git; g != nil {
		section("Git", "")
		branch := g.Branch
		if g.IsDirty {
			branch += "  " + display.WarningMark(t) + " uncommitted changes"
		}
		field("Branch", branch)
		field("Commit", g.Commit)
		field("Message", strings.TrimSpace(strings.SplitN(g.CommitMessage, "\n", 2)[0]))
		if g.CommitAuthor != "" {
			field("Author", fmt.Sprintf("%s <%s>", g.CommitAuthor, g.CommitEmail))
		}
		for _, url := range g.RemoteURLs {
			field("Remote", url)
		}
		root := g.RepoRoot
		if g.IsWorktree {
			root += " " + display.Muted(t, "(worktree)")
		}
		field("Root", root)
	}

	if len(env.PackageManagers) > 0 {
		section("Package managers", pluralise("manifest", len(env.PackageManagers)))
		b.WriteString(envPackageManagers(t, env.PackageManagers))
	}

	if env.Memory != nil {
		section("Memory", "")
		path := env.Memory.Path
		if home != "" {
			path = strings.Replace(path, home+string(os.PathSeparator), "~"+string(os.PathSeparator), 1)
		}
		status := "not yet created"
		if env.Memory.Exists {
			status = "exists"
		}
		field("Path", path)
		field("Status", status)
	}
	b.WriteString("\n")
	return b.String()
}

// envPackageManagers is one row per ecosystem: its manifests, and whether a
// lock file pins what they resolve to.
func envPackageManagers(t *display.Terminal, found []envPackageManagerInfo) string {
	manifests := map[string][]string{}
	locked := map[string]bool{}
	var ecosystems []string
	for _, pm := range found {
		if _, seen := manifests[pm.Ecosystem]; !seen {
			ecosystems = append(ecosystems, pm.Ecosystem)
		}
		manifests[pm.Ecosystem] = append(manifests[pm.Ecosystem], pm.Manifest)
		locked[pm.Ecosystem] = locked[pm.Ecosystem] || pm.IsLock
	}
	sort.Strings(ecosystems)
	keys := 9
	for _, e := range ecosystems {
		keys = max(keys, display.Width(e))
	}
	var b strings.Builder
	for _, e := range ecosystems {
		state := display.Muted(t, "not needed")
		switch {
		case locked[e]:
			state = display.CheckMark(t) + " lock file"
		case scan.EcosystemHasLockFile(e):
			state = display.WarningMark(t) + " no lock file"
		}
		indent := strings.Repeat(" ", keys+6)
		lines := strings.Split(display.Flow(t, manifests[e], indent), "\n")
		lines[0] = display.Field(t, e, strings.TrimPrefix(lines[0], indent), keys)
		lines[len(lines)-1] = display.Ends(t, lines[len(lines)-1], state)
		b.WriteString(strings.Join(lines, "\n") + "\n")
	}
	return b.String()
}
