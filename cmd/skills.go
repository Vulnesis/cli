package cmd

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"

	"github.com/spf13/cobra"
	"github.com/vulnesis/cli/internal/display"
	"github.com/vulnesis/cli/internal/hostexec"
)

var (
	skillsAgent string
	skillsSkill string
)

var skillsCmd = &cobra.Command{
	Use:   "skills",
	Short: "Manage Vulnesis agent skills",
	Long:  `Manage the installation, checking, updating, and removal of Vulnesis skills for various AI coding assistants.`,
}

var skillsInstallCmd = &cobra.Command{
	Use:   "install",
	Short: "Install Vulnesis skills for supported agents",
	Long: `Install Vulnesis skills into your AI coding assistant.

By default, it auto-detects available tools and installs best effort:
  1. If 'npx' is available, runs: npx skills add --all -y Vulnetix/pix-ai-coding-assistant
  2. If 'claude' is available (and no npx), runs: claude plugin marketplace add Vulnetix/pix-ai-coding-assistant AND claude plugin install vulnetix@vulnetix-plugins
  3. If 'gh' is available (and no npx), detects installed agents and runs: gh skills add Vulnetix/claude-code-plugin <skill> --agent <agent> -f --scope user
     for each installed agent and supported skill.

Supported agents for 'gh skills add':
  github-copilot, claude-code, cursor, codex, gemini-cli, antigravity, adal, amp, augment, bob, cline, codebuddy, command-code, continue, cortex, crush, deepagents, droid, firebender, goose, iflow-cli, junie, kilo, kimi-cli, kiro-cli, kode, mcpjam, mistral-vibe, mux, neovate, openclaw, opencode, openhands, pi, pochi, qoder, qwen-code, replit, roo, trae, trae-cn, universal, warp, windsurf, zencoder

Supported agents for 'npx skills add':
  aider-desk, amp, replit, universal, antigravity, antigravity-cli, astrbot, autohand-code, augment, bob, claude-code, openclaw, cline, dexto, kimi-code-cli, loaf, warp, zed, codearts-agent, codebuddy, codemaker, codestudio, codex, command-code, continue, cortex, crush, cursor, deepagents, devin, droid, firebender, forgecode, gemini-cli, github-copilot, goose, hermes-agent, inference-sh, jazz, junie, iflow-cli, kilo, kiro-cli, kode, lingma, mcpjam, mistral-vibe, moxby, mux, opencode, openhands, ona, pi, qoder, qoder-cn, qwen-code, reasonix, rovodev, roo, tabnine-cli, terramind, tinycloud, trae, trae-cn, windsurf, zencoder, zenflow, neovate, pochi, promptscript, adal

You can explicitly target an agent and/or skill using --agent and --skill flags.
`,
	RunE: runSkillsInstall,
}

var skillsCheckCmd = &cobra.Command{
	Use:   "check",
	Short: "Check installed Vulnesis skills",
	Long:  `Check which Vulnesis skills are currently installed for supported agents.`,
	RunE: func(cmd *cobra.Command, args []string) error {
		dc := display.FromCommand(cmd)
		t := dc.Term

		fmt.Println(display.Subheader(t, "Checking Installed Vulnesis Skills"))

		installedAgents := detectInstalledAgents()
		if len(installedAgents) == 0 {
			fmt.Println(display.Muted(t, "No supported agents detected with existing skill directories."))
			return nil
		}

		up := resolveUpstreamSkills()
		knownSkillsSet := up.Names
		fmt.Printf("  %s Release %s: %d skills\n", display.Muted(t, "•"), display.Bold(t, up.Tag), len(knownSkillsSet))

		foundAny := false
		for _, agent := range installedAgents {
			dirs := getAgentSkillDirs(agent)
			for _, dir := range dirs {
				expandedDir := os.ExpandEnv(dir)
				if strings.HasPrefix(expandedDir, "~") {
					home, _ := os.UserHomeDir()
					expandedDir = filepath.Join(home, expandedDir[1:])
				}
				if _, err := os.Stat(expandedDir); err == nil {
					entries, _ := os.ReadDir(expandedDir)
					var vulnetixSkills []string
					for _, entry := range entries {
						if knownSkillsSet[entry.Name()] {
							skillPath := filepath.Join(expandedDir, entry.Name())
							// Stat follows the installer's symlink; a dangling one
							// is reported rather than silently skipped.
							if info, err := os.Stat(skillPath); err == nil && info.IsDir() {
								vulnetixSkills = append(vulnetixSkills, entry.Name())
							} else if li, lerr := os.Lstat(skillPath); lerr == nil && li.Mode()&os.ModeSymlink != 0 {
								vulnetixSkills = append(vulnetixSkills, entry.Name()+" (dangling link)")
							}
						}
					}
					if len(vulnetixSkills) > 0 {
						foundAny = true
						var formattedSkills []string
						for _, s := range vulnetixSkills {
							formattedSkills = append(formattedSkills, display.Success(t, s))
						}
						fmt.Printf("  %s Agent %s (%s)\n", display.CheckMark(t), display.Bold(t, agent), display.Muted(t, expandedDir))
						fmt.Printf("    └─ Skills: %s\n", strings.Join(formattedSkills, display.Muted(t, ", ")))
					}
				}
			}
		}

		if !foundAny {
			fmt.Println(display.Muted(t, "No Vulnesis skills detected in any supported agent directories."))
		}

		// What the release no longer ships, and what it ships that is not here.
		if home, err := os.UserHomeDir(); err == nil {
			if plan, _, err := planPrune(home, pruneHostDirs(home), knownSkillsSet, nil); err == nil {
				if len(plan.Targets) > 0 {
					var names []string
					for _, tg := range plan.Targets {
						names = append(names, tg.Name)
					}
					fmt.Printf("  %s Installed but removed from release %s: %s\n", display.WarningMark(t), up.Tag, strings.Join(names, ", "))
					fmt.Printf("    %s\n", display.Muted(t, "Run `vulnesis skills prune --yes` to remove them."))
				}
				printMissingSkills(os.Stdout, t, plan.Missing)
			}
		}

		return nil
	},
}

func sortedSkillNames(set map[string]bool) []string {
	out := make([]string, 0, len(set))
	for name := range set {
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}

var skillsUninstallCmd = &cobra.Command{
	Use:   "uninstall",
	Short: "Uninstall Vulnesis skills",
	Long:  `Uninstall Vulnesis skills from supported agents.`,
	RunE: func(cmd *cobra.Command, args []string) error {
		dc := display.FromCommand(cmd)
		t := dc.Term

		fmt.Println(display.Subheader(t, "Uninstalling Vulnesis Skills"))

		if commandExists("npx") {
			fmt.Printf("  %s Running %s...\n", display.Muted(t, "•"), display.Bold(t, "npx skills remove --all"))
			if err := runCommand("npx", "skills", "remove", "--all"); err != nil {
				fmt.Printf("    %s %s\n", display.CrossMark(t), display.ErrorStyle(t, err.Error()))
			} else {
				fmt.Printf("    %s %s\n", display.CheckMark(t), display.Success(t, "Uninstalled successfully"))
			}
		} else {
			fmt.Printf("  %s %s not found.\n", display.WarningMark(t), display.Bold(t, "npx"))
			fmt.Println(display.Muted(t, "Please manually remove skills from your agent's skill directory:"))
			installedAgents := detectInstalledAgents()
			for _, agent := range installedAgents {
				dirs := getAgentSkillDirs(agent)
				for _, dir := range dirs {
					expandedDir := os.ExpandEnv(dir)
					if strings.HasPrefix(expandedDir, "~") {
						home, _ := os.UserHomeDir()
						expandedDir = filepath.Join(home, expandedDir[1:])
					}
					fmt.Printf("    %s %s\n", display.Muted(t, "→"), display.Bold(t, expandedDir))
				}
			}
		}
		return nil
	},
}

var skillsUpdateCmd = &cobra.Command{
	Use:   "update",
	Short: "Update installed Vulnesis skills",
	Long:  `Update installed Vulnesis skills for supported agents.`,
	RunE: func(cmd *cobra.Command, args []string) error {
		dc := display.FromCommand(cmd)
		t := dc.Term

		fmt.Println(display.Subheader(t, "Updating Vulnesis Skills"))

		if commandExists("npx") {
			fmt.Printf("  %s Running %s...\n", display.Muted(t, "•"), display.Bold(t, "npx skills update"))
			if err := runCommand("npx", "skills", "update", "-y"); err != nil {
				fmt.Printf("    %s %s\n", display.CrossMark(t), display.ErrorStyle(t, err.Error()))
			} else {
				fmt.Printf("    %s %s\n", display.CheckMark(t), display.Success(t, "Updated successfully"))
			}
		} else if commandExists("gh") {
			fmt.Printf("  %s Running %s...\n", display.Muted(t, "•"), display.Bold(t, "gh skills update"))
			if err := runCommand("gh", "skills", "update", "--all"); err != nil {
				fmt.Printf("    %s %s\n", display.CrossMark(t), display.ErrorStyle(t, err.Error()))
			} else {
				fmt.Printf("    %s %s\n", display.CheckMark(t), display.Success(t, "Updated successfully"))
			}
		} else if commandExists("claude") {
			fmt.Printf("  %s Running %s...\n", display.Muted(t, "•"), display.Bold(t, "claude plugin marketplace update"))
			if err := runCommand("claude", "plugin", "marketplace", "update"); err != nil {
				fmt.Printf("    %s %s\n", display.CrossMark(t), display.ErrorStyle(t, err.Error()))
			} else {
				fmt.Printf("    %s %s\n", display.CheckMark(t), display.Success(t, "Updated successfully"))
			}
		} else {
			fmt.Printf("  %s %s\n", display.CrossMark(t), display.ErrorStyle(t, "No supported tool (npx, gh, claude) found for updating skills."))
		}

		// None of those updaters removes a skill the release dropped, so say
		// what is left behind rather than let it accumulate silently.
		if home, err := os.UserHomeDir(); err == nil {
			up := resolveUpstreamSkills()
			if plan, _, err := planPrune(home, pruneHostDirs(home), up.Names, nil); err == nil && len(plan.Targets) > 0 {
				var names []string
				for _, tg := range plan.Targets {
					names = append(names, tg.Name)
				}
				fmt.Printf("  %s %d skill(s) no longer shipped by release %s: %s\n", display.WarningMark(t), len(names), up.Tag, strings.Join(names, ", "))
				fmt.Printf("    %s\n", display.Muted(t, "Run `vulnesis skills prune --yes` to remove them."))
			}
		}

		return nil
	},
}

func init() {
	rootCmd.AddCommand(skillsCmd)

	skillsInstallCmd.Flags().StringVar(&skillsAgent, "agent", "", "Target a specific agent (e.g., claude-code, codex, pi)")
	skillsInstallCmd.Flags().StringVar(&skillsSkill, "skill", "", "Target a specific skill (e.g., fix, sast-scan)")
	skillsPruneCmd.Flags().BoolVar(&skillsPruneYes, "yes", false, "Remove the skills; without it only print what would be removed")
	skillsCmd.AddCommand(skillsInstallCmd)
	skillsCmd.AddCommand(skillsCheckCmd)
	skillsCmd.AddCommand(skillsUninstallCmd)
	skillsCmd.AddCommand(skillsUpdateCmd)
	skillsCmd.AddCommand(skillsPruneCmd)
}

// Seams for tests: the installers run real tools.
var (
	skillsRun       = runCommand
	skillsHasTool   = commandExists
	skillsUpstream  = resolveUpstreamSkills
	skillsDetectAll = detectInstalledAgents
)

// ghSkillAgents are the agents 'gh skills add --agent' accepts.
var ghSkillAgents = []string{"github-copilot", "claude-code", "cursor", "codex", "gemini-cli", "antigravity", "adal", "amp", "augment", "bob", "cline", "codebuddy", "command-code", "continue", "cortex", "crush", "deepagents", "droid", "firebender", "goose", "iflow-cli", "junie", "kilo", "kimi-cli", "kiro-cli", "kode", "mcpjam", "mistral-vibe", "mux", "neovate", "openclaw", "opencode", "openhands", "pi", "pochi", "qoder", "qwen-code", "replit", "roo", "trae", "trae-cn", "universal", "warp", "windsurf", "zencoder"}

// npxSkillsAgent reports whether 'npx skills add --agent' accepts agent;
// agentDirs is that list.
func npxSkillsAgent(agent string) bool { _, ok := agentDirs[agent]; return ok }

// ghAgentAliases maps an npx skills agent name to the name 'gh skills add'
// knows the same agent by.
var ghAgentAliases = map[string]string{"kimi-code-cli": "kimi-cli"}

// ghAgentName is the --agent value gh expects for agent.
func ghAgentName(agent string) string {
	if a, ok := ghAgentAliases[agent]; ok {
		return a
	}
	return agent
}

func ghSkillsAgent(agent string) bool {
	agent = ghAgentName(agent)
	for _, a := range ghSkillAgents {
		if a == agent {
			return true
		}
	}
	return false
}

// ghSkipNote is printed for an agent gh cannot install for, so an agent left
// out is never mistaken for one that was installed.
func ghSkipNote(t *display.Terminal, indent, agent string) {
	fmt.Printf("%s%s %s\n", indent, display.Muted(t, "•"), display.Muted(t, "gh skills does not support "+agent+"; skipped"))
}

// skillsInstallRun counts what an install did, so a run where every step
// failed no longer exits 0.
type skillsInstallRun struct {
	t          *display.Terminal
	ok, failed int
	indent     string
}

func (r *skillsInstallRun) step(okMsg string, name string, arg ...string) {
	if err := skillsRun(name, arg...); err != nil {
		r.failed++
		fmt.Printf("%s%s %s\n", r.indent, display.CrossMark(r.t), display.ErrorStyle(r.t, err.Error()))
		return
	}
	r.ok++
	fmt.Printf("%s%s %s\n", r.indent, display.CheckMark(r.t), display.Success(r.t, okMsg))
}

func (r *skillsInstallRun) result() error {
	if r.failed == 0 && r.ok == 0 {
		return fmt.Errorf("nothing was installed")
	}
	if r.failed > 0 {
		return fmt.Errorf("%d of %d install step(s) failed", r.failed, r.failed+r.ok)
	}
	return nil
}

// validateSkillsFlags refuses an --agent no installer knows and a --skill the
// release does not ship, before anything runs.
func validateSkillsFlags() error {
	if skillsAgent != "" && !npxSkillsAgent(skillsAgent) && !ghSkillsAgent(skillsAgent) {
		return fmt.Errorf("unknown --agent %q; see 'vulnesis skills install --help' for the supported agents", skillsAgent)
	}
	if skillsSkill != "" {
		up := skillsUpstream()
		if len(up.Names) > 0 && !up.Names[skillsSkill] {
			from := "release " + up.Tag
			if up.Tag == "embedded" {
				from = "the embedded skill list"
			}
			return fmt.Errorf("unknown --skill %q; %s has: %s", skillsSkill, from, strings.Join(sortedSkillNames(up.Names), ", "))
		}
	}
	return nil
}

func runSkillsInstall(cmd *cobra.Command, _ []string) error {
	dc := display.FromCommand(cmd)
	t := dc.Term

	fmt.Println(display.Subheader(t, "Installing Vulnesis Skills"))

	// The release's skill list is a network lookup; validation and the
	// installers each asked for it, so one run fetched it twice.
	defer func(prev func() upstreamSkills) { skillsUpstream = prev }(skillsUpstream)
	skillsUpstream = sync.OnceValue(skillsUpstream)

	if skillsSkill != "" || skillsAgent != "" {
		if err := validateSkillsFlags(); err != nil {
			return err
		}
		return runExplicitInstall(cmd)
	}

	run := &skillsInstallRun{t: t, indent: "    "}
	switch {
	case skillsHasTool("npx"):
		fmt.Printf("  %s Detected %s, installing best effort...\n", display.CheckMark(t), display.Bold(t, "npx"))
		run.step("Successfully installed via npx", "npx", "skills", "add", "--all", "-g", "-y", "Vulnetix/pix-ai-coding-assistant")
	case skillsHasTool("claude"):
		fmt.Printf("  %s Detected %s, installing best effort...\n", display.CheckMark(t), display.Bold(t, "claude"))
		run.step("Added to claude plugin marketplace", "claude", "plugin", "marketplace", "add", "Vulnetix/pix-ai-coding-assistant")
		run.step("Successfully installed vulnetix@vulnetix-plugins", "claude", "plugin", "install", "vulnetix@vulnetix-plugins")
	case skillsHasTool("gh"):
		fmt.Printf("  %s Detected %s, detecting installed agents...\n", display.CheckMark(t), display.Bold(t, "gh"))
		var agents []string
		for _, a := range skillsDetectAll() {
			if ghSkillsAgent(a) {
				agents = append(agents, a)
			} else {
				ghSkipNote(t, "    ", a)
			}
		}
		if len(agents) == 0 {
			return fmt.Errorf("no agent that 'gh skills add' supports was detected; target one with --agent")
		}
		up := skillsUpstream()
		skills := sortedSkillNames(up.Names)
		fmt.Printf("    %s Release %s: %d skills\n", display.Muted(t, "•"), display.Bold(t, up.Tag), len(skills))
		run.indent = "      "
		for _, agent := range agents {
			fmt.Printf("    %s Installing skills for %s...\n", display.Muted(t, "•"), display.Bold(t, agent))
			for _, skill := range skills {
				run.step(skill, "gh", "skills", "add", "Vulnetix/claude-code-plugin", skill, "--agent", ghAgentName(agent), "-f", "--scope", "user")
			}
		}
	default:
		return fmt.Errorf("no installation method found: install 'npx', 'claude' or 'gh'")
	}
	return run.result()
}

func runExplicitInstall(cmd *cobra.Command) error {
	dc := display.FromCommand(cmd)
	t := dc.Term

	var tools []string
	for _, tool := range []string{"npx", "gh", "claude"} {
		if skillsHasTool(tool) {
			tools = append(tools, tool)
		}
	}
	if len(tools) == 0 {
		return fmt.Errorf("no supported tools (npx, gh, claude) found in PATH")
	}

	skillsToInstall := []string{skillsSkill}
	if skillsSkill == "" {
		skillsToInstall = sortedSkillNames(skillsUpstream().Names)
	}

	agentsToInstall := []string{skillsAgent}
	if skillsAgent == "" {
		agentsToInstall = skillsDetectAll()
		if len(agentsToInstall) == 0 {
			return fmt.Errorf("no installed agents detected; specify --agent")
		}
	}

	run := &skillsInstallRun{t: t, indent: "    "}
	for _, tool := range tools {
		fmt.Printf("\n%s Installing via %s...\n", display.Subheader(t, "Action"), display.Bold(t, tool))
		switch tool {
		case "npx":
			for _, agent := range agentsToInstall {
				if !npxSkillsAgent(agent) {
					fmt.Printf("  %s %s\n", display.Muted(t, "•"), display.Muted(t, "npx skills does not support "+agent+"; skipped"))
					continue
				}
				fmt.Printf("  %s Installing skills for agent %s...\n", display.Muted(t, "•"), display.Bold(t, agent))
				// -g: a user-level install, as gh's --scope user; without it npx
				// wrote .agents/ and skills-lock.json into the current directory.
				args := []string{"skills", "add", "Vulnetix/pix-ai-coding-assistant", "--agent", agent, "-g", "-y"}
				if skillsSkill != "" {
					// Without it npx installed every skill and reported the one asked for.
					args = append(args, "--skill", skillsSkill)
				} else {
					args = append(args, "--skill", "*")
				}
				run.step("Installed successfully", "npx", args...)
			}
		case "gh":
			for _, agent := range agentsToInstall {
				if !ghSkillsAgent(agent) {
					ghSkipNote(t, "  ", agent)
				}
			}
			for _, skill := range skillsToInstall {
				for _, agent := range agentsToInstall {
					if !ghSkillsAgent(agent) {
						continue
					}
					fmt.Printf("  %s Installing %s for %s...\n", display.Muted(t, "•"), display.Bold(t, skill), display.Bold(t, agent))
					run.step("Installed successfully", "gh", "skills", "add", "Vulnetix/claude-code-plugin", skill, "--agent", ghAgentName(agent), "-f", "--scope", "user")
				}
			}
		case "claude":
			// The plugin is Claude Code's and carries every skill: it is neither
			// a single skill nor another agent's install.
			if skillsSkill != "" || (skillsAgent != "" && skillsAgent != "claude-code") {
				fmt.Printf("  %s %s\n", display.Muted(t, "•"), display.Muted(t, "the claude plugin installs every skill for claude-code only; skipped"))
				continue
			}
			run.indent = "  "
			run.step("Added to marketplace", "claude", "plugin", "marketplace", "add", "Vulnetix/pix-ai-coding-assistant")
			run.step("Installed successfully", "claude", "plugin", "install", "vulnetix@vulnetix-plugins")
			run.indent = "    "
		}
	}
	if run.ok+run.failed == 0 {
		return fmt.Errorf("no available installer (%s) supports agent %q", strings.Join(tools, ", "), skillsAgent)
	}
	return run.result()
}

func commandExists(cmd string) bool {
	_, err := exec.LookPath(cmd)
	return err == nil
}

func runCommand(name string, arg ...string) error {
	// Outside the project: npx takes a program from node_modules/.bin before the registry.
	cmd := hostexec.Command(context.Background(), name, arg...)
	var out bytes.Buffer
	var stderr bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &stderr
	err := cmd.Run()
	if err != nil && !errors.Is(err, exec.ErrWaitDelay) {
		// A refused flag makes gh print its whole help text; keep the tail.
		msg := strings.TrimSpace(stderr.String())
		if len(msg) > 600 {
			msg = "..." + msg[len(msg)-600:]
		}
		return fmt.Errorf("%s: %v, stderr: %s", strings.Join(append([]string{name}, arg...), " "), err, msg)
	}
	return nil
}

func detectInstalledAgents() []string {
	var installed []string
	for agent, dirs := range agentDirs {
		found := false
		for _, dir := range dirs {
			expanded := os.ExpandEnv(dir)
			if strings.HasPrefix(expanded, "~") {
				home, _ := os.UserHomeDir()
				expanded = filepath.Join(home, expanded[1:])
			}
			if _, err := os.Stat(expanded); err == nil {
				found = true
				break
			}
		}
		if found {
			installed = append(installed, agent)
		} else if commandExists(agent) {
			installed = append(installed, agent)
		}
	}
	return installed
}

func getAgentSkillDirs(agent string) []string {
	if dirs, ok := agentDirs[agent]; ok {
		return dirs
	}
	return []string{"~/.agents/skills", "~/.config/agents/skills"}
}

var agentDirs = map[string][]string{
	"aider-desk":      {"~/.aider-desk/skills"},
	"amp":             {"~/.config/agents/skills"},
	"replit":          {"~/.config/agents/skills"},
	"universal":       {"~/.config/agents/skills"},
	"antigravity":     {"~/.gemini/antigravity/skills"},
	"antigravity-cli": {"~/.gemini/antigravity-cli/skills"},
	"astrbot":         {"~/.astrbot/data/skills"},
	"autohand-code":   {"~/.autohand/skills"},
	"augment":         {"~/.augment/skills"},
	"bob":             {"~/.bob/skills"},
	"claude-code":     {"~/.claude/skills"},
	"openclaw":        {"~/.openclaw/skills"},
	"cline":           {"~/.agents/skills"},
	"dexto":           {"~/.agents/skills"},
	"kimi-code-cli":   {"~/.agents/skills"},
	"loaf":            {"~/.agents/skills"},
	"warp":            {"~/.agents/skills"},
	"zed":             {"~/.agents/skills"},
	"codearts-agent":  {"~/.codeartsdoer/skills"},
	"codebuddy":       {"~/.codebuddy/skills"},
	"codemaker":       {"~/.codemaker/skills"},
	"codestudio":      {"~/.codestudio/skills"},
	"codex":           {"~/.codex/skills"},
	"command-code":    {"~/.commandcode/skills"},
	"continue":        {"~/.continue/skills"},
	"cortex":          {"~/.snowflake/cortex/skills"},
	"crush":           {"~/.config/crush/skills"},
	"cursor":          {"~/.cursor/skills"},
	"deepagents":      {"~/.deepagents/agent/skills"},
	"devin":           {"~/.config/devin/skills"},
	"droid":           {"~/.factory/skills"},
	"firebender":      {"~/.firebender/skills"},
	"forgecode":       {"~/.forge/skills"},
	"gemini-cli":      {"~/.gemini/skills"},
	"github-copilot":  {"~/.copilot/skills"},
	"goose":           {"~/.config/goose/skills"},
	"hermes-agent":    {"~/.hermes/skills"},
	"inference-sh":    {"~/.inferencesh/skills"},
	"jazz":            {"~/.jazz/skills"},
	"junie":           {"~/.junie/skills"},
	"iflow-cli":       {"~/.iflow/skills"},
	"kilo":            {"~/.kilocode/skills"},
	"kiro-cli":        {"~/.kiro/skills"},
	"kode":            {"~/.kode/skills"},
	"lingma":          {"~/.lingma/skills"},
	"mcpjam":          {"~/.mcpjam/skills"},
	"mistral-vibe":    {"~/.vibe/skills"},
	"moxby":           {"~/.moxby/skills"},
	"mux":             {"~/.mux/skills"},
	"opencode":        {"~/.config/opencode/skills"},
	"openhands":       {"~/.openhands/skills"},
	"ona":             {"~/.ona/skills"},
	"pi":              {"~/.pi/agent/skills"},
	"qoder":           {"~/.qoder/skills"},
	"qoder-cn":        {"~/.qoder-cn/skills"},
	"qwen-code":       {"~/.qwen/skills"},
	"reasonix":        {"~/.reasonix/skills"},
	"rovodev":         {"~/.rovodev/skills"},
	"roo":             {"~/.roo/skills"},
	"tabnine-cli":     {"~/.tabnine/agent/skills"},
	"terramind":       {"~/.terramind/skills"},
	"tinycloud":       {"~/.tinycloud/skills"},
	"trae":            {"~/.trae/skills"},
	"trae-cn":         {"~/.trae-cn/skills"},
	"windsurf":        {"~/.codeium/windsurf/skills"},
	"zencoder":        {"~/.zencoder/skills"},
	"zenflow":         {"~/.zencoder/skills"},
	"neovate":         {"~/.neovate/skills"},
	"pochi":           {"~/.pochi/skills"},
	"promptscript":    {".agents/skills"},
	"adal":            {"~/.adal/skills"},
}
