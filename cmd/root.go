package cmd

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"

	"github.com/spf13/cobra"

	"github.com/vulnesis/cli/internal/analytics"
	"github.com/vulnesis/cli/internal/artifacts"
	"github.com/vulnesis/cli/internal/buildinfo"
	"github.com/vulnesis/cli/internal/config"
	"github.com/vulnesis/cli/internal/display"
	"github.com/vulnesis/cli/internal/notice"
	"github.com/vulnesis/cli/internal/update"
	"github.com/vulnesis/cli/pkg/auth"
	"github.com/vulnesis/cli/pkg/brand"
	"github.com/vulnesis/cli/pkg/cache"
	"github.com/vulnesis/cli/pkg/vdb"
)

var (
	// Command line flags
	orgID   string
	silent  bool
	verbose bool
	// verboseLevel counts -v: 1 for -v, 2 for -vv. verbose stays the boolean the
	// rest of the CLI reads; startupHooks derives it from this.
	verboseLevel  int
	noProgress    bool
	disableMemory bool
	noAnalytics   bool
	// apiURL is the global --api-url: the VDB API base for every client.
	apiURL string

	// Build metadata (injected via ldflags)
	version   = "1.0.0"   // -X github.com/vulnesis/cli/cmd.version=
	commit    = "unknown" // -X github.com/vulnesis/cli/cmd.commit=
	buildDate = "unknown" // -X github.com/vulnesis/cli/cmd.buildDate=
)

// Packages below cmd cannot import it, but internal/cdx has to name a real
// version in metadata.tools. Mirroring the ldflags values into buildinfo here
// keeps the injection sites unchanged while making the version reachable.
func init() { buildinfo.Set(version, commit, buildDate) }

// updateCheckResult receives the update advisory message from the background
// goroutine started by the most recent startupHooks invocation. It is guarded
// by updateCheckMu because cobra.OnInitialize fires startupHooks once per
// Execute — a process that runs multiple commands (notably the test binary)
// reassigns this pointer while prior background goroutines and the PostRun
// consumer may still touch it.
var (
	updateCheckMu     sync.Mutex
	updateCheckResult chan string
)

// startUpdateAdvisory installs a fresh advisory channel for the current command
// and runs check in the background, delivering a non-empty advisory message (if
// any) exactly once. Each call owns its own channel: the goroutine sends to and
// closes only that local channel, never the shared pointer, so overlapping
// invocations can never send on or close another call's channel (the historical
// "send on closed channel" panic). The channel is buffered (cap 1) so the send
// never blocks even when no consumer is waiting.
func startUpdateAdvisory(check func() (msg string, ok bool)) {
	ch := make(chan string, 1)
	updateCheckMu.Lock()
	updateCheckResult = ch
	updateCheckMu.Unlock()
	go func() {
		defer close(ch)
		if msg, ok := check(); ok && msg != "" {
			ch <- msg
		}
	}()
}

// consumeUpdateAdvisory non-blockingly reads the pending advisory message for
// the current command, returning "" when none is ready. Safe to call from any
// goroutine.
func consumeUpdateAdvisory() string {
	updateCheckMu.Lock()
	ch := updateCheckResult
	updateCheckMu.Unlock()
	if ch == nil {
		return ""
	}
	select {
	case msg := <-ch:
		return msg
	default:
		return ""
	}
}

// checkForUpdateMessage performs the network update check and returns an
// advisory string when a newer release is available. It records that a check
// happened so ShouldCheckForUpdate throttles subsequent runs.
func checkForUpdateMessage() (string, bool) {
	release, err := update.CheckLatest()
	if err != nil {
		return "", false
	}
	update.RecordUpdateCheck()
	latest, err := update.ParseVersion(release.TagName)
	if err != nil {
		return "", false
	}
	current, err := update.ParseVersion(version)
	if err != nil {
		return "", false
	}
	if !latest.IsNewerThan(current) {
		return "", false
	}
	return fmt.Sprintf(
		"\nUpdate available: v%s → v%s\nRun 'vulnesis update' to update.\n",
		current, latest,
	), true
}

// rootCmd represents the base command when called without any subcommands
var rootCmd = &cobra.Command{
	Use: brand.Program,
	// Setting Version makes Cobra register `--version`, which the install docs
	// have always told users to run. `vulnesis version` remains the richer
	// report (commit, build date, module versions).
	Version: version,
	Short:   "Vulnesis CLI: scan code and dependencies, then fix what is affected",
	Long: `Vulnesis scans a repository for vulnerable dependencies (sca), code flaws (sast),
secrets, IaC and container misconfigurations, licences and malware, and tells you
which findings affect the version you run and what to change. It queries the
Vulnesis Vulnerability Database (vdb). With an account, upload sends reports to the
Resolve Platform and gha publishes them to GitHub.

Start with:
  vulnesis auth login     sign in, or skip it to scan in community mode
  vulnesis scan           scan the current directory

Docs: ` + brand.URL("https://docs.vulnetix.com/cli/"),
	PersistentPreRun: func(cmd *cobra.Command, args []string) {
		initDisplayContext(cmd, display.ModeText)
		artifacts.SetCommand(cmd.CommandPath())
		captureDeploymentContext(cmd)
		printBanner(cmd)
		// Track command invocation. Not for a hook: it fires once per tool call
		// rather than once per thing a person decided to run, so counting it
		// would drown every real invocation in the same session.
		if !AgentHookActive() {
			analytics.TrackCommand(cmd.Name(), map[string]interface{}{
				"full_command": cmd.CommandPath(),
			})
		}
	},
	PersistentPostRun: func(cmd *cobra.Command, args []string) {
		// The advisory goes to stderr, but a hook's caller reads both streams
		// and an update notice is not what it asked about.
		if AgentHookActive() {
			return
		}
		if msg := consumeUpdateAdvisory(); msg != "" {
			fmt.Fprint(os.Stderr, msg)
		}
	},
	RunE: func(cmd *cobra.Command, args []string) error {
		return runInfoTask(cmd)
	},
}

// initDisplayContext creates and attaches a display.Context to the command.
func initDisplayContext(cmd *cobra.Command, mode display.OutputMode) {
	dc := display.NewWithProgress(mode, silent, noProgress)
	dc.Attach(cmd)
}

// runInfoTask performs an authentication healthcheck across all credential sources
func runInfoTask(cmd *cobra.Command) error {
	ctx := display.FromCommand(cmd)
	t := ctx.Term
	progress := ctx.Progress("Authentication healthcheck", 6)

	home, _ := os.UserHomeDir()
	anyFound := false
	verified := 0
	var rows strings.Builder
	add := func(label, state, detail string) {
		rows.WriteString(authSourceRow(t, auth.SourceStatus{Label: label, State: state, Detail: detail}, home) + "\n")
	}
	formatSource := func(label, detail string, ok bool) {
		if ok {
			verified++
			add(label, "verified", detail)
			return
		}
		add(label, "unusable", detail)
	}
	formatNotSet := func(label string) { add(label, "not set", "") }

	// 1. Check Direct API Key env vars
	progress.SetStage("Checking Direct API Key environment credentials")
	apiKey := os.Getenv("VULNESIS_API_KEY")
	envOrgID := os.Getenv("VULNESIS_ORG_ID")
	if apiKey != "" && envOrgID != "" {
		anyFound = true
		creds := &auth.Credentials{
			OrgID:  envOrgID,
			APIKey: apiKey,
			Method: auth.DirectAPIKey,
		}
		if err := verifyDirectAPIKey(creds); err != nil {
			formatSource("env VULNESIS_API_KEY + VULNESIS_ORG_ID", err.Error(), false)
		} else {
			formatSource("env VULNESIS_API_KEY + VULNESIS_ORG_ID", fmt.Sprintf("org: %s", envOrgID), true)
		}
	} else {
		formatNotSet("env VULNESIS_API_KEY + VULNESIS_ORG_ID")
	}
	progress.Update(1, "Checked Direct API Key environment credentials")

	// 2. Check SigV4 env vars
	progress.SetStage("Checking SigV4 environment credentials")
	vvdOrg := os.Getenv("VVD_ORG")
	vvdSecret := os.Getenv("VVD_SECRET")
	if vvdOrg != "" && vvdSecret != "" {
		anyFound = true
		if err := verifySigV4(vvdOrg, vvdSecret); err != nil {
			formatSource("env VVD_ORG + VVD_SECRET", err.Error(), false)
		} else {
			formatSource("env VVD_ORG + VVD_SECRET", fmt.Sprintf("org: %s", vvdOrg), true)
		}
	} else {
		formatNotSet("env VVD_ORG + VVD_SECRET")
	}
	progress.Update(2, "Checked SigV4 environment credentials")

	// 3. Check project dotfile
	progress.SetStage("Checking project credential file")
	if creds, err := loadCredentialFile(auth.StoreProject); err == nil {
		anyFound = true
		if verr := verifyCredentials(creds); verr != nil {
			formatSource("project .vulnesis/credentials.json", verr.Error(), false)
		} else {
			formatSource("project .vulnesis/credentials.json", fmt.Sprintf("%s, org: %s", creds.Method, creds.OrgID), true)
		}
	} else {
		formatNotSet("project .vulnesis/credentials.json")
	}
	progress.Update(3, "Checked project credential file")

	// 4. Check home directory
	progress.SetStage("Checking home credential file")
	homeLabel := "home " + filepath.Join(home, ".vulnesis", "credentials.json")
	if creds, err := loadCredentialFile(auth.StoreHome); err == nil {
		anyFound = true
		if verr := verifyCredentials(creds); verr != nil {
			formatSource(homeLabel, verr.Error(), false)
		} else {
			formatSource(homeLabel, fmt.Sprintf("%s, org: %s", creds.Method, creds.OrgID), true)
		}
	} else {
		formatNotSet(homeLabel)
	}
	progress.Update(4, "Checked home credential file")

	// 5. Check Package Firewall netrc
	progress.SetStage("Checking Package Firewall netrc credentials")
	netrc := auth.NetrcStatus()
	netrcLabel := fmt.Sprintf("netrc %s machine %s", netrc.Path, auth.PackageFirewallMachine())
	switch {
	case netrc.Found && netrc.Err != nil:
		anyFound = true
		formatSource(netrcLabel, netrc.Err.Error(), false)
	case netrc.Found && netrc.MachineFound:
		anyFound = true
		creds := &auth.Credentials{
			OrgID:  netrc.OrgID,
			APIKey: netrc.APIKey,
			Method: auth.DirectAPIKey,
		}
		if verr := verifyCredentials(creds); verr != nil {
			formatSource(netrcLabel, verr.Error(), false)
		} else {
			formatSource(netrcLabel, fmt.Sprintf("%s, org: %s", creds.Method, creds.OrgID), true)
		}
	default:
		formatNotSet(netrcLabel)
	}
	progress.Update(5, "Checked Package Firewall netrc credentials")

	// 6. Community fallback (VDB only)
	progress.SetStage("Checking community fallback availability")
	add("community VDB lookups, no sign-in needed", "available", "")
	progress.Complete("authentication healthcheck complete")

	var b strings.Builder
	if bannerHidden() {
		b.WriteString("\n  " + display.Bold(t, "Vulnesis CLI "+displayVersion()) + "  " + display.Muted(t, string(config.DetectPlatform())) + "\n")
	}
	b.WriteString("\n" + display.SectionHead(t, "Credential sources", fmt.Sprintf("%d verified", verified)) + "\n\n" + rows.String() + "\n")
	next := []display.CommandRow{{Command: "vulnesis scan", Why: "scan this directory"}}
	if !anyFound {
		next = append(next, display.CommandRow{Command: "vulnesis auth login", Why: "sign in for your own quota and snapshots"})
	}
	next = append(next, display.CommandRow{Command: "vulnesis --help", Why: "what else it does"})
	b.WriteString(display.Next(t, next))
	b.WriteString("\n    " + display.Muted(t, "Docs") + "  " + display.Link(t, brand.URL("https://docs.vulnetix.com/cli/")) + "\n")
	ctx.Logger.Result(b.String())
	return nil
}

// loadCredentialFile loads credentials from a specific store without fallback
func loadCredentialFile(store auth.CredentialStore) (*auth.Credentials, error) {
	var path string
	switch store {
	case auth.StoreProject:
		path = filepath.Join(".vulnesis", "credentials.json")
	case auth.StoreHome:
		homeDir, err := os.UserHomeDir()
		if err != nil {
			return nil, err
		}
		path = filepath.Join(homeDir, ".vulnesis", "credentials.json")
	default:
		return nil, fmt.Errorf("unsupported store")
	}

	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}

	var creds auth.Credentials
	if err := json.Unmarshal(data, &creds); err != nil {
		return nil, err
	}
	if creds.OrgID == "" {
		return nil, fmt.Errorf("missing org_id")
	}
	return &creds, nil
}

// verifyCredentials validates credentials based on their method
func verifyCredentials(creds *auth.Credentials) error {
	switch creds.Method {
	case auth.DirectAPIKey:
		return verifyDirectAPIKey(creds)
	case auth.SigV4:
		return verifySigV4(creds.OrgID, creds.Secret)
	default:
		return fmt.Errorf("unknown method: %s", creds.Method)
	}
}

// verifyDirectAPIKey tests Direct API Key connectivity
func verifyDirectAPIKey(creds *auth.Credentials) error {
	vdbClient := vdb.NewClientFromCredentials(creds)
	return vdbClient.VerifyAuth()
}

// verifySigV4 tests SigV4 authentication via token exchange, never a cached
// token: `info` and `vdb status` report whether the secret works now.
func verifySigV4(orgID, secret string) error {
	vdbClient := vdb.NewClient(orgID, secret)
	_, err := vdbClient.ExchangeToken()
	if err != nil {
		return fmt.Errorf("token exchange failed")
	}
	return nil
}

// commandGroups orders the root help into what a new user looks for first.
// Each top-level command is placed by name here rather than in its own file,
// so one table decides the layout. A command missing from it lands under
// "Additional Commands", and TestEveryRootCommandHasAGroup fails.
var commandGroups = []struct {
	group    cobra.Group
	commands []string
}{
	{cobra.Group{ID: "start", Title: "Get started:"}, []string{"auth", "env", "version", "update"}},
	{cobra.Group{ID: "scan", Title: "Scan:"}, []string{
		"scan", "sca", "sast", "secrets", "iac", "containers", "license", "malscan",
		"fix", "report", "ignore", "defend", "aibom", "cbom", "cdx", "bom", "vex",
		"analyze", "image", "attest",
	}},
	{cobra.Group{ID: "vdb", Title: "VDB:"}, []string{"vdb", "triage"}},
	{cobra.Group{ID: "platform", Title: "Platform:"}, []string{
		"upload", "gha", "tea", "config", "jail", "api", "surface", "package-firewall",
		"ai-firewall", "agent", "pix", "skills", "lsp",
	}},
}

// assignCommandGroups registers the help groups and places each top-level
// command in one. It runs once, after every file's init has added its command.
func assignCommandGroups() {
	if len(rootCmd.Groups()) > 0 {
		return
	}
	byName := map[string]string{}
	for _, g := range commandGroups {
		group := g.group
		rootCmd.AddGroup(&group)
		for _, name := range g.commands {
			byName[name] = g.group.ID
		}
	}
	for _, c := range rootCmd.Commands() {
		if id, ok := byName[c.Name()]; ok {
			c.GroupID = id
		}
	}
}

func Execute() error {
	assignCommandGroups()
	installHelp()
	// Suppress cobra's default error printing — we handle it in main.
	rootCmd.SilenceErrors = true
	rootCmd.SilenceUsage = true
	// Match `vulnesis version --short`, which prints the bare version.
	// Cobra's default template prefixes "vulnesis version ".
	rootCmd.SetVersionTemplate("{{.Version}}\n")
	reportRetiredEnv(os.Stderr, os.Args[1:])
	if err := checkUnknownSubcommand(rootCmd, os.Args[1:]); err != nil {
		notice.Error(os.Stderr, err)
		return err
	}
	migrateStateDirs()
	stopProfiles := startProfiles(os.Getenv("VULNESIS_PPROF_DIR"))
	err := rootCmd.Execute()
	stopProfiles()
	// No command may exit with background requests in flight.
	waitBackground()
	if err == nil {
		return nil
	}
	// PolicyBreachError (quality gate breach from scan) — caller handles messaging.
	if _, ok := err.(PolicyBreachError); ok {
		return err
	}
	// SeverityBreachError (license command) — caller handles messaging.
	if _, ok := err.(*SeverityBreachError); ok {
		return err
	}
	// JailVerdictError — `jail` has already rendered the full verdict block,
	// with the breached rules, their observed values and their thresholds.
	// Following that with "Error: repository is jailed" adds nothing and buries
	// the part the operator has to read. Usage and configuration failures do NOT
	// come through here: JailUsageError keeps the "Error:" prefix, because
	// nothing was rendered before it.
	if isJailVerdictError(err) {
		return err
	}
	// For all other errors, restore normal error reporting.
	notice.Error(os.Stderr, err)
	return err
}

// startupHooks runs before any command via cobra.OnInitialize.
func startupHooks() {
	verbose = verboseLevel > 0
	installCommandProgress()

	// Propagate verbose flag into vdb client (gates retry/backoff stderr chatter).
	vdb.Verbose = verbose

	// --api-url beats VULNESIS_API_URL and config.json api_url for every
	// client. Set on every run so an in-process rerun without it clears it.
	if strings.TrimSpace(apiURL) != "" {
		if _, err := vdb.ValidateBaseURL(apiURL); err != nil {
			notice.Error(os.Stderr, fmt.Errorf("--api-url: %w", err))
			os.Exit(2)
		}
	}
	vdb.SetBaseURLOverride(apiURL)

	// Initialize GA4 analytics (respects VULNESIS_NO_ANALYTICS / DO_NOT_TRACK / --no-analytics)
	dryRun := asksForDryRun(os.Args[1:])
	if noAnalytics || dryRun {
		os.Setenv("VULNESIS_NO_ANALYTICS", "1")
	}
	analytics.Init(version, string(config.DetectPlatform()))

	// Clean old versioned caches (fast, filesystem-only)
	go func() {
		if n, _ := cache.CleanOldCaches(version); n > 0 {
			suffix := "ies"
			if n == 1 {
				suffix = "y"
			}
			display.BesideProgress(func() {
				fmt.Fprintf(os.Stderr, "Cleaned %d old cache entr%s\n", n, suffix)
			})
		}
	}()

	// A language server is a daemon, not a command. It must not poll GitHub for
	// releases on a schedule the user never asked for, and the update advisory
	// it would print goes to a stream the editor is parsing as protocol.
	// The extension owns the CLI's lifecycle instead.
	// A hook is the same shape of thing: not a command a person ran, fired once
	// per tool call, and writing to a stream the host is parsing as protocol.
	if LSPActive() || AgentHookActive() || dryRun {
		return
	}

	// Both of these are for a person: skip them in CI.
	if config.DetectPlatform() != config.PlatformCLI {
		return
	}
	warnOldSettings(os.Stderr, os.Args[1:])

	// Update check: skip dev builds, or if checked recently
	if strings.Contains(version, "-dev") {
		return
	}
	if !update.ShouldCheckForUpdate() {
		return
	}

	startUpdateAdvisory(checkForUpdateMessage)
}

// asksForDryRun reads --dry-run from the arguments: the hooks above run before the command
// is known. A dry run sends no usage event and does not look for an update.
func asksForDryRun(args []string) bool {
	asked := false
	for _, a := range args {
		if a == "--" {
			break
		}
		if name, value, set := strings.Cut(a, "="); name == "--dry-run" {
			on, err := strconv.ParseBool(value)
			asked = !set || err == nil && on
		}
	}
	return asked
}

func init() {
	rootCmd.PersistentFlags().StringVar(&orgID, "org-id", "", "Organization ID (UUID) for Vulnesis operations")
	rootCmd.PersistentFlags().StringVar(&artifacts.FlagPath, "artifact-manifest", "", "Record every file this command writes in this JSON Lines manifest (also VULNESIS_ARTIFACT_MANIFEST)")
	rootCmd.PersistentFlags().BoolVar(&silent, "silent", false, "Suppress all log output, only print final result")
	rootCmd.PersistentFlags().CountVarP(&verboseLevel, "verbose", "v", "Show more detail: -v adds diagnostics (rate limits, cache status, auth notes) and per-advisory version checks; -vv adds the raw evidence")
	rootCmd.PersistentFlags().BoolVar(&noProgress, "no-progress", false, "Suppress progress indicators")
	rootCmd.PersistentFlags().BoolVar(&disableMemory, "disable-memory", false, "Disable memory file reads/writes. For users who do not use the Claude Code Plugin or for debugging. VDB commands will skip memory-related side effects when set.")
	rootCmd.PersistentFlags().BoolVar(&noAnalytics, "no-analytics", false, "Disable anonymous usage analytics")
	rootCmd.PersistentFlags().StringVar(&apiURL, "api-url", "", "VDB API base URL for every request (also VULNESIS_API_URL, or api_url in ~/.vulnesis/config.json, set by 'auth login --api-url')")
	rootCmd.CompletionOptions.DisableDefaultCmd = true
	cobra.OnInitialize(startupHooks)
}
