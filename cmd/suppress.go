package cmd

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"
	"github.com/vulnesis/cli/internal/gitctx"
	"github.com/vulnesis/cli/internal/memory"
	"github.com/vulnesis/cli/internal/notice"
	"github.com/vulnesis/cli/internal/suppress"
	"github.com/vulnesis/cli/pkg/vdb"
)

// validSuppressionTypes is the shared vocabulary (kept in sync with the website
// src/shared/suppression.ts and the backend). rego_rule/nosec are machine
// sources; the rest are human triage outcomes.
var validSuppressionTypes = map[string]bool{
	"false_positive": true,
	"wont_fix":       true,
	"risk_accepted":  true,
	"mitigated":      true,
	"deferred":       true,
	"rego_rule":      true,
	"nosec":          true,
}

// suppressCmd — `vulnesis ignore` (alias `suppress`): manage "ignore" rules that
// persist as Suppression records (backend + .vulnesis/memory.yaml) and filter
// scanner findings before report output.
var suppressCmd = &cobra.Command{
	Use:     "ignore",
	Aliases: []string{"suppress"},
	Short:   "Manage suppression ('ignore') rules for scanner findings",
	Long: `Manage suppression rules that filter scanner findings before report output.

Rules are anchored by a rego rule id (the rego file id), a finding id
(CVE/vuln id), an inventory component value (--value: an algorithm/SPDX id,
certificate subject, model id or purl) or a file path — optionally narrowed to
a line. A rule is written to .vulnesis/memory.yaml, so it applies to this
repository once the file is committed. 'ignore add --scope org' also saves it
to your organisation's shared rule store (sign-in required), where it applies
to every scan of the repository by anyone in the organisation.

A rule applies on every branch. --branch records a branch on an org rule, and
the server applies it only on that branch; local matching ignores the branch.

Beyond the scanner families, --category crypto and --category ai skip matching
components during 'vulnesis cbom' and 'vulnesis aibom'; an ignored AI component
is also never shown in the Vulnesis console.`,
	PersistentPreRunE: func(cmd *cobra.Command, args []string) error {
		// Credentials optional: local memory.yaml still works offline.
		return resolveVDBCredentials(false)
	},
}

var suppressAddCmd = &cobra.Command{
	Use:   "add",
	Short: "Add a suppression rule",
	Long: `Add a suppression rule.

A rule for malware has to name the finding: --rule with --value (the matched indicator), or the
fingerprint of the finding. The scanner reports only the first matching line of a rule in a file,
so when that line is ignored, a later line of the same rule in the same file is not shown. Read the
whole file before you ignore a finding.

A malware rule from this repository hides and names the finding, and the malware gate still fails. An
organisation rule (--scope org) clears the gate. To let repository rules clear it, run the scan with
--allow-repository-malware-rules or VULNESIS_ALLOW_REPOSITORY_MALWARE_RULES=true.`,
	RunE: runSuppressAdd,
}

var suppressListCmd = &cobra.Command{
	Use:   "list",
	Short: "List suppression rules (local + remote)",
	RunE:  runSuppressList,
}

var suppressRemoveCmd = &cobra.Command{
	Use:   "remove",
	Short: "Deactivate a suppression rule",
	RunE:  runSuppressRemove,
}

var suppressSyncCmd = &cobra.Command{
	Use:   "sync",
	Short: "Pull remote suppression rules into .vulnesis/memory.yaml",
	RunE:  runSuppressSync,
}

func suppressResolveDir(cmd *cobra.Command) (rootPath, vulnetixDir string, git *gitctx.GitContext) {
	rootPath, _ = cmd.Flags().GetString("path")
	if rootPath == "" {
		rootPath = "."
	}
	if abs, err := filepath.Abs(rootPath); err == nil {
		rootPath = abs
	}
	vulnetixDir = filepath.Join(rootPath, ".vulnesis")
	git = gitctx.Collect(rootPath)
	return rootPath, vulnetixDir, git
}

func runSuppressAdd(cmd *cobra.Command, _ []string) error {
	_, vulnetixDir, git := suppressResolveDir(cmd)

	ruleID, _ := cmd.Flags().GetString("rule")
	findingID, _ := cmd.Flags().GetString("finding")
	targetValue, _ := cmd.Flags().GetString("value")
	filePath, _ := cmd.Flags().GetString("file")
	category, _ := cmd.Flags().GetString("category")
	sType, _ := cmd.Flags().GetString("type")
	reason, _ := cmd.Flags().GetString("reason")
	lineRange, _ := cmd.Flags().GetString("line-range")
	lineNumber, _ := cmd.Flags().GetInt("line")
	expiresIn, _ := cmd.Flags().GetInt("expires-in")
	scope, err := suppressScope(cmd)
	if err != nil {
		return err
	}

	if strings.TrimSpace(ruleID) == "" && strings.TrimSpace(findingID) == "" &&
		strings.TrimSpace(targetValue) == "" && strings.TrimSpace(filePath) == "" {
		return fmt.Errorf("one of --rule, --finding, --value or --file is required")
	}
	category, err = normalizeSuppressCategory(category)
	if err != nil {
		return err
	}
	if category == suppress.CategoryMalware {
		if err := validateMalwareRule(ruleID, findingID, targetValue, scope); err != nil {
			return err
		}
	}
	if err := validateLineRange(lineRange); err != nil {
		return err
	}
	// A bare --line is not an anchor of its own: without a file it would narrow
	// nothing, and silently ignoring it would look like it had taken effect.
	if lineNumber > 0 && strings.TrimSpace(filePath) == "" {
		return fmt.Errorf("--line needs --file: a line number only narrows a file anchor")
	}
	if lineNumber > 0 && strings.TrimSpace(lineRange) == "" {
		lineRange = strconv.Itoa(lineNumber)
	}
	if sType == "" {
		if ruleID != "" {
			sType = "rego_rule"
		} else {
			sType = "risk_accepted"
		}
	}
	if !validSuppressionTypes[sType] {
		return fmt.Errorf("--type %q is not valid (one of false_positive, wont_fix, risk_accepted, mitigated, deferred, rego_rule, nosec)", sType)
	}

	repoFullName := ""
	if git != nil {
		repoFullName = suppress.RepoFullName(git.RemoteURLs)
	}
	// No branch unless asked for: a rule written on a pull request branch named
	// that branch, and after the squash merge it did not apply on main
	// (Vulnesis/cli#427).
	branch, err := suppressBranch(cmd, git)
	if err != nil {
		return err
	}
	if scope == suppressScopeOrg && isUnauthenticatedScan() {
		return fmt.Errorf("--scope org saves the rule to your organisation and needs a sign-in; run 'vulnesis auth login', or leave --scope at local")
	}

	now := time.Now().Unix()
	var expiresAt int64
	if expiresIn > 0 {
		expiresAt = now + int64(expiresIn)*86400
	}

	rec := memory.SuppressionRecord{
		RuleID:             ruleID,
		Category:           category,
		Type:               sType,
		Reason:             reason,
		FindingID:          findingID,
		TargetValue:        targetValue,
		FilePath:           filePath,
		LineNumber:         lineNumber,
		LineRange:          lineRange,
		RepositoryFullName: repoFullName,
		Branch:             branch,
		CreatedAt:          now,
		ExpiresAt:          expiresAt,
		IsActive:           true,
		Origin:             "cli",
	}

	// An org rule goes to the backend first (best-effort) so the local copy can
	// carry the server uuid. A local rule makes no request at all: every
	// authenticated add used to be written org-wide, which made a repository's
	// acceptance apply to the whole organisation (Vulnesis/cli#432).
	shared := false
	if client := remoteSuppressionClient(); client != nil && scope == suppressScopeOrg {
		ctx, cancel := suppressRemoteContext(cmd)
		resp, err := client.CliSuppressionsSetWithContext(ctx, envForCliWithGit(git), toSetRequest(rec, expiresIn))
		cancel()
		if err != nil {
			notice.Warnf(os.Stderr, "could not save the rule to your organisation (%v); saved to .vulnesis/memory.yaml only", err)
		} else {
			shared = true
			if resp != nil {
				if sup, ok := resp.Data["suppression"].(map[string]any); ok {
					if id, _ := sup["uuid"].(string); id != "" {
						rec.UUID = id
					}
				}
			}
		}
	}

	mem, err := memory.Load(vulnetixDir)
	if err != nil {
		return err
	}
	mem.UpsertSuppression(rec)
	if err := memory.Save(vulnetixDir, mem); err != nil {
		return err
	}

	if shared {
		fmt.Printf("Suppression rule added (%s) to .vulnesis/memory.yaml and your organisation.\n", suppressAnchorLabel(rec))
	} else {
		fmt.Printf("Suppression rule added (%s) to .vulnesis/memory.yaml. Commit the file to apply it for everyone scanning this repository.\n", suppressAnchorLabel(rec))
	}
	if category == suppress.CategoryMalware && !shared {
		fmt.Printf("A malware rule in the repository hides the finding but does not clear the malware gate, unless the scan is run with --%s or %s=true. --scope org saves it to your organisation.\n", repositoryMalwareRulesFlag, repositoryMalwareRulesEnv)
	}
	return nil
}

const (
	suppressScopeLocal = "local"
	suppressScopeOrg   = "org"
)

// suppressRemoteTimeout bounds each request to the organisation's rule store,
// retries included. The client's own timeout is 180s and it retries gateway
// errors, so 'ignore add' could hang for minutes on a slow backend
// (Vulnesis/cli#432).
var suppressRemoteTimeout = 15 * time.Second

func suppressRemoteContext(cmd *cobra.Command) (context.Context, context.CancelFunc) {
	return context.WithTimeout(cmdContextFor(cmd), suppressRemoteTimeout)
}

// suppressScope reads --scope: local (memory.yaml only) or org (memory.yaml
// and the organisation's shared rule store).
func suppressScope(cmd *cobra.Command) (string, error) {
	scope, _ := cmd.Flags().GetString("scope")
	switch strings.ToLower(strings.TrimSpace(scope)) {
	case "", suppressScopeLocal:
		return suppressScopeLocal, nil
	case suppressScopeOrg, "organisation", "organization":
		return suppressScopeOrg, nil
	default:
		return "", fmt.Errorf("invalid --scope %q: must be local or org", scope)
	}
}

// suppressBranch reads --branch. Empty means every branch; "." means the
// branch checked out now.
func suppressBranch(cmd *cobra.Command, git *gitctx.GitContext) (string, error) {
	branch, _ := cmd.Flags().GetString("branch")
	branch = strings.TrimSpace(branch)
	if branch != "." {
		return branch, nil
	}
	if git == nil || git.CurrentBranch == "" {
		return "", fmt.Errorf("--branch=. needs a git checkout on a branch")
	}
	return git.CurrentBranch, nil
}

// remoteSuppressionClient returns a client for the organisation's shared rule
// store, or nil for an unauthenticated run. Without a credential the client
// falls back to the embedded community key, one organisation shared by every
// anonymous caller: a rule written with it hid findings for every other
// community user, and the rules read with it were theirs (43 of them hid a
// real MD5 from cbom). So an unauthenticated run reads and writes local
// memory.yaml only, and every remote read or write needs a real credential.
func remoteSuppressionClient() *vdb.Client {
	if isUnauthenticatedScan() {
		return nil
	}
	return newCliClient()
}

// suppressCategories are the --category values 'ignore add' documents.
var suppressCategories = []string{"sast", "secrets", "iac", "container", "sca", "license", "malware", "crypto", "ai"}

// normalizeSuppressCategory lower-cases a --category and refuses one no
// scanner reports, which would make a rule that never matches anything.
func normalizeSuppressCategory(c string) (string, error) {
	c = strings.ToLower(strings.TrimSpace(c))
	if c == "containers" {
		c = "container"
	}
	if c == "" || slices.Contains(suppressCategories, c) {
		return c, nil
	}
	return "", fmt.Errorf("invalid --category %q: must be one of %s", c, strings.Join(suppressCategories, ", "))
}

// validateMalwareRule refuses a malware rule that names no finding.
func validateMalwareRule(ruleID, findingID, value, scope string) error {
	finding, value := strings.TrimSpace(findingID), strings.TrimSpace(value)
	switch {
	case finding != "" && !malscanFingerprint.MatchString(finding):
		return fmt.Errorf("--finding takes the fingerprint of a malware finding; for a matched indicator give --rule and --value")
	case finding != "" && value == "" && scope == suppressScopeOrg:
		return fmt.Errorf("an organisation rule for malware needs --value: give the fingerprint there")
	case finding == "" && (value == "" || strings.TrimSpace(ruleID) == "" && !malscanFingerprint.MatchString(value)):
		return fmt.Errorf("a malware rule has to name the finding: give --rule and --value with the matched indicator, or --value with the fingerprint")
	}

	return nil
}

// malscanFingerprint is what fingerprint() makes.
var malscanFingerprint = regexp.MustCompile(`^[0-9a-fA-F]{32}$`)

// validateLineRange accepts a line ("12") or an inclusive range ("10-14").
// The matcher ignores a range it cannot parse, so a typo would silently
// widen the rule to the whole file.
func validateLineRange(spec string) error {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return nil
	}
	lo, hi, isRange := strings.Cut(spec, "-")
	start, err := strconv.Atoi(strings.TrimSpace(lo))
	bad := err != nil || start < 1
	if isRange {
		end, err := strconv.Atoi(strings.TrimSpace(hi))
		bad = bad || err != nil || end < start
	}
	if bad {
		return fmt.Errorf("invalid --line-range %q: want a line or an inclusive range such as 10-14", spec)
	}
	return nil
}

func toSetRequest(rec memory.SuppressionRecord, ignoreDays int) vdb.CliSuppressionSetRequest {
	return vdb.CliSuppressionSetRequest{
		Action:             "create",
		RuleID:             suppressAnchorID(rec),
		Category:           rec.Category,
		SuppressionType:    rec.Type,
		Reason:             rec.Reason,
		TargetValue:        rec.TargetValue,
		FilePath:           rec.FilePath,
		LineNumber:         rec.LineNumber,
		LineRange:          rec.LineRange,
		RepositoryFullName: rec.RepositoryFullName,
		BranchName:         rec.Branch,
		IgnoreDays:         ignoreDays,
	}
}

func runSuppressList(cmd *cobra.Command, _ []string) error {
	_, vulnetixDir, git := suppressResolveDir(cmd)
	now := time.Now().Unix()

	mem, err := memory.Load(vulnetixDir)
	if err != nil {
		return err
	}

	// The uuid is printed because it is the only handle `ignore remove` accepts
	// for a rule with no rego-rule or finding anchor — an inventory rule was
	// otherwise impossible to remove from the CLI at all.
	tw := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
	fmt.Fprintln(tw, "SOURCE\tACTIVE\tTYPE\tCATEGORY\tANCHOR\tFILE\tREASON\tUUID")
	for _, s := range mem.Suppressions {
		fmt.Fprintf(tw, "local\t%v\t%s\t%s\t%s\t%s\t%s\t%s\n",
			s.IsActive && (s.ExpiresAt == 0 || s.ExpiresAt > now), s.Type, suppressCategoryLabel(s.Category), suppressKeyLabel(s.RuleID, s.FindingID, s.TargetValue), s.FilePath, suppTruncate(s.Reason, 40), s.UUID)
	}

	if isUnauthenticatedScan() {
		fmt.Fprintln(os.Stderr, "note: not signed in; showing local rules only. Run 'vulnesis auth login' to see your organisation's rules.")
	}
	if client := remoteSuppressionClient(); client != nil {
		req := vdb.CliSuppressionsGetRequest{ActiveOnly: false}
		if git != nil {
			req.RepositoryFullName = suppress.RepoFullName(git.RemoteURLs)
		}
		ctx, cancel := suppressRemoteContext(cmd)
		resp, err := client.CliSuppressionsGetWithContext(ctx, envForCliWithGit(git), req)
		cancel()
		if err == nil && resp != nil {
			for _, s := range resp.Data.Suppressions {
				// A rule a VexSource made is listed under its owner and by the
				// vulnerability it is about: it has no rule id, and the source, not
				// this command, is where it changes.
				origin, anchor := "remote", suppressKeyLabel(s.RuleID, s.FindingUUID, s.TargetValue)
				if s.VexSourceUUID != "" {
					origin, anchor = "VexSource/"+s.Source, suppressKeyLabel("", s.VulnerabilityID, s.ProductPurl)
					if s.ProductPurl != "" {
						anchor = s.VulnerabilityID + " " + s.ProductPurl
					}
				}
				fmt.Fprintf(tw, "%s\t%v\t%s\t%s\t%s\t%s\t%s\t%s\n",
					origin, s.IsActive, s.SuppressionType, suppressCategoryLabel(s.Category), anchor, s.FilePath, suppTruncate(s.Reason, 40), s.UUID)
			}
		} else if err != nil {
			notice.Warnf(os.Stderr, "could not fetch remote rules (%v)", err)
		}
	}
	return tw.Flush()
}

func runSuppressRemove(cmd *cobra.Command, _ []string) error {
	_, vulnetixDir, git := suppressResolveDir(cmd)
	uuid, _ := cmd.Flags().GetString("uuid")
	ruleID, _ := cmd.Flags().GetString("rule")
	findingID, _ := cmd.Flags().GetString("finding")
	targetValue, _ := cmd.Flags().GetString("value")
	anchorID := ruleID
	if anchorID == "" {
		anchorID = findingID
	}
	if anchorID == "" {
		// An inventory rule has neither a rego rule id nor a CVE, so --value is
		// the handle it was created with and the one it must be removable by.
		anchorID = targetValue
	}
	if uuid == "" && anchorID == "" {
		return fmt.Errorf("--uuid, --rule, --finding or --value is required")
	}
	repoFullName := ""
	if git != nil {
		repoFullName = suppress.RepoFullName(git.RemoteURLs)
	}
	scope, err := suppressScope(cmd)
	if err != nil {
		return err
	}

	mem, err := memory.Load(vulnetixDir)
	if err != nil {
		return err
	}
	// Capture the server uuids before deactivating: the remote endpoint keys on
	// uuid or ruleId, and an inventory rule has no ruleId — without the uuids
	// the local rule would go quiet while the org-wide one stayed in force.
	remoteUUIDs := mem.MatchingSuppressionUUIDs(uuid, anchorID, repoFullName)

	// The organisation's store is touched only for a rule that lives there: one
	// whose local copy carries a server uuid, one named by uuid (local-only
	// rules have none), or any rule with --scope org. Removing a local rule
	// makes no request.
	var client *vdb.Client
	if scope == suppressScopeOrg || len(remoteUUIDs) > 0 || uuid != "" {
		client = remoteSuppressionClient()
	}

	// A rule a VexSource made is not this command's to remove: the source's next
	// refresh would put it back, and removing it here would hide where it
	// really comes from. Say so before touching anything.
	var owned map[string]vdb.CliSuppression
	if client != nil {
		owned = vexOwnedRules(cmd, client, git)
	}
	if r, ok := owned[uuid]; ok && uuid != "" {
		return vexOwnedError(r)
	}
	// A memory.yaml written by a CLI that synced every remote rule can hold a
	// VexSource's rule under a local copy; the copy goes, the source's rule stays.
	kept := remoteUUIDs[:0:0]
	leftOwned := false
	for _, id := range remoteUUIDs {
		if r, ok := owned[id]; ok {
			leftOwned = true
			fmt.Fprintf(os.Stderr, "note: %s\n", vexOwnedError(r))
			continue
		}
		kept = append(kept, id)
	}
	remoteUUIDs = kept
	n := mem.DeactivateSuppression(uuid, anchorID, repoFullName)
	if err := memory.Save(vulnetixDir, mem); err != nil {
		return err
	}

	if client != nil {
		reason, _ := cmd.Flags().GetString("reason")
		if len(remoteUUIDs) == 0 && !leftOwned {
			remoteUUIDs = []string{uuid}
		}
		for _, id := range remoteUUIDs {
			ctx, cancel := suppressRemoteContext(cmd)
			_, err := client.CliSuppressionsSetWithContext(ctx, envForCliWithGit(git), vdb.CliSuppressionSetRequest{
				Action:             "deactivate",
				UUID:               id,
				RuleID:             anchorID,
				RepositoryFullName: repoFullName,
				DeactivatedReason:  reason,
			})
			cancel()
			if err != nil {
				notice.Warnf(os.Stderr, "could not deactivate remotely (%v)", err)
			}
		}
	}
	fmt.Printf("Deactivated %d local rule(s).\n", n)
	return nil
}

func runSuppressSync(cmd *cobra.Command, _ []string) error {
	_, vulnetixDir, git := suppressResolveDir(cmd)
	client := remoteSuppressionClient()
	if client == nil {
		return fmt.Errorf("authentication required to sync remote rules; run 'vulnesis auth login'")
	}
	req := vdb.CliSuppressionsGetRequest{ActiveOnly: false}
	if git != nil {
		req.RepositoryFullName = suppress.RepoFullName(git.RemoteURLs)
	}
	ctx, cancel := suppressRemoteContext(cmd)
	resp, err := client.CliSuppressionsGetWithContext(ctx, envForCliWithGit(git), req)
	cancel()
	if err != nil {
		return fmt.Errorf("fetch remote rules: %w", err)
	}
	remote := resp.Data.Suppressions

	mem, err := memory.Load(vulnetixDir)
	if err != nil {
		return err
	}
	skippedVex := 0
	for _, s := range remote {
		// A VexSource's rules are the source's, and the scan reads them from
		// Vulnetix each run; a local copy would only be one more thing to go
		// stale, and `ignore remove` could not take it away.
		if s.VexSourceUUID != "" {
			skippedVex++
			continue
		}
		mem.UpsertSuppression(memory.SuppressionRecord{
			UUID:               s.UUID,
			RuleID:             s.RuleID,
			Category:           s.Category,
			Type:               s.SuppressionType,
			Reason:             s.Reason,
			TargetValue:        s.TargetValue,
			FilePath:           s.FilePath,
			LineNumber:         s.LineNumber,
			LineRange:          s.LineRange,
			RepositoryFullName: s.RepositoryFullName,
			Branch:             s.BranchName,
			CreatedAt:          s.CreatedAt,
			ExpiresAt:          s.ExpiresAt,
			IsActive:           s.IsActive,
		})
	}
	if err := memory.Save(vulnetixDir, mem); err != nil {
		return err
	}
	fmt.Printf("Synced %d remote rule(s) into %s.\n", len(remote)-skippedVex, filepath.Join(vulnetixDir, "memory.yaml"))
	if skippedVex > 0 {
		fmt.Printf("Left %d rule(s) owned by a VexSource where they are; a scan reads them from Vulnesis.\n", skippedVex)
	}
	return nil
}

// suppressCategoryLabel renders a rule's category for the `ignore list` table.
// An uncategorised rule matches on its other anchors alone, which is worth
// showing as such rather than as blank space.
func suppressCategoryLabel(category string) string {
	if category == "" {
		return "any"
	}
	return category
}

// suppressKeyLabel names the anchor a rule is written against, for the `ignore
// list` table. Inventory rules (crypto/ai) carry neither a rego rule id nor a
// finding id, so without the value arm every one of them listed as "—" and the
// table could not tell them apart.
func suppressKeyLabel(ruleID, findingID, targetValue string) string {
	if ruleID != "" {
		return ruleID
	}
	if findingID != "" {
		return findingID
	}
	if targetValue != "" {
		return targetValue
	}
	return "—"
}

// suppressAnchorID is the id the server anchors a suppression to. There is one
// field on the wire (`ruleId`) and two locally: a rego rule id for SAST-style
// rules and a CVE for SCA/license/malware ones. Both are matched server-side
// against Finding.findingId, which holds whichever of the two that finding
// carries — so a finding-anchored rule must travel in the same field. Sending
// only RuleID left a `--finding CVE-…` rule on the server with no anchor at
// all, which suppressed nothing and listed with an em dash where its id belongs.
func suppressAnchorID(rec memory.SuppressionRecord) string {
	if rec.RuleID != "" {
		return rec.RuleID
	}
	return rec.FindingID
}

func suppressAnchorLabel(rec memory.SuppressionRecord) string {
	switch {
	case rec.RuleID != "":
		return "rule " + rec.RuleID
	case rec.FindingID != "":
		return "finding " + rec.FindingID
	case rec.TargetValue != "":
		return "value " + rec.TargetValue
	default:
		return "file " + rec.FilePath
	}
}

func suppTruncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n-1] + "…"
}

func init() {
	for _, c := range []*cobra.Command{suppressAddCmd, suppressListCmd, suppressRemoveCmd, suppressSyncCmd} {
		c.Flags().String("path", ".", "Repository path to scope the rule to")
	}
	suppressAddCmd.Flags().String("rule", "", "Rego rule id to suppress (the rego file id)")
	suppressAddCmd.Flags().String("finding", "", "Finding id (CVE/vuln id) to suppress; for malware the fingerprint")
	suppressAddCmd.Flags().String("value", "", "Value to ignore: algorithm/SPDX id, certificate subject, model id or purl; for malware the matched indicator (with --rule) or the fingerprint")
	suppressAddCmd.Flags().String("file", "", "File path to suppress findings in")
	suppressAddCmd.Flags().String("category", "", "Scanner category (sast|secrets|iac|container|sca|license|malware|crypto|ai)")
	suppressAddCmd.Flags().String("type", "", "Suppression type (false_positive|wont_fix|risk_accepted|mitigated|deferred|rego_rule|nosec)")
	suppressAddCmd.Flags().String("reason", "", "Human-readable reason")
	suppressAddCmd.Flags().String("line-range", "", "Line range within the file (e.g. 10-14)")
	suppressAddCmd.Flags().Int("line", 0, "Single line within the file to narrow the rule to (requires --file)")
	suppressAddCmd.Flags().Int("expires-in", 0, "Auto-expire the rule after N days (0 = never)")
	suppressAddCmd.Flags().String("scope", suppressScopeLocal, "Where the rule applies: local (.vulnesis/memory.yaml, this repository) or org (also your organisation's shared rule store; needs sign-in)")
	suppressAddCmd.Flags().String("branch", "", "Branch an org rule applies on (\".\" for the current branch); empty applies on every branch")
	suppressRemoveCmd.Flags().String("scope", suppressScopeLocal, "local deactivates memory.yaml rules (and their org copies, if they have one); org also deactivates matching org rules by rule id")

	suppressRemoveCmd.Flags().String("uuid", "", "Suppression uuid to deactivate")
	suppressRemoveCmd.Flags().String("rule", "", "Deactivate rules matching this rego rule id")
	suppressRemoveCmd.Flags().String("finding", "", "Deactivate rules matching this finding id (CVE/vuln id)")
	suppressRemoveCmd.Flags().String("value", "", "Deactivate inventory rules matching this component value")
	suppressRemoveCmd.Flags().String("reason", "", "Reason for deactivation")

	suppressCmd.AddCommand(suppressAddCmd, suppressListCmd, suppressRemoveCmd, suppressSyncCmd)
	rootCmd.AddCommand(suppressCmd)
}

// vexOwnedRules maps the uuid of each rule a VexSource owns to the rule, for
// git's repository. Best effort: a server that cannot be reached, or one that
// predates the VEX fields, gives none, and the server refuses such a
// deactivation itself.
func vexOwnedRules(cmd *cobra.Command, client *vdb.Client, git *gitctx.GitContext) map[string]vdb.CliSuppression {
	req := vdb.CliSuppressionsGetRequest{ActiveOnly: false}
	if git != nil {
		req.RepositoryFullName = suppress.RepoFullName(git.RemoteURLs)
	}
	ctx, cancel := suppressRemoteContext(cmd)
	defer cancel()
	resp, err := client.CliSuppressionsGetWithContext(ctx, envForCliWithGit(git), req)
	if err != nil || resp == nil {
		return nil
	}
	owned := map[string]vdb.CliSuppression{}
	for _, s := range resp.Data.Suppressions {
		if s.VexSourceUUID != "" {
			owned[s.UUID] = s
		}
	}
	return owned
}

// vexOwnedError says that a rule belongs to a VexSource and where to change it.
func vexOwnedError(s vdb.CliSuppression) error {
	what := s.VulnerabilityID
	if s.ProductPurl != "" {
		what += " for " + s.ProductPurl
	}
	src := "VexSource/" + s.Source
	if s.SourceType != "" {
		src += " (" + s.SourceType + ")"
	}
	return fmt.Errorf("the rule for %s belongs to %s and cannot be removed here: change or remove the statement at the source, or the VexSource, and the next refresh follows", what, src)
}
