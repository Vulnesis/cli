package cmd

// A rule in the scanned repository arrives with the code that it is about. Such a rule hides and
// names the finding, and the malware verdict (exit code and --block-malware) still counts it,
// unless the person or pipeline that runs the scan allows it. Nothing in the scanned tree can
// allow it.

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

	"github.com/spf13/cobra"
	"github.com/vulnesis/cli/internal/cdx"
	"github.com/vulnesis/cli/internal/notice"
	"github.com/vulnesis/cli/internal/scan"
	"github.com/vulnesis/cli/internal/suppress"
	"github.com/vulnesis/cli/pkg/auth"
	"github.com/vulnesis/cli/pkg/vdb"
)

// repositoryRulesClearMalwareGateByDefault is what applies when neither the flag nor the
// environment variable says otherwise.
const repositoryRulesClearMalwareGateByDefault = false

const (
	repositoryMalwareRulesFlag = "allow-repository-malware-rules"
	repositoryMalwareRulesEnv  = "VULNESIS_ALLOW_REPOSITORY_MALWARE_RULES"
)

func addRepositoryMalwareRulesFlag(cmd *cobra.Command) {
	cmd.Flags().Bool(repositoryMalwareRulesFlag, repositoryRulesClearMalwareGateByDefault,
		"Let an ignore rule in the scanned repository clear the malware gate (also "+repositoryMalwareRulesEnv+"=true). Without it such a rule hides the finding and the gate still fails; an organisation rule clears it")
}

// repositoryRulesClearMalwareGate reads the setting from the invoking command line, else the
// environment. It is never read from a file.
func repositoryRulesClearMalwareGate(cmd *cobra.Command) bool {
	if cmd != nil && cmd.Flags().Changed(repositoryMalwareRulesFlag) {
		allowed, _ := cmd.Flags().GetBool(repositoryMalwareRulesFlag)
		return allowed
	}
	raw := strings.TrimSpace(os.Getenv(repositoryMalwareRulesEnv))
	if raw == "" {
		return repositoryRulesClearMalwareGateByDefault
	}
	allowed, err := strconv.ParseBool(raw)
	if err != nil {
		notice.Warnf(os.Stderr, "ignoring %s: it is not true or false", repositoryMalwareRulesEnv)
		return repositoryRulesClearMalwareGateByDefault
	}
	return allowed
}

// projectCredentials reports whether the credentials come from .vulnesis/credentials.json in the
// working directory. That file is part of the tree, and it chooses whose organisation rules are read.
func projectCredentials() bool {
	return strings.Contains(auth.CredentialSource(), "project")
}

// convictingFindings are those of list that are part of what makes a package malware, judged
// together with the findings that no rule touched.
func convictingFindings(res *malscanResult, list []clearedMalscanFinding) []clearedMalscanFinding {
	malicious := maliciousIn(append(append([]malscanFinding(nil), res.Findings...), clearedFindings(list)...))
	var out []clearedMalscanFinding
	for _, c := range list {
		if convicts(c.malscanFinding, malicious) {
			out = append(out, c)
		}
	}
	return out
}

// gateFindings are what the malware verdict is about: the findings that are left, and those
// hidden by a rule that may not clear the gate.
func gateFindings(res *malscanResult) []malscanFinding {
	return append(append([]malscanFinding(nil), res.Findings...), clearedFindings(res.held)...)
}

// holdMalwareGate keeps the findings that a rule may not clear in res.held. repoCleared are the
// findings that only a rule from the repository (or from its credentials) removed. It says on w
// what that means for the verdict.
func holdMalwareGate(w io.Writer, res *malscanResult, repoCleared []clearedMalscanFinding) {
	if len(repoCleared) == 0 {
		return
	}
	convicting := convictingFindings(res, repoCleared)
	if res.repoRulesClearGate {
		for _, c := range convicting {
			by := "a repository rule"
			switch c.source {
			case ignoredByOrganisation:
				by = "an organisation rule read with the credentials in the tree"
			case ignoredByCuration:
				by = "a review entry read with the credentials in the tree"
			}
			fmt.Fprintf(w, "  malware gate cleared by %s, as --%s or %s allows: %s\n", by, repositoryMalwareRulesFlag, repositoryMalwareRulesEnv, clearedLine(c))
		}
		return
	}
	res.held = repoCleared
	if len(convicting) == 0 {
		return
	}
	fmt.Fprintf(w, "  %d ignored finding(s) still count for the malware verdict. What hides them comes with the tree and does not clear the malware gate:\n", len(convicting))
	credentials := false
	for _, c := range convicting {
		fmt.Fprintf(w, "    %s\n", clearedLine(c))
		credentials = credentials || c.source != ignoredByRepository
	}
	if credentials {
		fmt.Fprintln(w, "  The organisation rules and review entries were read with the credentials in .vulnesis/credentials.json, which is part of the tree, so they do not clear it.")
	}
	fmt.Fprintf(w, "  An organisation rule clears it ('vulnesis ignore add --scope org', needs a sign-in). Or allow repository rules where the scan is run: --%s or %s=true.\n", repositoryMalwareRulesFlag, repositoryMalwareRulesEnv)
}

// clearedLine names a cleared finding and the rule that hid it.
func clearedLine(c clearedMalscanFinding) string {
	where := shellWord(c.File)
	if c.StartLine > 0 {
		where += ":" + strconv.Itoa(c.StartLine)
	}
	line := shellWord(c.RuleID) + " in " + where
	if c.rule != "" {
		line += " (rule " + printable(c.rule) + ")"
	}
	return line
}

func heldFingerprints(res *malscanResult) map[string]bool {
	out := map[string]bool{}
	for _, c := range res.held {
		out[c.Fingerprint] = true
	}
	return out
}

// The rest is the same decision for the packages that an advisory flags as malicious, which
// --block-malware on `scan` and `sca` also reads. An ignore rule or a VEX document hides such a
// finding from the report. What comes with the tree does not take it from the gate.

// heldMaliciousVulns are the malicious findings that an ignore rule hides and that still count:
// those only a repository's rule covers (in the tree, or uploaded from a repository), and all of them when the rules were read with the
// credentials in the tree.
func heldMaliciousVulns(w io.Writer, vulns []scan.EnrichedVuln, set *suppress.Set, allowed bool) []scan.EnrichedVuln {
	var held []scan.EnrichedVuln
	for _, v := range vulns {
		if !v.IsMalicious {
			continue
		}
		m := suppress.Finding{Category: "sca", FindingID: v.CveID, FilePath: v.SourceFile}
		r, org := set.MatchOrganisation(m)
		if org && !projectCredentials() {
			continue
		}
		if !org {
			var ok bool
			if r, ok = set.Match(m); !ok {
				continue
			}
		}
		if allowed {
			fmt.Fprintf(w, "  malware gate cleared by an ignore rule from the tree, as --%s or %s allows: %s in %s (rule %s)\n",
				repositoryMalwareRulesFlag, repositoryMalwareRulesEnv, shellWord(v.PackageName), shellWord(v.SourceFile), printable(ruleAnchors(r)))
			continue
		}
		held = append(held, v)
	}
	return held
}

// vexClosedMalicious are the malicious findings of before that the VEX pass took out of after,
// and that the trusted statements alone (--vex on the command line, and the organisation's) do
// not take out.
func vexClosedMalicious(before, after []scan.EnrichedVuln, trusted *VEXPassResult) []scan.EnrichedVuln {
	left := map[string]bool{}
	for _, v := range after {
		left[maliciousKey(v)] = true
	}
	var closed []scan.EnrichedVuln
	for _, v := range before {
		if v.IsMalicious && !left[maliciousKey(v)] {
			closed = append(closed, v)
		}
	}
	return filterVEXSuppressed(closed, trusted)
}

// noteVEXClearedMalicious names each malicious package that a clearer takes from the gate, with
// the clearer, and returns the findings it named. stays are the findings that still count.
func noteVEXClearedMalicious(w io.Writer, clearers []gateClearer, bom []byte, before, stays []scan.EnrichedVuln, insights []vdb.CliPackageInsight) map[string]bool {
	failing := map[string]bool{}
	for _, v := range stays {
		if v.IsMalicious {
			failing[v.PackageName] = true
		}
	}
	for _, i := range insights {
		if i.IsMalicious {
			failing[i.Name] = true
		}
	}
	named := map[string]bool{}
	for _, c := range clearers {
		var copied cdx.BOM
		if json.Unmarshal(bom, &copied) != nil {
			break
		}
		opts := c.pass
		opts.BOM = &copied
		pass, err := runVEXPass(opts)
		if err != nil {
			continue
		}
		var candidates []scan.EnrichedVuln
		for _, v := range before {
			if v.IsMalicious && !failing[v.PackageName] {
				candidates = append(candidates, v)
			}
		}
		left := map[string]bool{}
		for _, v := range filterVEXSuppressed(candidates, pass) {
			left[maliciousKey(v)] = true
		}
		for _, v := range candidates {
			if key := maliciousKey(v); !left[key] {
				named[key] = true
				fmt.Fprintf(w, "  malware gate cleared by %s: %s (%s)\n", c.label, shellWord(v.PackageName), shellWord(v.CveID))
			}
		}
	}
	return named
}

func maliciousKey(v scan.EnrichedVuln) string {
	return v.CveID + "\x00" + v.Ecosystem + "\x00" + v.PackageName + "\x00" + v.PackageVer + "\x00" + v.SourceFile
}

// noteHeldMalicious says which packages still fail --block-malware although they are hidden.
// Those that the server's package verdict flags fail it whatever a rule says, and are left out.
func noteHeldMalicious(w io.Writer, held []scan.EnrichedVuln, insights []vdb.CliPackageInsight) {
	flagged := map[string]bool{}
	for _, i := range insights {
		if i.IsMalicious {
			flagged[i.Name] = true
		}
	}
	var names []string
	for _, v := range held {
		if !flagged[v.PackageName] {
			flagged[v.PackageName] = true
			names = append(names, shellWord(v.PackageName))
		}
	}
	if len(names) == 0 {
		return
	}
	fmt.Fprintf(w, "  Hidden by an ignore rule or a VEX statement that does not clear the gate, and still failing --block-malware: %s\n", strings.Join(names, ", "))
	fmt.Fprintf(w, "  An organisation rule clears it. So does a --vex document or a console VexSource of type git, urls, tea or s3, unless an ignore rule in the repository hides the finding too. Or allow what comes with the tree, where the scan is run: --%s or %s=true.\n",
		repositoryMalwareRulesFlag, repositoryMalwareRulesEnv)
}
