package cmd

// A rule in the scanned repository arrives with the code that it is about. Such a rule hides and
// names the finding, and the malware verdict (exit code and --block-malware) still counts it,
// unless the person or pipeline that runs the scan allows it. Nothing in the scanned tree can
// allow it.

import (
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

	"github.com/spf13/cobra"
	"github.com/vulnesis/cli/internal/notice"
	"github.com/vulnesis/cli/pkg/auth"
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
			fmt.Fprintf(w, "  malware gate cleared by a %s rule, as --%s or %s allows: %s\n", c.source, repositoryMalwareRulesFlag, repositoryMalwareRulesEnv, clearedLine(c))
		}
		return
	}
	res.held = repoCleared
	if len(convicting) == 0 {
		return
	}
	fmt.Fprintf(w, "  %d ignored finding(s) still count for the malware verdict. A rule in the repository hides a finding and does not clear the malware gate:\n", len(convicting))
	credentials := false
	for _, c := range convicting {
		fmt.Fprintf(w, "    %s\n", clearedLine(c))
		credentials = credentials || c.source == ignoredByOrganisation
	}
	if credentials {
		fmt.Fprintln(w, "  The organisation rules were read with the credentials in .vulnesis/credentials.json, which is part of the tree, so they do not clear it either.")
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
