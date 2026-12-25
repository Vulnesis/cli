package cmd

import (
	"fmt"
	"io"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/vulnesis/cli/internal/memory"
	"github.com/vulnesis/cli/internal/notice"
	"github.com/vulnesis/cli/internal/suppress"
	"github.com/vulnesis/malscan-engine/detect"
)

// clearedMalscanFinding is a malware finding that an ignore rule or curation removed from the
// result, and what the VEX statement about it says.
type clearedMalscanFinding struct {
	malscanFinding
	status string // OpenVEX status: not_affected | affected
	reason string
	source string // who cleared it: ignoredByRepository, ignoredByOrganisation or ignoredByCuration
	rule   string // the rule that hid it, by what it names; "" for curation
}

// Who cleared a finding. A repository rule comes with the code, so a pull request can bring its own.
const (
	ignoredByRepository   = "repository"
	ignoredByOrganisation = "organisation"
	ignoredByCuration     = "curation"
)

// malscanExtracted is the rule id of an indicator that was only taken from a package's text.
const malscanExtracted = "MALSCAN-DETECT"

// choiceIgnored marks a memory decision that an ignore rule or curation made, not a person who
// triaged the finding.
const choiceIgnored = "ignored"

// curationReason is why a finding that malware curation cleared is not reported.
const curationReason = "The malware indicator behind this finding was left out by malware curation. This is about the indicator only and does not say that the file is harmless. The file was not changed."

// ruleAnchors says which rule r is, by what it names.
func ruleAnchors(r suppress.Rule) string {
	var parts []string
	for _, p := range [][2]string{{"uuid", r.UUID}, {"rule", r.RuleID}, {"value", r.TargetValue}, {"finding", r.FindingID}, {"file", r.FilePath}, {"lines", r.LineRange}} {
		if p[1] != "" {
			parts = append(parts, p[0]+"="+p[1])
		}
	}
	return strings.Join(parts, " ")
}

// ignoredByRule states what a rule says about f. Only a rule that calls it a false positive
// claims that the file is harmless. Any other leaves it affected, with the rule as the action.
func ignoredByRule(f malscanFinding, r suppress.Rule) clearedMalscanFinding {
	status, reason := "affected", "Ignored by a rule"
	if r.Type == "false_positive" {
		status = "not_affected"
	}
	if r.Type != "" {
		reason += " (" + r.Type + ")"
	}
	if r.Reason != "" {
		reason += ": " + r.Reason
	}

	source := ignoredByRepository
	if r.Source == suppress.SourceRemote {
		source = ignoredByOrganisation
	}

	return clearedMalscanFinding{f, status, reason + ". The file was not changed.", source, ruleAnchors(r)}
}

func clearedFindings(cleared []clearedMalscanFinding) []malscanFinding {
	out := make([]malscanFinding, 0, len(cleared))
	for _, c := range cleared {
		out = append(out, c.malscanFinding)
	}

	return out
}

// printIgnored names each finding that an ignore rule hid. A rule file, a path and a reason are text
// from the scanned repository, so nothing in them can act in the terminal.
func printIgnored(w io.Writer, ignored []clearedMalscanFinding) {
	for _, c := range ignored {
		where := shellWord(c.File)
		if c.StartLine > 0 {
			where += ":" + strconv.Itoa(c.StartLine)
		}
		named := ""
		if c.rule != "" {
			named = " Rule: " + printable(c.rule)
		}
		fmt.Fprintf(w, "    %s in %s: %s rule. %s%s\n", shellWord(c.RuleID), where, c.source, printable(c.reason), named)
	}
}

// ignoredFindings is the cleared findings as the JSON output lists them.
func ignoredFindings(cleared []clearedMalscanFinding, held map[string]bool) []map[string]any {
	out := make([]map[string]any, 0, len(cleared))
	for _, c := range cleared {
		m := map[string]any{"ruleId": c.RuleID, "file": c.File, "line": c.StartLine, "reason": c.reason, "source": c.source, "fingerprint": c.Fingerprint}
		if held[c.Fingerprint] {
			m["countsForMalwareGate"] = true
		}
		out = append(out, m)
	}

	return out
}

// markIgnoredIOCs marks the indicators whose findings are all cleared. One that has no finding of
// its own was taken from the text of a package that was malware, and is marked when the clears
// left no malware in that file.
func markIgnoredIOCs(res *malscanResult) {
	type indicator struct{ file, value string }
	of := func(f malscanFinding) indicator {
		if f.RuleID == detect.KnownBadHashID {
			return indicator{f.File, f.Snippet}
		}

		return indicator{f.File, f.IOCValue}
	}
	left, badFile := map[indicator]bool{}, map[string]bool{}
	why, whyFile := map[indicator]string{}, map[string]string{}
	for _, c := range res.cleared {
		why[of(c.malscanFinding)], whyFile[c.File] = c.reason, c.reason
	}
	// A finding that still counts for the verdict keeps its indicator open.
	findings := gateFindings(res)
	labels := maliciousIn(findings)
	for _, f := range findings {
		left[of(f)] = true
		if labels[malwareLabel(f.Ecosystem, f.File)] {
			badFile[f.File] = true
		}
	}
	for i := range res.IOCs {
		key := indicator{res.IOCs[i].FilePath, res.IOCs[i].Value}
		reason, ok := why[key]
		if !ok && res.IOCs[i].RuleID == malscanExtracted && !badFile[key.file] {
			reason, ok = whyFile[key.file]
		}
		if ok && !left[key] {
			res.IOCs[i].Ignored, res.IOCs[i].IgnoredWhy = true, reason
		}
	}
}

// recordClearedMalscan writes the decision about each cleared finding to memory, takes back one
// whose rule is gone, and returns changes with both added.
func recordClearedMalscan(rootPath string, res *malscanResult, changes []memory.StateChange) []memory.StateChange {
	dir := vulnetixDirFor(rootPath)
	mem, err := memory.Load(dir)
	if err != nil || mem == nil {
		return changes
	}
	if mem.Findings == nil { // no memory.yaml, and it could not be saved
		mem.Findings = map[string]memory.FindingRecord{}
	}
	now := time.Now().UTC().Format(time.RFC3339)
	next := map[string]clearedMalscanFinding{}
	for _, c := range res.cleared {
		next[c.Fingerprint] = c
	}
	// The same finding can be left as well, from a second copy of a rule match.
	for _, f := range res.Findings {
		if rec, ok := mem.Findings[f.Fingerprint]; ok && rec.Decision != nil && rec.Decision.Choice == choiceIgnored {
			next[f.Fingerprint] = clearedMalscanFinding{malscanFinding: f, status: "affected"}
		} else {
			delete(next, f.Fingerprint)
		}
	}
	qualifyNotAffected(res, next)
	ids := make([]string, 0, len(next))
	for id := range next {
		ids = append(ids, id)
	}
	sort.Strings(ids)

	stated := map[string]memory.StateChange{}
	for _, id := range ids {
		c, rec := next[id], mem.Findings[id]
		if rec.Decision != nil && rec.Decision.Choice != choiceIgnored {
			continue // somebody triaged it, and that stands
		}
		if rec.Status == c.status && rec.Decision != nil && rec.Decision.Reason == c.reason {
			continue
		}
		change := memory.StateChange{
			CveID: id, Tool: memory.ToolMalscan, Package: rec.Package, Ecosystem: rec.Ecosystem,
			OldStatus: rec.Status, NewStatus: c.status, Comment: c.reason,
		}
		event := "ignored"
		rec.Status = c.status
		if c.reason == "" {
			change.Comment = "The rule that ignored this finding no longer applies"
			if res.curationUnread && rec.Decision != nil && strings.HasPrefix(rec.Decision.Reason, curationReason) {
				change.Comment = "The list of cleared indicators could not be read, so the finding is reported again"
			}
			event, rec.Decision = "ignore removed", nil
		} else {
			rec.Decision = &memory.Decision{Choice: choiceIgnored, Reason: c.reason, Date: now, Actor: "vulnesis malscan"}
		}
		rec.History = append(rec.History, memory.HistoryEntry{Date: now, Event: event, Detail: change.Comment})
		mem.Findings[id] = rec
		change.Finding = rec
		stated[id] = change
	}
	if len(stated) == 0 {
		return changes
	}
	if err := memory.Save(dir, mem); err != nil {
		notice.Warnf(os.Stderr, "could not update memory.yaml: %v", err)
	}
	// One statement per finding: ours replaces the reconciler's "reappeared".
	out := make([]memory.StateChange, 0, len(changes)+len(stated))
	for _, c := range changes {
		if _, ours := stated[c.CveID]; !ours {
			out = append(out, c)
		}
	}
	for _, id := range ids {
		if c, ok := stated[id]; ok {
			out = append(out, c)
		}
	}

	return out
}

// ruleInFile is what a malware VEX statement is about: the rule is the vulnerability and the file
// the product, so it speaks for every finding of that rule in that file.
type ruleInFile struct{ rule, file string }

// qualifyNotAffected lets "not_affected" stand only where it is true of everything the statement
// names: the file or package is known, and no other finding of the rule in that file is left.
func qualifyNotAffected(res *malscanResult, next map[string]clearedMalscanFinding) {
	left, unsettled := map[ruleInFile]bool{}, map[ruleInFile]bool{}
	held := heldFingerprints(res)
	for _, f := range res.Findings {
		left[ruleInFile{f.RuleID, f.File}] = true
	}
	for _, c := range res.cleared {
		if c.status != "not_affected" || held[c.Fingerprint] {
			unsettled[ruleInFile{c.RuleID, c.File}] = true
		}
	}
	for id, c := range next {
		if c.status != "not_affected" {
			continue
		}
		key := ruleInFile{c.RuleID, c.File}
		// A file outside the scan root is known by its bare name only.
		outside := (res.IncludeHome || res.IncludeSystem) && c.File != "" && !strings.Contains(c.File, "/")
		switch {
		case held[id]:
			// The gate does not accept the rule, so it is no proof either.
			c.status, c.reason = "under_investigation", c.reason+" The rule does not clear the malware gate."
		case left[key]:
			c.status, c.reason = "affected", c.reason+" Another finding of this rule in the same file is not ignored."
		case unsettled[key]:
			c.status, c.reason = "under_investigation", c.reason+" Another finding of this rule in the same file is not settled."
		case outside || (c.File == "" && c.Package == ""):
			c.status, c.reason = "under_investigation", c.reason+" The file or package cannot be named."
		}
		next[id] = c
	}
}

// dropUnqualifiedFixed leaves out a "fixed" statement while the same rule still has a finding in
// the same file, for one on another line or for another indicator.
func dropUnqualifiedFixed(res *malscanResult, changes []memory.StateChange) []memory.StateChange {
	there := map[ruleInFile]bool{}
	for _, f := range append(append([]malscanFinding(nil), res.Findings...), clearedFindings(res.cleared)...) {
		there[ruleInFile{f.RuleID, f.File}] = true
	}
	out := changes[:0]
	for _, c := range changes {
		var key ruleInFile
		if len(c.Finding.Aliases) > 0 {
			key.rule = c.Finding.Aliases[0]
		}
		if len(c.Finding.Locations) > 0 {
			key.file = c.Finding.Locations[0].File
		}
		if c.NewStatus == "fixed" && there[key] {
			continue
		}
		out = append(out, c)
	}
	return out
}
