package cmd

import (
	"fmt"
	"io"
	"os"
	"sort"
	"strconv"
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

	return clearedMalscanFinding{f, status, reason + ". The file was not changed.", source}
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
		fmt.Fprintf(w, "    %s in %s: %s rule. %s\n", shellWord(c.RuleID), where, c.source, printable(c.reason))
	}
}

// ignoredFindings is the cleared findings as the JSON output lists them.
func ignoredFindings(cleared []clearedMalscanFinding) []map[string]any {
	out := make([]map[string]any, 0, len(cleared))
	for _, c := range cleared {
		out = append(out, map[string]any{"ruleId": c.RuleID, "file": c.File, "line": c.StartLine, "reason": c.reason, "source": c.source, "fingerprint": c.Fingerprint})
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
	labels := maliciousPackages(res)
	for _, f := range res.Findings {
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
			if res.curationUnread && rec.Decision != nil && rec.Decision.Reason == curationReason {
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
