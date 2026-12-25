package cmd

import (
	"encoding/json"

	"github.com/vulnesis/cli/internal/gitctx"
	"github.com/vulnesis/malscan-engine/curation"
)

// fetchMalwareCuration pulls the curation set from the backend (best-effort; empty set when
// unauthenticated or offline) and builds the engine curation.Set, so that a local malscan leaves
// out what a review left out. One organisation's mark does not drop a finding for another.
// unread says that the list was not fetched (no login, or the request failed), so nothing is known
// about what it clears.
func fetchMalwareCuration(git *gitctx.GitContext) (set *curation.Set, unread bool) {
	client := newCliClient()
	if client == nil {
		return curation.FromWire(curation.Wire{}), true
	}
	resp, err := client.CliMalwareCurationGet(envForCliWithGit(git))
	if err != nil || resp == nil {
		return curation.FromWire(curation.Wire{}), true
	}
	var w curation.Wire
	if raw, ok := resp.Data["curation"]; ok {
		if b, mErr := json.Marshal(raw); mErr == nil {
			_ = json.Unmarshal(b, &w)
		}
	}
	return curation.FromWire(w), false
}

// filterMalscanByCuration drops IOCs and findings whose indicator the server's curation set
// lists as left out after review. One organisation's mark does not drop a finding for another.
// Returns the number dropped.
func filterMalscanByCuration(res *malscanResult, set *curation.Set) int {
	if set == nil || set.Empty() || res == nil {
		return 0
	}
	dropped := 0

	iocs := res.IOCs[:0]
	for _, i := range res.IOCs {
		if set.IOCFalsePositive(i.Type, i.Value) {
			dropped++
			continue
		}
		iocs = append(iocs, i)
	}
	res.IOCs = iocs

	finds := res.Findings[:0]
	for _, f := range res.Findings {
		if f.IOCType != "" && set.IOCFalsePositive(f.IOCType, f.IOCValue) {
			dropped++
			res.cleared = append(res.cleared, clearedMalscanFinding{f, "under_investigation", curationReason, ignoredByCuration, ""})
			continue
		}
		finds = append(finds, f)
	}
	res.Findings = finds

	return dropped
}
