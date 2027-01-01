package cmd

import (
	"context"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/vulnesis/cli/internal/scan"
	"github.com/vulnesis/cli/internal/usage"
	"github.com/vulnesis/cli/pkg/vdb"
)

// codeUsageLimit is the most time a scan spends on this. Past it, the findings say nothing about usage.
const codeUsageLimit = 30 * time.Second

// runCodeUsage says for each finding how far the project's own code goes with the package: it calls the function
// that the record names, it imports the package, or no import was seen. It is information for a person. It is not
// reachability: it sets no verdict, and no gate, status or urgency reads it.
func runCodeUsage(enriched []scan.EnrichedVuln, projectRoot string, w io.Writer) {
	if len(enriched) == 0 {
		return
	}
	if projectRoot == "" {
		projectRoot = "."
	}
	if info, err := os.Stat(projectRoot); err != nil || !info.IsDir() {
		return // one manifest was scanned, so there is no code to read
	}
	id := func(ev scan.EnrichedVuln) string { return ev.Ecosystem + "|" + ev.PackageName + "|" + ev.CveID }
	seen := make(map[string]bool, len(enriched))
	targets := make([]usage.Target, 0, len(enriched))
	for _, ev := range enriched {
		if seen[id(ev)] {
			continue
		}
		seen[id(ev)] = true
		t := usage.Target{ID: id(ev), Ecosystem: ev.Ecosystem, Package: ev.PackageName}
		if ev.AffectedSymbols != nil {
			t.Functions = ev.AffectedSymbols.Routines
		}
		targets = append(targets, t)
	}

	ctx, cancel := context.WithTimeout(context.Background(), codeUsageLimit)
	defer cancel()
	results, err := usage.Analyze(ctx, projectRoot, targets)
	if err != nil {
		if verbose {
			fmt.Fprintf(w, "  code usage: not checked: %v\n", err)
		}
		return
	}
	counts := map[string]int{}
	for i := range enriched {
		r := results[id(enriched[i])]
		level, at := "", ""
		switch r.Level {
		case usage.FunctionCalled:
			level = scan.UsageFunction
		case usage.Imported, usage.MethodNamed: // a method of that name on something unknown is no more than an import
			level = scan.UsageImported
		case usage.NoImport:
			level = scan.UsageNone
		}
		if len(r.Sites) > 0 && r.Level != usage.MethodNamed {
			at = fmt.Sprintf("%s:%d", r.Sites[0].File, r.Sites[0].Line)
		}
		enriched[i].CodeUsage, enriched[i].CodeUsageAt = level, at
		counts[level]++
	}
	if verbose {
		fmt.Fprintf(w, "  code usage: %d function used, %d imported, %d no import seen, %d not checked\n",
			counts[scan.UsageFunction], counts[scan.UsageImported], counts[scan.UsageNone], counts[""])
	}
}

// codeUsagePayloads is what the server stores with each finding. A finding that was not checked is sent too, so
// that an answer of an older scan does not stay.
func codeUsagePayloads(enriched []scan.EnrichedVuln, findingByKey map[string]vdb.CliFindingResult) []vdb.CliCodeUsagePayload {
	var out []vdb.CliCodeUsagePayload
	seen := map[string]bool{}
	for _, ev := range enriched {
		uuid := findingByKey[ev.CveID+"|"+ev.PackageName+"|"+ev.PackageVer].FindingUuid
		if uuid == "" || seen[uuid] {
			continue
		}
		seen[uuid] = true
		level := ev.CodeUsage
		if level == "" {
			level = "not_checked"
		}
		out = append(out, vdb.CliCodeUsagePayload{FindingUuid: uuid, Level: level, At: ev.CodeUsageAt})
	}
	return out
}
