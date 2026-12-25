package cmd

import (
	"strconv"

	"github.com/vulnesis/cli/internal/pipeline"
	"github.com/vulnesis/cli/pkg/vdb"
)

// gateControlFlags lists every gate in effect for a scan, breached or not, as the
// flags that ask for it. It is stored with the scan, so that a scan that passed
// still says what it was checked against. opts holds the values in effect, after
// the organisation's quality gate; eolSeverity is the grade at which an
// end-of-life finding fails the scan.
func gateControlFlags(opts pipeline.Options, eolSeverity string) []vdb.CliControlFlag {
	flags := []vdb.CliControlFlag{}
	add := func(on bool, flag, value string) {
		if on {
			flags = append(flags, vdb.CliControlFlag{Flag: flag, Value: value})
		}
	}
	add(opts.SeverityThreshold != "", "--severity", opts.SeverityThreshold)
	add(opts.ExploitThreshold != "", "--exploits", opts.ExploitThreshold)
	add(opts.VersionLag > 0, "--version-lag", strconv.Itoa(opts.VersionLag))
	add(opts.CooldownDays > 0, "--cooldown", strconv.Itoa(opts.CooldownDays))
	add(opts.BlockMalware, "--block-malware", "true")
	add(opts.BlockEOL, "--block-eol", "true")
	add(opts.BlockEOL && eolSeverity != "", "--block-eol-severity", eolSeverity)
	add(opts.BlockUnpinned, "--block-unpinned", "true")
	add(opts.FailOnUnprotected, "--fail-on", "unprotected")
	return flags
}
