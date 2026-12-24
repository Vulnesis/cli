package cmd

import (
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/vulnesis/cli/internal/cdx"
	"github.com/vulnesis/cli/internal/notice"
	"github.com/vulnesis/cli/internal/scan"
	"github.com/vulnesis/cli/internal/update"
	"github.com/vulnesis/cli/pkg/vdb"
)

// eachVersion calls f once for every package version of a scan with the server's answer about
// it, empty when there is none. A tree can hold two versions of one package and each counts.
// Packages without a resolved version are left out: the report names them as unresolved.
func eachVersion(pkgs []scan.ScopedPackage, insights map[string]vdb.CliPackageInsight, f func(label string, p scan.ScopedPackage, ins vdb.CliPackageInsight)) {
	unresolved := map[string]bool{}
	for _, n := range unresolvedPackageNames(pkgs) {
		unresolved[n] = true
	}
	seen := map[string]bool{}
	for _, p := range pkgs {
		purl := cdx.BuildLocalPurl(p.Name, p.Version, p.Ecosystem)
		if seen[purl] || p.Version == "" || unresolved[p.Name+"@"+p.Version] {
			continue
		}
		seen[purl] = true
		f(p.Name+"@"+p.Version, p, insights[purl])
	}
}

// cooldownGate finds the versions published less than days ago, and those whose publish time
// the server does not know. The second kind does not breach the gate, but it was not checked
// either, and a release of today is the likeliest one to have no time yet.
func cooldownGate(pkgs []scan.ScopedPackage, insights map[string]vdb.CliPackageInsight, days int, now time.Time) (breach *GateBreach, notChecked []string) {
	cutoff := now.UTC().AddDate(0, 0, -days).UnixMilli()
	var young []string
	eachVersion(pkgs, insights, func(label string, _ scan.ScopedPackage, ins vdb.CliPackageInsight) {
		switch {
		case ins.PublishedAt == nil:
			notChecked = append(notChecked, label)
		case *ins.PublishedAt > cutoff:
			young = append(young, fmt.Sprintf("%s (published %s)", label, time.UnixMilli(*ins.PublishedAt).UTC().Format("2006-01-02")))
		}
	})
	if len(young) > 0 {
		breach = &GateBreach{
			Gate:  "cooldown",
			Count: len(young),
			Message: fmt.Sprintf("--cooldown %d: %s published within the last %d %s: %s",
				days, pluralise("dependency", len(young)), days, plural("day", days), strings.Join(young, ", ")),
		}
	}
	return breach, notChecked
}

// versionLagGate finds the versions among the lag newest releases of their package, and those
// that the server's list of releases does not hold.
func versionLagGate(pkgs []scan.ScopedPackage, insights map[string]vdb.CliPackageInsight, lag int) (breach *GateBreach, notChecked []string) {
	var recent []string
	eachVersion(pkgs, insights, func(label string, p scan.ScopedPackage, ins vdb.CliPackageInsight) {
		rank, of := releaseRank(p.Version, ins.LatestVersions)
		switch {
		case rank == 0:
			notChecked = append(notChecked, label)
		case rank <= lag:
			recent = append(recent, fmt.Sprintf("%s (rank %d of %d)", label, rank, of))
		}
	})
	if len(recent) > 0 {
		breach = &GateBreach{
			Gate:  "version-lag",
			Count: len(recent),
			Message: fmt.Sprintf("--version-lag %d: %s within the %d most recent %s: %s",
				lag, pluralise("dependency", len(recent)), lag, plural("release", lag), strings.Join(recent, ", ")),
		}
	}
	return breach, notChecked
}

// releaseRank is the place of version among the releases, newest first and counted from 1. It
// is 0 when the list does not hold the version.
func releaseRank(version string, releases []vdb.CliVersionStamp) (rank, of int) {
	installed, err := update.ParseVersion(strings.TrimPrefix(version, "v"))
	if err != nil {
		return 0, len(releases)
	}
	recs := make([]vdb.VersionRecord, 0, len(releases))
	for _, s := range releases {
		recs = append(recs, vdb.VersionRecord{Version: s.Version})
	}
	for i, rec := range sortVersionsDesc(recs) {
		if v, err := update.ParseVersion(strings.TrimPrefix(rec.Version, "v")); err == nil && v.Compare(installed) == 0 {
			return i + 1, len(recs)
		}
	}
	return 0, len(recs)
}

// noteNotChecked says which versions a gate could not judge, and why.
func noteNotChecked(w io.Writer, gate, why string, labels []string) {
	if len(labels) == 0 {
		return
	}
	const most = 10
	list, more := labels, ""
	if len(labels) > most {
		list, more = labels[:most], fmt.Sprintf(" and %d more", len(labels)-most)
	}
	notice.Warnf(w, "%s did not check %s, %s: %s%s", gate, pluralise("dependency", len(labels)), why, strings.Join(list, ", "), more)
}
