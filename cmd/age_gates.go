package cmd

import (
	"fmt"
	"io"
	"regexp"
	"strings"
	"time"

	"github.com/vulnesis/cli/internal/cdx"
	"github.com/vulnesis/cli/internal/notice"
	"github.com/vulnesis/cli/internal/scan"
	"github.com/vulnesis/cli/internal/versions"
	"github.com/vulnesis/cli/pkg/vdb"
)

// serverReleaseCap is how many releases of a package the server lists, the newest ones
// (cliInsightsMaxVersions in vdb-api).
const serverReleaseCap = 200

var pypiSeparators = regexp.MustCompile(`[-_.]+`)

// versionKey is the same for two spellings of one package version. PyPI takes Flask and
// flask, typing-extensions and typing_extensions for one package; NuGet and Packagist ignore
// case. In npm and Go, names that differ in case are different packages.
func versionKey(ecosystem, name, version string) string {
	eco := strings.ToLower(ecosystem)
	switch eco {
	case "pypi":
		name = pypiSeparators.ReplaceAllString(strings.ToLower(name), "-")
	case "nuget", "composer", "packagist":
		name = strings.ToLower(name)
	}
	version = scan.ComparableVersion(ecosystem, strings.TrimSpace(version))
	return strings.Join([]string{eco, name, version}, "\x00")
}

// eachVersion calls f once for every package version of a scan with the server's answer about
// it, empty when there is none. A tree can hold two versions of one package and each counts.
// Packages without a resolved version are left out: the report names them as unresolved.
func eachVersion(pkgs []scan.ScopedPackage, insights map[string]vdb.CliPackageInsight, f func(p scan.ScopedPackage, ins vdb.CliPackageInsight)) {
	// The server answers once for two spellings, under one of them.
	byKey := make(map[string]vdb.CliPackageInsight, len(insights))
	for _, ins := range insights {
		byKey[versionKey(ins.Ecosystem, ins.Name, ins.Version)] = ins
	}
	seen := map[string]bool{}
	for _, p := range pkgs {
		key := versionKey(p.Ecosystem, p.Name, p.Version)
		if seen[key] || p.Name == "" || !scan.IsResolvedVersion(p.Version) {
			continue
		}
		seen[key] = true
		ins, ok := insights[cdx.BuildLocalPurl(p.Name, p.Version, p.Ecosystem)]
		if !ok {
			ins = byKey[key]
		}
		f(p, ins)
	}
}

// versionLabel names a version in a message: redis@5.0.0 (npm, published 2026-12-23).
func versionLabel(p scan.ScopedPackage, more ...string) string {
	if p.Ecosystem != "" {
		more = append([]string{p.Ecosystem}, more...)
	}
	if len(more) == 0 {
		return p.Name + "@" + p.Version
	}
	return fmt.Sprintf("%s@%s (%s)", p.Name, p.Version, strings.Join(more, ", "))
}

// cooldownGate finds the versions published less than days ago, and those whose publish time
// the server does not know. The second kind does not breach the gate, but it was not checked
// either, and a release of today is the likeliest one to have no time yet.
func cooldownGate(pkgs []scan.ScopedPackage, insights map[string]vdb.CliPackageInsight, days int, now time.Time) (breach *GateBreach, notChecked []string) {
	cutoff := now.UTC().AddDate(0, 0, -days).UnixMilli()
	var young []string
	eachVersion(pkgs, insights, func(p scan.ScopedPackage, ins vdb.CliPackageInsight) {
		switch {
		case ins.PublishedAt == nil:
			notChecked = append(notChecked, versionLabel(p))
		case *ins.PublishedAt > cutoff:
			young = append(young, versionLabel(p, "published "+time.UnixMilli(*ins.PublishedAt).UTC().Format("2006-01-02")))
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

// versionLagGate finds the versions among the lag highest releases of their package, and those
// whose place among the releases is not known.
func versionLagGate(pkgs []scan.ScopedPackage, insights map[string]vdb.CliPackageInsight, lag int) (breach *GateBreach, notChecked []string) {
	var recent []string
	order := releaseOrder{}
	eachVersion(pkgs, insights, func(p scan.ScopedPackage, ins vdb.CliPackageInsight) {
		higher, unordered, listed := order.above(p.Ecosystem, p.Version, ins.LatestVersions)
		switch {
		case higher >= lag:
			// Behind enough, also when the list, which holds the newest
			// serverReleaseCap releases, no longer reaches back to it.
		case !listed || higher+unordered >= lag:
			notChecked = append(notChecked, versionLabel(p))
		default:
			of := fmt.Sprint(len(ins.LatestVersions))
			if len(ins.LatestVersions) >= serverReleaseCap {
				of += "+"
			}
			recent = append(recent, versionLabel(p, fmt.Sprintf("rank %d of %s", higher+1, of)))
		}
	})
	if len(recent) > 0 {
		breach = &GateBreach{
			Gate:  "version-lag",
			Count: len(recent),
			Message: fmt.Sprintf("--version-lag %d: %s within the %d highest %s: %s",
				lag, pluralise("dependency", len(recent)), lag, plural("release", lag), strings.Join(recent, ", ")),
		}
	}
	return breach, notChecked
}

// releaseOrder keeps the versions it has read: the releases of a large tree repeat.
type releaseOrder map[string]*versions.Version

// wordSegment is the first segment that starts with a letter, as in 1.0.0.RELEASE or 2.0.0.rc1.
var wordSegment = regexp.MustCompile(`\.([A-Za-z])`)

// read returns nil for a version that has no order, such as "nightly".
func (o releaseOrder) read(v string) *versions.Version {
	if got, ok := o[v]; ok {
		return got
	}
	s := v
	if m := wordSegment.FindStringIndex(s); m != nil {
		switch strings.ToLower(s[m[0]+1:]) {
		case "release", "final", "ga":
			s = s[:m[0]]
		default:
			if !strings.ContainsAny(s[:m[0]], "-+") {
				s = s[:m[0]] + "-" + s[m[0]+1:]
			}
		}
	}
	var out *versions.Version
	// 1.0.dev1 and the like are Python's own spelling, which Parse knows.
	if parsed, err := versions.Parse(v); err == nil {
		out = &parsed
	} else if parsed, err := versions.Parse(s); err == nil {
		out = &parsed
	}
	if out != nil && (out.Wildcard || out.SegWildcard) {
		out = nil
	}
	o[v] = out
	return out
}

// above counts the releases with a higher number than version, and those that cannot be ordered
// against it. listed is whether the releases hold it.
func (o releaseOrder) above(ecosystem, version string, releases []vdb.CliVersionStamp) (higher, unordered int, listed bool) {
	bare := func(v string) string { return strings.TrimPrefix(scan.ComparableVersion(ecosystem, v), "v") }
	installed := bare(version)
	at := o.read(installed)
	seen := make(map[string]bool, len(releases))
	for _, r := range releases {
		release := bare(r.Version)
		if seen[release] {
			continue
		}
		seen[release] = true
		if release == installed {
			listed = true
			continue
		}
		v := o.read(release)
		if at == nil || v == nil {
			unordered++
			continue
		}
		switch cmp := versions.Compare(*v, *at); {
		case cmp > 0:
			higher++
		case cmp == 0:
			listed = true
		}
	}
	return higher, unordered, listed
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
