package cmd

import (
	"cmp"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strconv"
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
	eco := canonicalEcosystem(ecosystem)
	switch eco {
	case "pypi":
		name = pypiSeparators.ReplaceAllString(strings.ToLower(name), "-")
	case "nuget", "packagist":
		name = strings.ToLower(name)
	}
	version = scan.ComparableVersion(ecosystem, strings.TrimSpace(version))
	return strings.Join([]string{eco, name, version}, "\x00")
}

// eachVersion calls f once for every package version of a scan with the server's answers about
// it: none, one, or one for each spelling of the name. A tree can hold two versions of one
// package and each counts. Packages without a resolved version are left out: the report names
// them as unresolved.
func eachVersion(pkgs []scan.ScopedPackage, insights map[string]vdb.CliPackageInsight, f func(p scan.ScopedPackage, answers []vdb.CliPackageInsight)) {
	answers := make(map[string][]vdb.CliPackageInsight, len(insights))
	for _, ins := range insights {
		key := versionKey(ins.Ecosystem, ins.Name, ins.Version)
		answers[key] = append(answers[key], ins)
	}
	seen := map[string]bool{}
	for _, p := range pkgs {
		key := versionKey(p.Ecosystem, p.Name, p.Version)
		if seen[key] || p.Name == "" || !scan.IsResolvedVersion(p.Version) {
			continue
		}
		seen[key] = true
		of := answers[key]
		if ins, ok := insights[cdx.BuildLocalPurl(p.Name, p.Version, p.Ecosystem)]; ok && len(of) == 0 {
			of = append(of, ins)
		}
		f(p, of)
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
	eachVersion(pkgs, insights, func(p scan.ScopedPackage, answers []vdb.CliPackageInsight) {
		var published *int64 // the latest one told
		for _, ins := range answers {
			if ins.PublishedAt != nil && (published == nil || *ins.PublishedAt > *published) {
				published = ins.PublishedAt
			}
		}
		switch {
		case published == nil:
			notChecked = append(notChecked, versionLabel(p))
		case *published > cutoff:
			young = append(young, versionLabel(p, "published "+time.UnixMilli(*published).UTC().Format("2006-01-02")))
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
	eachVersion(pkgs, insights, func(p scan.ScopedPackage, answers []vdb.CliPackageInsight) {
		behind, rank, of := false, 0, ""
		for _, ins := range answers {
			higher, unordered, listed := order.above(p.Ecosystem, p.Version, ins.LatestVersions)
			switch {
			case higher >= lag:
				// Behind enough, also when the list, which holds the newest
				// serverReleaseCap releases, no longer reaches back to it.
				behind = true
			case !listed || higher+unordered >= lag:
				// This answer does not say.
			case rank == 0 || higher < rank:
				rank, of = higher+1, fmt.Sprint(len(ins.LatestVersions))
				if len(ins.LatestVersions) >= serverReleaseCap {
					of += "+"
				}
			}
		}
		switch {
		case rank > 0:
			recent = append(recent, versionLabel(p, fmt.Sprintf("rank %d of %s", rank, of)))
		case !behind:
			notChecked = append(notChecked, versionLabel(p))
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
type releaseOrder map[releaseSpelling]release

type releaseSpelling struct {
	words, version string // words is the registry whose words count, if any
}

// release is one version, read the way its registry orders versions. Maven and Composer give
// meaning to words after the number (5.0.0.SP1 comes after 5.0.0.Final), so theirs are read
// into core, word and n; the others follow semver or PEP 440.
type release struct {
	known  bool
	semver versions.Version

	core []uint64
	word int // its place among releaseWords, or unknownWord
	n    uint64
}

// releaseWords orders the words each registry knows around a plain release, which is 0.
var releaseWords = map[string]map[string]int{
	"maven": {
		"alpha": -5, "a": -5, "beta": -4, "b": -4, "milestone": -3, "m": -3, "rc": -2, "cr": -2,
		"snapshot": -1, "": 0, "ga": 0, "final": 0, "release": 0, "sp": 1,
	},
	"packagist": {
		"dev": -6, "alpha": -5, "a": -5, "beta": -4, "b": -4, "rc": -2,
		"": 0, "stable": 0, "patch": 1, "pl": 1, "p": 1,
	},
}

// unknownWord is a word that says nothing about order, as jre7 in 42.2.5.jre7.
const unknownWord = 100

var (
	qualifiedVersion = regexp.MustCompile(`^(\d+(?:\.\d+)*)(?:[-._]?([a-z]+)[-.]?(\d*))?$`)
	leadingNumber    = regexp.MustCompile(`^\d+(?:\.\d+)*`)
)

// readQualified reads a version of a registry in releaseWords.
func readQualified(registry, v string) release {
	v, _, _ = strings.Cut(strings.ToLower(v), "+")
	out := release{word: unknownWord}
	number := leadingNumber.FindString(v)
	if m := qualifiedVersion.FindStringSubmatch(v); m != nil {
		// Maven takes a, b and m for alpha, beta and milestone only before a number.
		short := registry == "maven" && len(m[2]) == 1 && m[3] == ""
		if word, ok := releaseWords[registry][m[2]]; ok && !short {
			number, out.word = m[1], word
			out.n, _ = strconv.ParseUint(m[3], 10, 64)
		}
	}
	if number == "" {
		return release{}
	}
	for _, s := range strings.Split(number, ".") {
		n, err := strconv.ParseUint(s, 10, 64)
		if err != nil {
			return release{}
		}
		out.core = append(out.core, n)
	}
	for len(out.core) > 1 && out.core[len(out.core)-1] == 0 {
		out.core = out.core[:len(out.core)-1] // 1.0 is 1.0.0
	}
	out.known = true
	return out
}

// compare orders two releases that read has read the same way; ok is false when it cannot.
func (r release) compare(o release) (order int, ok bool) {
	if !r.known || !o.known {
		return 0, false
	}
	if r.core == nil {
		return versions.Compare(r.semver, o.semver), true
	}
	if c := slices.Compare(r.core, o.core); c != 0 {
		return c, true
	}
	if r.word == unknownWord || o.word == unknownWord {
		return 0, false
	}
	if c := cmp.Compare(r.word, o.word); c != 0 {
		return c, true
	}
	return cmp.Compare(r.n, o.n), true
}

// wordSegment is the first segment that starts with a letter, as in 2.0.0.rc1.
var wordSegment = regexp.MustCompile(`\.([A-Za-z])`)

// read reads a version of the ecosystem. One without an order, such as "nightly", is not known.
func (o releaseOrder) read(ecosystem, v string) release {
	at := releaseSpelling{version: v}
	if registry := canonicalEcosystem(ecosystem); releaseWords[registry] != nil {
		at.words = registry
	}
	if got, ok := o[at]; ok {
		return got
	}
	var out release
	if at.words != "" {
		out = readQualified(at.words, v)
	} else {
		s := v
		if m := wordSegment.FindStringIndex(s); m != nil && !strings.ContainsAny(s[:m[0]], "-+") {
			s = s[:m[0]] + "-" + s[m[0]+1:]
		}
		// 1.0.dev1 and the like are Python's own spelling, which Parse knows.
		parsed, err := versions.Parse(v)
		if err != nil {
			parsed, err = versions.Parse(s)
		}
		out = release{known: err == nil && !parsed.Wildcard && !parsed.SegWildcard, semver: parsed}
	}
	o[at] = out
	return out
}

// above counts the releases with a higher number than version, and those that cannot be ordered
// against it. listed is whether the releases hold it.
func (o releaseOrder) above(ecosystem, version string, releases []vdb.CliVersionStamp) (higher, unordered int, listed bool) {
	bare := func(v string) string { return strings.TrimPrefix(scan.ComparableVersion(ecosystem, v), "v") }
	installed := bare(version)
	at := o.read(ecosystem, installed)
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
		switch c, ok := o.read(ecosystem, release).compare(at); {
		case !ok:
			unordered++
		case c > 0:
			higher++
		case c == 0:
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
