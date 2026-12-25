package vex

import (
	"regexp"
	"strings"

	"github.com/vulnesis/cli/internal/versions"
)

// versions.go decides whether the version of a finding is one a statement names.
//
// In doubt the finding stays open. Two versions in different spelling are one only
// where this CLI knows how the ecosystem writes them, and a range is only read where
// it knows the order. Everywhere else a version is compared as text.

// ordered are the ecosystems, by purl type, whose versions are compared as numbers.
// System packages are not among them: 1.2.3-10 and 1.2.3-4ubuntu1 have an order of
// their own. Neither are images and actions, whose tags move.
var ordered = map[string]bool{
	"npm": true, "cargo": true, "golang": true, "nuget": true, "hex": true, "pub": true,
	"swift": true, "pypi": true, "maven": true, "composer": true, "gem": true,
}

var (
	// partVersion is a version with fewer than three numbers.
	partVersion = regexp.MustCompile(`^v?\d+(\.\d+)?$`)
	// pypiVersion is a PEP 440 version without an epoch, a post or a dev release.
	pypiVersion = regexp.MustCompile(`(?i)^v?\d+(\.\d+)*((a|b|rc)\d+)?(\+[a-z0-9.]+)?$`)
	// pypiSpecial finds those in a range.
	pypiSpecial = regexp.MustCompile(`(?i)\d!\d|post|dev|rev`)
	// composerPatch is a Composer release after the one it is named for.
	composerPatch = regexp.MustCompile(`(?i)-?(p|pl|patch)\.?\d*$`)
	letters       = regexp.MustCompile(`(?i)[a-z]`)
)

// release reads a version that can be compared as numbers in its ecosystem.
func release(kind, version string) (versions.Version, bool) {
	none := versions.Version{}
	if !ordered[kind] {
		return none, false
	}
	switch kind {
	case "npm", "cargo":
		// "1" or "1.2" is a manifest's way to write 1.x or 1.2.x, not a release.
		if partVersion.MatchString(version) {
			return none, false
		}
	case "pypi":
		if !pypiVersion.MatchString(version) {
			return none, false
		}
	case "maven":
		// 31.1-jre comes after 31.1, and 1.0-alpha-1 before 1.0.
		if letters.MatchString(strings.TrimPrefix(version, "v")) || strings.Contains(version, "-") {
			return none, false
		}
	case "composer":
		if composerPatch.MatchString(version) {
			return none, false
		}
	}
	v, err := versions.Parse(version)
	if err != nil || v.Wildcard || v.SegWildcard {
		return none, false
	}
	return v, true
}

// sameVersion reports whether a finding's version is the one a statement names.
func sameVersion(kind, stated, found string) bool {
	if stated == "" || found == "" {
		return false
	}
	if stated == found {
		return true
	}
	a, okA := release(kind, stated)
	b, okB := release(kind, found)
	return okA && okB && sameRelease(a, b)
}

// sameRelease compares two versions as numbers. The order of versions leaves out what
// follows a "+", but 2.0.0+cpu and 2.0.0+cu118 are two packages.
func sameRelease(a, b versions.Version) bool {
	return versions.Compare(a, b) == 0 && a.Build == b.Build
}

// inRange reports whether a finding's version is inside a range.
func inRange(kind, expression, found string) bool {
	if strings.TrimSpace(expression) == "*" {
		return true
	}
	v, ok := release(kind, found)
	if !ok || kind == "pypi" && pypiSpecial.MatchString(expression) {
		return false
	}
	if kind == "maven" && (letters.MatchString(expression) || strings.Contains(expression, "-")) {
		return false
	}
	if kind == "pub" && v.Build != "" {
		return false // 1.0.0+1 comes after 1.0.0
	}
	set, err := versions.ParseRange(expression)
	if err != nil {
		return false
	}
	for _, r := range set.Ranges {
		inside := len(r.Constraints) > 0
		for _, c := range r.Constraints {
			inside = inside && satisfies(c, v)
		}
		if inside {
			return true
		}
	}
	return false
}

// satisfies reports whether a version and the release it leads to both meet a
// constraint. 2.0.0-beta.1 comes before 2.0.0, but a statement about everything below
// 2.0.0 is not about the beta of 2.0.0.
func satisfies(c versions.Constraint, v versions.Version) bool {
	if c.Version.SegWildcard {
		// 1.2.x stands for every 1.2 release.
		inside := versions.EqualExact(v, c.Version, versions.PseudoStrict)
		switch {
		case c.Op == versions.OpNeq:
			return !inside
		case c.Op == versions.OpEq || c.Op == versions.OpLte && inside:
			return inside && v.Prerelease == ""
		case c.Op == versions.OpGt && inside:
			return false
		}
	}
	final := v
	final.Prerelease, final.PrereleaseIDs, final.IsPseudo, final.Build = "", nil, false, ""
	order, finalOrder := versions.Compare(v, c.Version), versions.Compare(final, c.Version)
	switch c.Op {
	case versions.OpWildcard:
		return true
	case versions.OpEq:
		return sameRelease(c.Version, v)
	case versions.OpNeq:
		return order != 0 && finalOrder != 0
	case versions.OpLt:
		return order < 0 && finalOrder < 0
	case versions.OpLte:
		return order <= 0 && finalOrder <= 0
	case versions.OpGt:
		return order > 0 && finalOrder > 0
	case versions.OpGte:
		beginning := c.Version.Prerelease == "" && versions.Compare(c.Version, versions.Version{}) == 0
		return beginning || order >= 0 && finalOrder >= 0
	}
	return false
}
