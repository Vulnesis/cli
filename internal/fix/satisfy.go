package fix

import (
	"sort"

	semver "github.com/Masterminds/semver/v3"

	manifest "github.com/Vulnesis/vdb-manifest"

	vers "github.com/vulnesis/cli/internal/versions"
)

// Satisfies reports whether version satisfies an npm-style constraint
// (^, ~, ranges) via Masterminds/semver.
//
// NOTE: Masterminds constraints EXCLUDE prerelease versions unless the
// constraint itself contains one (">= 1.0.0" does not match "1.2.0-beta").
// That posture is acceptable here because Satisfies is only used for
// fix-version SELECTION (picking an upgrade target); it must never be used
// for affected-status determination — that lives in internal/versions,
// where prereleases are included in vulnerability ranges.
//
// The implementation is shared with the server through
// github.com/Vulnesis/vdb-manifest.
func Satisfies(version, constraint string) bool {
	return manifest.Satisfies(version, constraint)
}

// BestInRange returns the highest candidate that satisfies constraint, or "".
func BestInRange(candidates []string, constraint string) string {
	return manifest.BestInRange(candidates, constraint)
}

// NormalizeVersion is the spelling that versions are compared in: "2.1.0" for Go's "v2.1.0".
func NormalizeVersion(v string) string { return normalizeVersion(v) }

func normalizeVersion(v string) string {
	return vers.Normalize(v)
}

func sortableVersions(input []string, asc bool) []string {
	out := make([]string, 0, len(input))
	for _, raw := range input {
		v := normalizeVersion(raw)
		if _, err := semver.NewVersion(v); err == nil {
			out = append(out, v)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		vi, _ := semver.NewVersion(out[i])
		vj, _ := semver.NewVersion(out[j])
		if asc {
			return vi.LessThan(vj)
		}
		return vj.LessThan(vi)
	})
	return out
}

func majorOf(v string) (int64, bool) {
	parsed, err := semver.NewVersion(normalizeVersion(v))
	if err != nil {
		return 0, false
	}
	return int64(parsed.Major()), true
}

func lessThan(a, b string) bool {
	va, errA := semver.NewVersion(normalizeVersion(a))
	vb, errB := semver.NewVersion(normalizeVersion(b))
	return errA == nil && errB == nil && va.LessThan(vb)
}

func greaterOrEqual(a, b string) bool {
	va, errA := semver.NewVersion(normalizeVersion(a))
	vb, errB := semver.NewVersion(normalizeVersion(b))
	return errA == nil && errB == nil && !va.LessThan(vb)
}
