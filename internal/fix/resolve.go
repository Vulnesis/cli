package fix

import (
	"fmt"
	"slices"
	"strings"

	"github.com/vulnesis/cli/pkg/vdb"
)

type TargetDecision struct {
	Skipped bool
	Reason  string
	// Note is set when the target was chosen by a different route than the
	// strategy asked for, so the caller can print one line saying so.
	Note string
	// Cause says why there is no target, for a caller that acts on it.
	Cause SkipCause
	// Safety says what is known about a target that nothing cleared.
	Safety Safety
}

// SkipCause is why a package has no target. The zero value is every other reason, such as a version
// that is already installed.
type SkipCause int

const (
	// SkipNoneClean: the server checked versions, and every one of them has findings.
	SkipNoneClean SkipCause = iota + 1
	// SkipNoAnswer: the server said nothing about any version. Nothing was checked.
	SkipNoAnswer
	// SkipUnavailable: the server said that it could not check the package.
	SkipUnavailable
	// SkipMalware: the version to pick is marked as malware.
	SkipMalware
	// SkipNotCompared: the server listed versions without findings, but none that can be ordered here.
	SkipNotCompared
)

// Safety is what is known about the target.
type Safety int

const (
	// SafetyStated: the server chose the target, or listed it without findings.
	SafetyStated Safety = iota
	// SafetyFindings: the server listed findings for the target.
	SafetyFindings
	// SafetyNotCleared: the server answered for the package and did not clear the target.
	SafetyNotCleared
	// SafetyUnknown: the server gave no answer.
	SafetyUnknown
)

// MarkedMalware reports a version that the server marked as malware.
func MarkedMalware(safe []vdb.CliSafeHarbourVersion, version string) bool {
	version = normalizeVersion(version)
	return version != "" && slices.ContainsFunc(safe, func(s vdb.CliSafeHarbourVersion) bool {
		return s.IsMalware && normalizeVersion(s.Version) == version
	})
}

func malwareReason(version string) string {
	return "version " + version + " is marked as malware"
}

// findingsOf reads what the server listed for a version: its findings, "" when it has none, and
// whether it is listed at all.
func findingsOf(version string, safe []vdb.CliSafeHarbourVersion) (string, bool) {
	for _, s := range safe {
		if normalizeVersion(s.Version) != normalizeVersion(version) {
			continue
		}
		var has []string
		if s.VulnerabilityCount > 0 {
			has = append(has, count(s.VulnerabilityCount, "known vulnerability", "known vulnerabilities"))
		}
		if s.ExploitCount > 0 {
			has = append(has, count(s.ExploitCount, "known exploit", "known exploits"))
		}
		return strings.Join(has, " and "), true
	}
	return "", false
}

// advisoryFixSafety is what the user has to know about a version that only the advisories name as the
// fix, or "" when the server listed it without findings.
func advisoryFixSafety(target string, safe []vdb.CliSafeHarbourVersion) string {
	switch has, listed := findingsOf(target, safe); {
	case has != "":
		return target + " has " + has
	case listed:
		return ""
	case len(safe) == 0:
		return "no safety check was available for " + target
	default:
		return target + " is not among the versions that the server checked"
	}
}

// newestReleaseSafety says what is known about the newest release when no pick of the server covers it.
func newestReleaseSafety(target string, safe []vdb.CliSafeHarbourVersion, summary *vdb.CliSafeHarbourSummary) (Safety, string) {
	if has, listed := findingsOf(target, safe); has != "" {
		return SafetyFindings, target + " is the newest release and has " + has
	} else if listed {
		return SafetyStated, ""
	}
	if len(safe) == 0 && (summary == nil || summary.Picks == nil && summary.Recommendation == nil) {
		return SafetyUnknown, "no safety check was available for " + target + "; it is the newest release"
	}
	note := target + " is the newest release; the server did not clear it"
	if summary != nil && summary.Picks != nil {
		if why := summary.Picks.Reasons[string(StrategyLatest)]; why != "" {
			note += " (" + why + ")"
		}
	}
	return SafetyNotCleared, note
}

func count(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}

// noRollingSetNote is what a rolling run says when the server gave it no set to
// pick from and the stable logic stood in.
const noRollingSetNote = "server did not return a rolling set; using stable"

// ResolveInsight is ResolveTarget for what the server says about one package. When the server could not
// check the versions there is no target: the newest one may be affected or malware.
func ResolveInsight(current string, strategy Strategy, ins *vdb.CliPackageInsight, maxMajorBump int) (string, TargetDecision) {
	if why := ins.SafeHarbourUnavailable; why != "" {
		if why == "too-many-records" {
			why = "it has too many vulnerability records to read"
		}
		return "", TargetDecision{Skipped: true, Cause: SkipUnavailable, Reason: "the versions of this package could not be checked: " + why}
	}
	return ResolveTarget(current, strategy, ins.LatestVersions, ins.SafeVersions, ins.SafeHarbour, maxMajorBump)
}

func ResolveTarget(current string, strategy Strategy, latest []vdb.CliVersionStamp, safe []vdb.CliSafeHarbourVersion, summary *vdb.CliSafeHarbourSummary, maxMajorBump int) (string, TargetDecision) {
	current = normalizeVersion(current)
	target := serverPick(strategy, summary)
	var note string
	safety := SafetyStated
	if target == "" {
		if strategy == StrategyRolling {
			note = noRollingSetNote
			if summary != nil && summary.Picks != nil {
				note = "no rolling target"
				if why := summary.Picks.Reasons[string(StrategyRolling)]; why != "" {
					note += " (" + why + ")"
				}
				note += "; using stable"
			}
		}
		target = localPick(current, strategy, latest, safe)
		if strategy == StrategyLatest && target != "" {
			safety, note = newestReleaseSafety(target, safe, summary)
		}
	}
	if target == "" && summary != nil {
		if summary.Recommendation != nil {
			target = normalizeVersion(summary.Recommendation.Version)
		}
		if target == "" && len(summary.RecommendedVersions) > 0 {
			target = normalizeVersion(summary.RecommendedVersions[0])
		}
	}
	skip := func(reason string) (string, TargetDecision) {
		return "", TargetDecision{Skipped: true, Reason: reason, Note: note}
	}
	if target == "" {
		_, decision := skip("no Safe-Harbour fix version available: none of the versions checked is free of known vulnerabilities and malware")
		decision.Cause = SkipNoneClean
		if !slices.ContainsFunc(safe, func(s vdb.CliSafeHarbourVersion) bool { return s.Version != "" }) {
			decision.Reason, decision.Cause = "no Safe-Harbour fix version available: no version was checked", SkipNoAnswer
		} else if slices.ContainsFunc(safe, isUsableSafeVersion) {
			decision.Reason, decision.Cause = "no Safe-Harbour fix version available: the clean versions could not be compared", SkipNotCompared
		}
		return "", decision
	}
	// Whoever chose it. There is no second choice: what else is safe is then in doubt, too.
	if MarkedMalware(safe, target) {
		return "", TargetDecision{Skipped: true, Cause: SkipMalware, Reason: malwareReason(target)}
	}
	if current != "" && normalizeVersion(target) == current {
		return skip(fmt.Sprintf("target %s is already installed", target))
	}
	if current != "" && lessThan(target, current) {
		return skip(fmt.Sprintf("target %s would downgrade from %s", target, current))
	}
	if maxMajorBump >= 0 && current != "" {
		curMajor, okCur := majorOf(current)
		tgtMajor, okTarget := majorOf(target)
		if okCur && okTarget && int(tgtMajor-curMajor) > maxMajorBump {
			if maxMajorBump == 0 {
				return skip(fmt.Sprintf("target %s is a new major version and the major-version cap is 0", target))
			}
			return skip(fmt.Sprintf("target %s crosses more than %d major version(s)", target, maxMajorBump))
		}
	}
	return target, TargetDecision{Note: note, Safety: safety}
}

// serverPick reads the version the server chose for the strategy, or "" when
// the server sent no picks (an older server) or could not make this one.
func serverPick(strategy Strategy, summary *vdb.CliSafeHarbourSummary) string {
	if summary == nil || summary.Picks == nil {
		return ""
	}
	p := summary.Picks
	switch strategy {
	case StrategyLatest:
		return normalizeVersion(p.Latest)
	case StrategySafest:
		return normalizeVersion(p.Safest)
	case StrategyRolling:
		return normalizeVersion(p.RollingTarget)
	default:
		return normalizeVersion(p.Stable)
	}
}

// localPick derives the target from the ranked safe versions, for a server that
// sent no picks or left this one empty. Rolling has no local equivalent and
// uses the stable logic.
func localPick(current string, strategy Strategy, latest []vdb.CliVersionStamp, safe []vdb.CliSafeHarbourVersion) string {
	switch strategy {
	case StrategyLatest:
		if len(latest) > 0 {
			if v := normalizeVersion(latest[0].Version); v != "" {
				return v
			}
		}
		return newestSafeVersion(safe)
	case StrategySafest:
		return safestVersion(safe)
	default:
		return stableVersion(current, safe)
	}
}

func stableVersion(current string, safe []vdb.CliSafeHarbourVersion) string {
	candidates := safeVersionStrings(safe, true)
	for _, v := range sortableVersions(candidates, true) {
		if current == "" || greaterOrEqual(v, current) {
			return v
		}
	}
	return newestSafeVersion(safe)
}

func newestSafeVersion(safe []vdb.CliSafeHarbourVersion) string {
	candidates := safeVersionStrings(safe, true)
	sorted := sortableVersions(candidates, false)
	if len(sorted) == 0 {
		return ""
	}
	return sorted[0]
}

func safestVersion(safe []vdb.CliSafeHarbourVersion) string {
	var best vdb.CliSafeHarbourVersion
	found := false
	for _, s := range safe {
		if !isUsableSafeVersion(s) {
			continue
		}
		if !found || s.SafeHarbourScore > best.SafeHarbourScore || (s.SafeHarbourScore == best.SafeHarbourScore && lessThan(best.Version, s.Version)) {
			best = s
			found = true
		}
	}
	if !found {
		return ""
	}
	return normalizeVersion(best.Version)
}

func safeVersionStrings(safe []vdb.CliSafeHarbourVersion, usableOnly bool) []string {
	out := make([]string, 0, len(safe))
	for _, s := range safe {
		if usableOnly && !isUsableSafeVersion(s) {
			continue
		}
		if s.Version != "" {
			out = append(out, s.Version)
		}
	}
	return out
}

func isUsableSafeVersion(s vdb.CliSafeHarbourVersion) bool {
	return s.Version != "" && !s.IsMalware && s.VulnerabilityCount == 0 && s.ExploitCount == 0
}
