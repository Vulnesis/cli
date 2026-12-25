package fix

import (
	"fmt"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	manifest "github.com/Vulnesis/vdb-manifest"
	"github.com/vulnesis/cli/internal/cdx"
	"github.com/vulnesis/cli/internal/scan"
	"github.com/vulnesis/cli/pkg/vdb"
)

type Strategy string

const (
	StrategyLatest  Strategy = "latest"
	StrategySafest  Strategy = "safest"
	StrategyStable  Strategy = "stable"
	StrategyRolling Strategy = "rolling"
)

// validStrategies is the one list the validator, the flag help and the shell
// completion read, in the order they are shown.
var validStrategies = []Strategy{StrategySafest, StrategyStable, StrategyLatest, StrategyRolling}

// ValidStrategies returns the accepted strategy names.
func ValidStrategies() []string {
	out := make([]string, len(validStrategies))
	for i, s := range validStrategies {
		out[i] = string(s)
	}
	return out
}

// StrategyList renders the names for help and error text: "a, b, c or d".
func StrategyList() string {
	names := ValidStrategies()
	return strings.Join(names[:len(names)-1], ", ") + " or " + names[len(names)-1]
}

type FixMethod string

const (
	MethodDirectBump    FixMethod = "direct-bump"
	MethodOverride      FixMethod = "override"
	MethodParentUpdate  FixMethod = "parent-update"
	MethodParentUpgrade FixMethod = "parent-upgrade"
)

type Options struct {
	Strategy     Strategy
	MaxMajorBump int
	Manifest     string
	Yes          bool
	PathExplicit bool
	// Root is the scan root that a finding's SourceFile is relative to. The
	// manifest check reads some files to classify them (an arbitrarily named
	// requirements file, CMakeLists.txt, package.yaml, compose YAML) and
	// matches others by their path (CI pipelines); without it the relative
	// path was read from the working directory, so a fix run from elsewhere
	// classified whatever file of that name the working directory held.
	Root string
}

// SafeVersionRejection records why a candidate Safe-Harbour version could not
// be used as an autofix target (vuln count, exploit count, or malware flag).
type SafeVersionRejection struct {
	Version   string
	VulnCount int
	ExplCount int
	IsMalware bool
}

type FixCandidate struct {
	PackageName      string
	Ecosystem        string
	CurrentVer       string
	SourceFile       string
	IsDirect         bool
	ParentName       string
	ParentRange      string
	ParentTarget     string // resolved parent version for a parent-upgrade (npm only)
	TargetVer        string
	Method           FixMethod
	PackageManager   string // concrete resolver (npm/pnpm/yarn/bun/...) for the manifest, when known
	Command          string
	CveIDs           []string
	Found            []FoundIn // which version each advisory was reported for
	Reason           string
	Skipped          bool
	SkipReason       string
	SkipCause        SkipCause              // why there is no target, when the versions are the reason
	RejectedVersions []SafeVersionRejection // the versions that the server checked, for SkipNoneClean
	SafetyNote       string                 // what is known about a target that nothing cleared; to be shown before it is installed
	LatestAvailable  string                 // newest known version for context in the proof-of-work output

	// What Run did, for the report.
	NotEdited  bool // no manifest was changed for the plan: only the command ran
	Overridden bool // an override was added to package.json after a peer conflict

	newerMalware bool // the installed version, or one that is not below it, is marked as malware
	notManifest  bool // SourceFile is not a manifest a package manager installs from
}

// FoundIn is one advisory and the version of the package the scan reported it for.
// A plan covers every version of a package in one manifest, so its advisories do
// not all belong to CurrentVer.
type FoundIn struct {
	CveID   string
	Version string
}

// NotAManifest reports whether BuildPlans left the candidate manual because its
// source file is not a package manifest (an SBOM, or no file at all).
func (c FixCandidate) NotAManifest() bool { return c.notManifest }

// byHand says why no command of ours can make the fix, or "".
func (c FixCandidate) byHand() string {
	file := filepath.Base(filepath.Clean(c.SourceFile))
	if !manifest.HasWriter(file) {
		return fmt.Sprintf("%s is not a file that fix can edit: set %s to %s by hand and install", file, c.PackageName, c.TargetVer)
	}
	if _, err := commandSteps(commandFor(c, c.TargetVer)); err != nil {
		return fmt.Sprintf("fix has no install command for %s: set %s to %s by hand and install", c.Ecosystem, c.PackageName, c.TargetVer)
	}
	return ""
}

// NoCommand reports a skipped candidate whose bare command ("go get <name>", "cargo update -p <name>")
// could install a version that is marked as malware. It gets no command to run by hand either.
func (c FixCandidate) NoCommand() bool {
	return c.Skipped && (c.SkipCause == SkipMalware || c.newerMalware)
}

type FixBatch struct {
	SourceFile string
	Ecosystem  string
	Dir        string
	Plans      []FixCandidate
}

type ProofCounts struct {
	Direct                  int
	TransitiveParentUpdate  int
	TransitiveParentUpgrade int
	TransitiveOverride      int
	UnresolvedDeepChains    int
}

type Batch struct {
	Plans  []FixCandidate
	Counts ProofCounts
}

// malwareMarks holds the versions of the scanned packages that the server marked as malware.
type malwareMarks map[string]bool

func malwareKey(ecosystem, name, version string) string {
	return strings.ToLower(ecosystem+"\x00"+name) + "\x00" + normalizeVersion(version)
}

func (m malwareMarks) add(ins vdb.CliPackageInsight) {
	if ins.IsMalicious && ins.Version != "" {
		m[malwareKey(ins.Ecosystem, ins.Name, ins.Version)] = true
	}
	for _, s := range ins.SafeVersions {
		if s.IsMalware {
			m[malwareKey(ins.Ecosystem, ins.Name, s.Version)] = true
		}
	}
}

func (m malwareMarks) has(ecosystem, name, version string) bool {
	return version != "" && m[malwareKey(ecosystem, name, version)]
}

// fixes reports a recommended parent upgrade that would install a marked version.
func (m malwareMarks) fixes(fc *FixCandidate, rec *vdb.CliTransitiveFix) bool {
	return rec != nil && (m.has(fc.Ecosystem, rec.ParentName, rec.ParentTarget) || m.has(fc.Ecosystem, fc.PackageName, rec.ChildTarget))
}

func BuildPlans(vulns []scan.EnrichedVuln, packages []scan.ScopedPackage, groups []scan.ManifestGroup, insights []vdb.CliPackageInsight, opts Options) Batch {
	insightByPurl := map[string]vdb.CliPackageInsight{}
	marked := malwareMarks{}
	for _, ins := range insights {
		marked.add(ins)
		if ins.Purl != "" {
			insightByPurl[ins.Purl] = ins
		}
	}
	pkgByKey := map[string]scan.ScopedPackage{}
	pkgByIdentity := map[string]scan.ScopedPackage{}
	for _, p := range packages {
		key := packageKey(p.Name, p.Version, p.Ecosystem, p.SourceFile)
		if _, exists := pkgByKey[key]; !exists {
			pkgByKey[key] = p
		}
		identity := identityKey(p.Name, p.Version, p.Ecosystem)
		if _, exists := pkgByIdentity[identity]; !exists {
			pkgByIdentity[identity] = p
		}
	}

	byFinding := map[string]*FixCandidate{}
	legacyFixVersions := map[string][]string{}
	// legacyFixAdvisories names, per plan key and fix version, the advisories
	// that version fixes, so a guardrail that rules a version out can say which
	// advisories the chosen target leaves open.
	legacyFixAdvisories := map[string]map[string][]string{}
	for _, v := range vulns {
		p := pkgByKey[packageKey(v.PackageName, v.PackageVer, v.Ecosystem, v.SourceFile)]
		if p.Name == "" {
			p = pkgByIdentity[identityKey(v.PackageName, v.PackageVer, v.Ecosystem)]
		}
		if p.Name == "" {
			p = scan.ScopedPackage{
				Name:       v.PackageName,
				Version:    v.PackageVer,
				Ecosystem:  v.Ecosystem,
				SourceFile: v.SourceFile,
				IsDirect:   true,
			}
		}
		// Fixes are applied to the manifest, never a lockfile: a lockfile entry
		// is regenerated by the install step. Normalising the source to the
		// sibling manifest also collapses the duplicate (manifest + lockfile)
		// candidates the scanner reports for the same dependency.
		editFile := editableManifestFor(p.SourceFile, groups)
		key := packagePlanKey(v.Ecosystem, v.PackageName, editFile)
		fc := byFinding[key]
		if fc == nil {
			fc = &FixCandidate{
				PackageName: p.Name,
				Ecosystem:   p.Ecosystem,
				CurrentVer:  nonEmpty(p.Version, v.PackageVer),
				SourceFile:  editFile,
				IsDirect:    isDirectPackage(p, groups),
			}
			byFinding[key] = fc
		}
		fc.CveIDs = appendUnique(fc.CveIDs, v.CveID)
		if in := (FoundIn{CveID: v.CveID, Version: nonEmpty(v.PackageVer, p.Version)}); !slices.Contains(fc.Found, in) {
			fc.Found = append(fc.Found, in)
		}
		if fv := advisoryFixVersion(v); fv != "" {
			legacyFixVersions[key] = appendUnique(legacyFixVersions[key], fv)
			if legacyFixAdvisories[key] == nil {
				legacyFixAdvisories[key] = map[string][]string{}
			}
			nv := normalizeVersion(fv)
			legacyFixAdvisories[key][nv] = appendUnique(legacyFixAdvisories[key][nv], v.CveID)
		}
	}

	out := make([]FixCandidate, 0, len(byFinding))
	var counts ProofCounts
	for _, fc := range byFinding {
		// An SBOM (or any file that is not a package manifest) records what a
		// project contains; no package manager installs from it. Planning
		// "pip3 install -r sbom.spdx.json" for one would run pip on a JSON
		// document, so the finding is reported for a manual fix in the project
		// the document describes, with no command.
		if !IsInstallableManifest(ResolveSourceFile(opts.Root, fc.SourceFile)) {
			fc.Skipped = true
			fc.notManifest = true
			fc.SkipReason = notAManifestReason(fc.SourceFile)
			if fc.IsDirect {
				fc.Method = MethodDirectBump
			}
			// Not counted: it is no dependency chain, resolved or otherwise.
			out = append(out, *fc)
			continue
		}
		purl := cdx.BuildLocalPurl(fc.PackageName, fc.CurrentVer, fc.Ecosystem)
		ins := insightByPurl[purl]
		target, decision := ResolveInsight(fc.CurrentVer, opts.Strategy, &ins, opts.MaxMajorBump)
		// "latest" asks for the newest release, and an advisory's fix version is no answer to that.
		fallbackFor := decision.Cause == SkipNoneClean || decision.Cause == SkipNotCompared || decision.Cause == SkipNoAnswer ||
			decision.Cause == SkipUnavailable && opts.Strategy != StrategyLatest
		if decision.Skipped && fallbackFor {
			planKey := packagePlanKey(fc.Ecosystem, fc.PackageName, fc.SourceFile)
			if fallback, fallbackDecision := remediationFallbackTarget(fc.CurrentVer, legacyFixVersions[planKey], opts.MaxMajorBump, legacyFixAdvisories[planKey]); fallback != "" && marked.has(fc.Ecosystem, fc.PackageName, fallback) {
				decision = TargetDecision{Skipped: true, Cause: SkipMalware, Reason: "the advisories' fix " + malwareReason(fallback)}
			} else if fallback != "" {
				target = fallback
				decision = fallbackDecision
				fc.Reason = "using the advisories' fix version (legacy remediation): no Safe-Harbour target was available"
				if decision.Note != "" {
					fc.Reason += "; " + decision.Note
				}
				fc.SafetyNote = advisoryFixSafety(fallback, ins.SafeVersions)
			} else if decision.Cause == SkipNoneClean {
				// Record why every candidate was rejected so the proof-of-work
				// output can explain which options were considered.
				for _, sv := range ins.SafeVersions {
					if sv.Version == "" {
						continue
					}
					if !isUsableSafeVersion(sv) {
						fc.RejectedVersions = append(fc.RejectedVersions, SafeVersionRejection{
							Version:   sv.Version,
							VulnCount: sv.VulnerabilityCount,
							ExplCount: sv.ExploitCount,
							IsMalware: sv.IsMalware,
						})
					}
				}
				if len(ins.LatestVersions) > 0 {
					fc.LatestAvailable = ins.LatestVersions[0].Version
				}
			}
		}
		if decision.Note != "" && fc.Reason == "" {
			fc.Reason = decision.Note
		}
		fc.newerMalware = slices.ContainsFunc(ins.SafeVersions, func(s vdb.CliSafeHarbourVersion) bool {
			return s.IsMalware && !lessThan(s.Version, fc.CurrentVer)
		})
		if decision.Skipped {
			fc.Skipped = true
			fc.SkipReason = decision.Reason
			fc.SkipCause = decision.Cause
		} else {
			fc.TargetVer = target
			if decision.Safety != SafetyStated {
				fc.SafetyNote = decision.Note
			}
		}
		if why := fc.CommandProblem(); why != "" {
			fc.Skipped, fc.SkipReason, fc.TargetVer = true, why, ""
			if fc.IsDirect {
				fc.Method = MethodDirectBump
			} else {
				counts.UnresolvedDeepChains++
			}
			out = append(out, *fc)
			continue
		}
		if why := fc.byHand(); why != "" {
			if !fc.Skipped {
				fc.Skipped, fc.SkipReason = true, why
			}
			if fc.IsDirect {
				fc.Method = MethodDirectBump
			} else {
				counts.UnresolvedDeepChains++
			}
			out = append(out, *fc)
			continue
		}

		if fc.IsDirect {
			fc.Method = MethodDirectBump
			if !fc.NoCommand() {
				fc.Command = commandFor(*fc, fc.TargetVer)
			}
			if !fc.Skipped {
				counts.Direct++
			}
			out = append(out, *fc)
			continue
		}

		// Prefer the server-resolved cross-ecosystem parent-upgrade when present
		// (replaces the old direct npm-registry probe); otherwise resolve a
		// deterministic parent-update / override locally.
		before := *fc
		overCap := ""
		applied := !marked.fixes(fc, ins.TransitiveFix) && applyTransitiveRecommendation(fc, ins.TransitiveFix)
		if applied {
			if overCap = parentUpgradeOverCap(*fc, groups, opts.MaxMajorBump); overCap != "" {
				// The server picks the parent version that admits the safe child
				// without knowing the cap; express 4 -> 5 to clear a debug advisory
				// is a major upgrade the user did not allow. Resolve locally instead.
				*fc = before
				applied = false
			}
		}
		if !applied {
			resolveTransitive(fc, groups)
			if overCap != "" {
				if fc.Skipped {
					fc.SkipReason = overCap
				} else if fc.Reason == "" {
					fc.Reason = overCap
				}
			}
		}
		if fc.NoCommand() {
			fc.Command = ""
		} else if fc.Command == "" {
			fc.Command = commandFor(*fc, fc.TargetVer)
		}
		if fc.Skipped {
			counts.UnresolvedDeepChains++
		} else {
			switch fc.Method {
			case MethodParentUpdate:
				counts.TransitiveParentUpdate++
			case MethodParentUpgrade:
				counts.TransitiveParentUpgrade++
			case MethodOverride:
				counts.TransitiveOverride++
			default:
				counts.UnresolvedDeepChains++
			}
		}
		out = append(out, *fc)
	}

	reconcileParentUpgrades(out)

	sort.Slice(out, func(i, j int) bool {
		if out[i].SourceFile != out[j].SourceFile {
			return out[i].SourceFile < out[j].SourceFile
		}
		return out[i].PackageName < out[j].PackageName
	})
	return Batch{Plans: out, Counts: counts}
}

// applyTransitiveRecommendation applies a server-resolved parent-upgrade to the
// candidate. The vdb-api resolves "which parent version admits the safe child"
// cross-ecosystem (via the shared registry module), so the CLI no longer probes a
// registry itself. Returns true when a concrete parent-upgrade was applied;
// otherwise the caller resolves a deterministic parent-update / override locally.
func applyTransitiveRecommendation(fc *FixCandidate, rec *vdb.CliTransitiveFix) bool {
	if rec == nil || rec.Method != "parent-upgrade" || rec.ParentName == "" || rec.ParentTarget == "" {
		return false
	}
	if !validPackageName(fc.Ecosystem, rec.ParentName) || !versionText.MatchString(rec.ParentTarget) || rec.ChildTarget != "" && !versionText.MatchString(rec.ChildTarget) {
		return false
	}
	fc.Method = MethodParentUpgrade
	fc.ParentName = rec.ParentName
	fc.ParentTarget = rec.ParentTarget
	if rec.ChildTarget != "" {
		fc.TargetVer = rec.ChildTarget
	}
	fc.Skipped = false
	// The child's own skip reason ("target 2.4.0 is a new major version")
	// explained why the child could not be bumped directly; the parent upgrade
	// answers it, so it no longer describes this plan.
	fc.SkipReason, fc.SkipCause = "", 0
	if rec.ChildTarget != "" {
		fc.SafetyNote = "" // the server chose another version
	}
	if rec.Reason != "" {
		fc.Reason = rec.Reason
	}
	fc.Command = commandFor(*fc, fc.TargetVer)
	return true
}

// parentReconcileKey identifies a dependency within a manifest for matching a
// parent-upgrade's parent against a direct bump of the same package.
func parentReconcileKey(ecosystem, name, sourceFile string) string {
	return strings.ToLower(ecosystem) + "\x00" + strings.ToLower(name) + "\x00" + sourceFile
}

// reconcileParentUpgrades raises a parent-upgrade target to the higher of itself
// and a direct bump of the SAME parent in the same manifest. When a parent is
// itself vulnerable and being bumped (e.g. to the latest safe version), a
// transitive parent-upgrade that only raised it just enough to admit the safe
// child would undershoot — and, applied together, the two edits conflict. Taking
// the higher version makes the parent end safe AND still admit the safe child.
//
// Several children of one parent each get their own parent-upgrade (express to
// 4.22.0 for send, 4.21.2 for path-to-regexp, 4.22.3 for qs). Their installs run
// in turn and the last wins, so all of them are raised to the highest: a lower
// one would undo a higher one and leave a child vulnerable.
func reconcileParentUpgrades(out []FixCandidate) {
	directTargets := map[string]string{}
	for _, c := range out {
		if c.Method == MethodDirectBump && !c.Skipped && c.TargetVer != "" {
			directTargets[parentReconcileKey(c.Ecosystem, c.PackageName, c.SourceFile)] = c.TargetVer
		}
	}
	for _, c := range out {
		if c.Method != MethodParentUpgrade || c.Skipped || c.ParentName == "" || c.ParentTarget == "" {
			continue
		}
		k := parentReconcileKey(c.Ecosystem, c.ParentName, c.SourceFile)
		if cur, ok := directTargets[k]; !ok || !greaterOrEqual(cur, c.ParentTarget) {
			directTargets[k] = c.ParentTarget
		}
	}
	for i := range out {
		if out[i].Method != MethodParentUpgrade || out[i].ParentName == "" {
			continue
		}
		dt, ok := directTargets[parentReconcileKey(out[i].Ecosystem, out[i].ParentName, out[i].SourceFile)]
		if ok && dt != "" && (out[i].ParentTarget == "" || greaterOrEqual(dt, out[i].ParentTarget)) {
			if out[i].ParentTarget != "" && dt != out[i].ParentTarget {
				out[i].Reason = strings.TrimSpace(out[i].Reason + fmt.Sprintf(
					"; raised to %s %s, the version every fix of %s in this manifest installs", out[i].ParentName, dt, out[i].ParentName))
				out[i].Reason = strings.TrimPrefix(out[i].Reason, "; ")
			}
			out[i].ParentTarget = dt
			out[i].Command = commandFor(out[i], out[i].TargetVer)
		}
	}
}

// parentUpgradeOverCap returns why a parent-upgrade crosses the major-version
// cap, or "" when it does not (or the parent's current version is unknown). The
// cap applies to every version the plan installs, the parent's included.
func parentUpgradeOverCap(fc FixCandidate, groups []scan.ManifestGroup, maxMajorBump int) string {
	if maxMajorBump < 0 || fc.Method != MethodParentUpgrade || fc.ParentName == "" || fc.ParentTarget == "" {
		return ""
	}
	current := parentCurrentVersion(fc, groups)
	if current == "" {
		return ""
	}
	curMajor, okCur := majorOf(current)
	tgtMajor, okTgt := majorOf(fc.ParentTarget)
	if !okCur || !okTgt || int(tgtMajor-curMajor) <= maxMajorBump {
		return ""
	}
	if maxMajorBump == 0 {
		return fmt.Sprintf("the fix needs %s %s, a new major version from %s, and the major-version cap is 0", fc.ParentName, fc.ParentTarget, current)
	}
	return fmt.Sprintf("the fix needs %s %s, more than %d major version(s) from %s", fc.ParentName, fc.ParentTarget, maxMajorBump, current)
}

// parentCurrentVersion is the version of a direct parent in the manifest group
// the candidate edits.
func parentCurrentVersion(fc FixCandidate, groups []scan.ManifestGroup) string {
	want := filepath.Clean(fc.SourceFile)
	for _, g := range groups {
		if g.Graph == nil {
			continue
		}
		for _, f := range g.Files {
			if filepath.Clean(f) != want {
				continue
			}
			if p, ok := g.Graph.AllDeps[fc.ParentName]; ok && p.Version != "" {
				return p.Version
			}
		}
	}
	return ""
}

func GroupBatches(root string, plans []FixCandidate) []FixBatch {
	grouped := map[string]*FixBatch{}
	for _, p := range plans {
		key := p.SourceFile + "::" + p.Ecosystem
		b := grouped[key]
		if b == nil {
			b = &FixBatch{
				SourceFile: p.SourceFile,
				Ecosystem:  p.Ecosystem,
				Dir:        filepath.Dir(filepath.Join(root, p.SourceFile)),
			}
			grouped[key] = b
		}
		b.Plans = append(b.Plans, p)
	}
	out := make([]FixBatch, 0, len(grouped))
	for _, b := range grouped {
		out = append(out, *b)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].SourceFile < out[j].SourceFile })
	return out
}

func CountPlans(plans []FixCandidate) ProofCounts {
	var counts ProofCounts
	for _, p := range plans {
		if p.Skipped {
			if !p.IsDirect && !p.notManifest {
				counts.UnresolvedDeepChains++
			}
			continue
		}
		if p.IsDirect {
			counts.Direct++
			continue
		}
		switch p.Method {
		case MethodParentUpdate:
			counts.TransitiveParentUpdate++
		case MethodParentUpgrade:
			counts.TransitiveParentUpgrade++
		case MethodOverride:
			counts.TransitiveOverride++
		default:
			counts.UnresolvedDeepChains++
		}
	}
	return counts
}

func ValidateStrategy(s string) (Strategy, error) {
	v := Strategy(strings.ToLower(strings.TrimSpace(s)))
	if v == "" {
		return StrategyStable, nil
	}
	for _, ok := range validStrategies {
		if v == ok {
			return v, nil
		}
	}
	return "", fmt.Errorf("invalid --sca-autofix-strategy %q: must be %s", s, StrategyList())
}

func packageKey(name, version, ecosystem, source string) string {
	return strings.ToLower(ecosystem) + "::" + strings.ToLower(name) + "::" + version + "::" + source
}

func identityKey(name, version, ecosystem string) string {
	return strings.ToLower(ecosystem) + "::" + strings.ToLower(name) + "::" + version
}

func packagePlanKey(ecosystem, name, source string) string {
	return strings.ToLower(ecosystem) + "::" + strings.ToLower(name) + "::" + source
}

// advisoryFixVersion is the version one advisory says fixes the package, read
// the way the report reads it (internal/report newAdvisory): the server's
// recommendation, else the upper bound of the advisory's own affected range
// when that range is what established the package as affected. Reading only
// the recommendation made `fix` answer "no Safe-Harbour fix version
// available" for packages whose advisories carry only a range, while sca and
// report printed a fix for them (axios -> 1.20.0, lodash -> 4.18.0).
func advisoryFixVersion(v scan.EnrichedVuln) string {
	if v.Remediation != nil {
		if fv := strings.TrimSpace(v.Remediation.FixVersion); fv != "" {
			return fv
		}
	}
	verdict := scan.EvaluateVerdict(v)
	if verdict.Verdict == scan.VerdictAffected && verdict.Basis == "range" &&
		verdict.FixedInSource == "advisory" && verdict.FixedIn != "" {
		return verdict.FixedIn
	}
	return ""
}

// remediationFallbackTarget picks, from the per-advisory fix versions, the
// highest one inside the guardrails: the version that clears every advisory
// it can, which is also what the report calls the package's fix. The lowest
// would clear one advisory and leave the rest.
//
// When --max-major-bump rules out a version above the one chosen, the chosen
// target is a partial fix, and the decision's Note says so, naming the
// advisories (from advisories, fix version to ids) that stay open. Before,
// the plan read as a complete fix and the open advisory surfaced only on the
// next scan.
func remediationFallbackTarget(current string, versions []string, maxMajorBump int, advisories map[string][]string) (string, TargetDecision) {
	if len(versions) == 0 {
		return "", TargetDecision{Skipped: true, Reason: "no remediation fix version available"}
	}
	current = normalizeVersion(current)
	candidates := make([]string, 0, len(versions))
	var overCap []string
	seen := map[string]bool{}
	for _, v := range versions {
		v = normalizeVersion(v)
		if v == "" || seen[v] {
			continue
		}
		seen[v] = true
		if current != "" && (v == current || lessThan(v, current)) {
			continue
		}
		if maxMajorBump >= 0 && current != "" {
			curMajor, okCur := majorOf(current)
			tgtMajor, okTarget := majorOf(v)
			if okCur && okTarget && int(tgtMajor-curMajor) > maxMajorBump {
				overCap = append(overCap, v)
				continue
			}
		}
		candidates = append(candidates, v)
	}
	sorted := sortableVersions(candidates, false)
	if len(sorted) == 0 {
		return "", TargetDecision{Skipped: true, Reason: "remediation fix version was unavailable within autofix guardrails"}
	}
	target := sorted[0]
	var open []string
	var needs []string
	for _, v := range sortableVersions(overCap, true) {
		if !lessThan(target, v) {
			continue
		}
		needs = append(needs, v)
		for _, id := range advisories[v] {
			open = appendUnique(open, id)
		}
	}
	if len(needs) == 0 {
		return target, TargetDecision{}
	}
	what := "an advisory"
	if len(open) > 0 {
		what = strings.Join(open, ", ")
	}
	return target, TargetDecision{Note: fmt.Sprintf("partial fix: %s stays open (fixed in %s, beyond --max-major-bump %d)", what, strings.Join(needs, ", "), maxMajorBump)}
}

func nonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

func appendUnique(in []string, s string) []string {
	if s == "" {
		return in
	}
	for _, v := range in {
		if v == s {
			return in
		}
	}
	return append(in, s)
}

// editableManifestFor maps a finding's source file to the manifest that should
// be edited. If the source is a lockfile, it returns the sibling manifest in the
// same directory (e.g. package-lock.json → package.json); otherwise it returns
// the source unchanged.
func editableManifestFor(sourceFile string, groups []scan.ManifestGroup) string {
	if !isLockfile(sourceFile) {
		return sourceFile
	}
	dir := filepath.Dir(sourceFile)
	for _, g := range groups {
		for _, f := range g.Files {
			if filepath.Dir(f) == dir && !isLockfile(f) {
				return f
			}
		}
	}
	return sourceFile
}

// IsInstallableManifest reports whether a package manager can be pointed at
// the file: a manifest or lockfile the scanner recognises by name. An SBOM
// (sbom.spdx.json, bom.cdx.json) is detected by content and is not one, so
// it is never given to an install command.
//
// sourceFile must name the file itself (see ResolveSourceFile), not only its
// name: the classification reads some files and matches others by path.
func IsInstallableManifest(sourceFile string) bool {
	if sourceFile == "" {
		return false
	}
	_, ok := scan.DetectManifest(sourceFile)
	return ok
}

// ResolveSourceFile is a finding's source file as a path the process can open:
// joined to the scan root when it is relative and a root is known.
func ResolveSourceFile(root, sourceFile string) string {
	if sourceFile == "" || root == "" || filepath.IsAbs(sourceFile) {
		return sourceFile
	}
	return filepath.Join(root, sourceFile)
}

func notAManifestReason(sourceFile string) string {
	if strings.TrimSpace(sourceFile) == "" {
		return "no manifest is recorded for this finding, so there is nothing to install from: fix it where the package is declared"
	}
	return fmt.Sprintf("%s is not a package manifest (an SBOM lists packages, nothing installs from it): fix the project it describes", filepath.Base(sourceFile))
}

func isLockfile(sourceFile string) bool {
	if info, ok := scan.DetectManifest(filepath.Base(sourceFile)); ok {
		return info.IsLock
	}
	return false
}

func isDirectPackage(p scan.ScopedPackage, groups []scan.ManifestGroup) bool {
	if p.IsDirect {
		return true
	}
	for _, g := range groups {
		if g.Graph == nil {
			continue
		}
		for _, f := range g.Files {
			if f == p.SourceFile {
				return g.Graph.IsDirect(p.Name)
			}
		}
	}
	return p.IsDirect
}
