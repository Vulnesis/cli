package cmd

// SCA autofix internals — owned by the `fix` command (cmd/fix.go).
//
// These helpers were part of cmd/scan.go when `--sca-autofix` was the only entry
// point. They moved here unchanged when `vulnesis fix` became the owner: the scan
// family still triggers them through --sca-autofix, but the implementation lives
// with the command that is about remediation.

import (
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/vulnesis/cli/internal/cdx"
	"github.com/vulnesis/cli/internal/display"
	autofix "github.com/vulnesis/cli/internal/fix"
	"github.com/vulnesis/cli/internal/gitctx"
	"github.com/vulnesis/cli/internal/memory"
	"github.com/vulnesis/cli/internal/notice"
	"github.com/vulnesis/cli/internal/scan"
	"github.com/vulnesis/cli/internal/triage"
	"github.com/vulnesis/cli/pkg/vdb"
)

func printAutofixProposal(w io.Writer, plans []autofix.FixCandidate, counts autofix.ProofCounts) {
	t := display.NewTerminal()
	fmt.Fprintln(w)
	fmt.Fprintln(w, display.Divider(t))
	fmt.Fprintln(w, display.Subheader(t, "SCA Autofix Dry Run"))
	if len(plans) == 0 {
		fmt.Fprintln(w, "  No autofix candidates found.")
		return
	}
	for _, p := range printablePlans(plans) {
		status := "will fix"
		if p.Skipped {
			status = "manual"
		}
		target := p.TargetVer
		if target == "" {
			target = "<no vetted target>"
		}
		fmt.Fprintf(w, "  %s  %s %s -> %s  %s  %s\n",
			display.Bold(t, status),
			p.PackageName,
			p.CurrentVer,
			target,
			p.Method,
			display.Muted(t, p.SourceFile))
		for _, line := range planNotes(p) {
			fmt.Fprintf(w, "    %s\n", line)
		}
		if p.SkipReason != "" {
			fmt.Fprintf(w, "    skipped: %s\n", p.SkipReason)
		}
		if p.Command != "" {
			fmt.Fprintf(w, "    $ %s\n", p.Command)
		}
	}
	printAutofixCounts(w, counts)
	fmt.Fprintln(w, "  Dry run only: no manifests changed, no install ran, no rescan ran.")
	fmt.Fprintln(w, display.Divider(t))
}

// printAutofixReport says what became of each plan. "Fixed" is only for a plan whose every
// advisory is in resolved, with the version that was read after the upgrade. err is what
// ended the autofix before its end.
func printAutofixReport(w io.Writer, plans []autofix.FixCandidate, counts autofix.ProofCounts, resolved []*triage.TriageFinding, err error) {
	t := display.NewTerminal()
	fmt.Fprintln(w)
	fmt.Fprintln(w, display.Divider(t))
	fmt.Fprintln(w, display.Subheader(t, "SCA Autofix"))
	if err != nil {
		fmt.Fprintf(w, "  %s %v\n", display.ErrorStyle(t, "failed:"), printableLines(err.Error()))
	}
	if len(resolved) > 0 {
		fmt.Fprintf(w, "  Resolved findings confirmed: %d\n", len(resolved))
	}
	applied := false
	for i, p := range printablePlans(plans) {
		if p.Skipped {
			fmt.Fprintf(w, "  Not fixed: %s %s (%s)\n", p.PackageName, p.CurrentVer, p.SkipReason)
			if p.Command != "" {
				fmt.Fprintf(w, "    manual: %s\n", p.Command)
			}
			if len(p.RejectedVersions) > 0 {
				fmt.Fprintf(w, "    No fix available. Versions checked, all with findings:\n")
				for _, rv := range p.RejectedVersions {
					marker := ""
					if rv.Version == p.CurrentVer {
						marker = "  ← installed"
					}
					switch {
					case rv.IsMalware:
						fmt.Fprintf(w, "      • %s: malware%s\n", rv.Version, marker)
					case rv.ExplCount > 0:
						fmt.Fprintf(w, "      • %s: %d vuln(s), %d exploit(s)%s\n", rv.Version, rv.VulnCount, rv.ExplCount, marker)
					default:
						fmt.Fprintf(w, "      • %s: %d vuln(s)%s\n", rv.Version, rv.VulnCount, marker)
					}
				}
				if p.LatestAvailable != "" {
					fmt.Fprintf(w, "    Newest release: %s. Nothing was changed.\n", p.LatestAvailable)
				}
			}
			continue
		}
		applied = true
		status, target, command := "Applied, not confirmed", p.TargetVer, "used"
		if err != nil {
			status, command = "Not finished", "planned"
		} else if installed := confirmedVersions(plans[i], resolved); len(installed) > 0 {
			status, target = "Fixed", autofix.Printable(strings.Join(installed, ", "))
		} else if p.NotEdited {
			status = "Command ran, not confirmed"
		}
		fmt.Fprintf(w, "  %s: %s %s -> %s  %s  %s\n",
			status, p.PackageName, p.CurrentVer, target, p.Method, display.Muted(t, p.SourceFile))
		for _, line := range planNotes(p) {
			fmt.Fprintf(w, "    %s\n", line)
		}
		if p.Command != "" {
			fmt.Fprintf(w, "    %s: %s\n", command, p.Command)
		}
		if p.Overridden && err == nil {
			fmt.Fprintf(w, "    added after a peer conflict: an override of %s to %s in package.json\n", p.PackageName, p.TargetVer)
		}
	}
	printAutofixCounts(w, counts)
	if !applied {
		fmt.Fprintln(w, display.Divider(t))
		return
	}
	if err != nil {
		fmt.Fprintln(w)
		fmt.Fprintf(w, "  %s The autofix stopped before its end. The error above says which files were put back.\n", display.Bold(t, "IMPORTANT:"))
		fmt.Fprintln(w, "  Look at git diff before you commit or try again.")
		fmt.Fprintln(w, display.Divider(t))
		return
	}
	fmt.Fprintln(w)
	fmt.Fprintf(w, "  %s Commit manifest and lockfile changes together.\n", display.Bold(t, "IMPORTANT:"))
	fmt.Fprintln(w, "  Include the edited manifest and regenerated lockfile in the same commit.")
	fmt.Fprintln(w, display.Divider(t))
}

// planNotes is what the user has to know about a planned or applied fix.
func planNotes(p autofix.FixCandidate) []string {
	var out []string
	if p.Reason != "" {
		out = append(out, p.Reason)
	}
	if p.SafetyNote != "" && !strings.Contains(p.Reason, p.SafetyNote) {
		out = append(out, p.SafetyNote)
	}
	return out
}

// warnUnclearedTargets names the versions that nothing cleared, before anything is changed.
func warnUnclearedTargets(w io.Writer, plans []autofix.FixCandidate) {
	for _, p := range printablePlans(plans) {
		if !p.Skipped && p.SafetyNote != "" {
			notice.Warnf(w, "%s %s -> %s: %s", p.PackageName, p.CurrentVer, p.TargetVer, p.SafetyNote)
		}
	}
}

// printablePlans is a copy for the terminal: names and files come from the project, and one
// with a line break could write a command line of its own.
func printablePlans(plans []autofix.FixCandidate) []autofix.FixCandidate {
	out := append([]autofix.FixCandidate(nil), plans...)
	for i := range out {
		for _, field := range []*string{&out[i].PackageName, &out[i].CurrentVer, &out[i].TargetVer, &out[i].SourceFile, &out[i].Reason, &out[i].SafetyNote, &out[i].SkipReason, &out[i].Command, &out[i].LatestAvailable} {
			*field = autofix.Printable(*field)
		}
		out[i].RejectedVersions = slices.Clone(out[i].RejectedVersions)
		for j := range out[i].RejectedVersions {
			out[i].RejectedVersions[j].Version = autofix.Printable(out[i].RejectedVersions[j].Version)
		}
	}
	return out
}

// printableLines keeps the lines of a package manager's message, each after the first set
// in, so that none can pass for a line of this report.
func printableLines(s string) string {
	lines := strings.Split(strings.ReplaceAll(strings.TrimSpace(s), "\r\n", "\n"), "\n")
	for i := range lines {
		lines[i] = autofix.Printable(lines[i])
	}
	return strings.Join(lines, "\n      | ")
}

// confirmedVersions lists the versions read after the upgrade, when every advisory of the
// plan was confirmed, and nothing otherwise.
func confirmedVersions(p autofix.FixCandidate, resolved []*triage.TriageFinding) []string {
	var installed []string
	for _, in := range p.Found {
		confirmed := false
		for _, f := range resolved {
			if f.InstalledVer != in.Version || autofixFindingKey(f.CVEID, f.Package, f.Ecosystem) != autofixFindingKey(in.CveID, p.PackageName, p.Ecosystem) {
				continue
			}
			confirmed = true
			if !slices.Contains(installed, f.FixedVer) {
				installed = append(installed, f.FixedVer)
			}
		}
		if !confirmed {
			return nil
		}
	}
	return installed
}

func printAutofixCounts(w io.Writer, counts autofix.ProofCounts) {
	fmt.Fprintf(w, "  Proof-of-work: %d direct, %d transitive via parent-update, %d transitive via parent-upgrade, %d transitive via override, %d unresolved deep chains\n",
		counts.Direct, counts.TransitiveParentUpdate, counts.TransitiveParentUpgrade, counts.TransitiveOverride, counts.UnresolvedDeepChains)
}

func hasActionableAutofixPlan(plans []autofix.FixCandidate) bool {
	for _, p := range plans {
		if !p.Skipped {
			return true
		}
	}
	return false
}

// planAutofixCommands gives each plan its command and then skips those whose manifest edit
// cannot be made. In this order: whether a package can be pinned depends on the command.
func planAutofixCommands(root string, plans []autofix.FixCandidate, files []scan.DetectedFile) []autofix.FixCandidate {
	return autofix.SkipUneditable(root, rewriteAutofixCommandsForPackageManagers(plans, files))
}

func rewriteAutofixCommandsForPackageManagers(plans []autofix.FixCandidate, files []scan.DetectedFile) []autofix.FixCandidate {
	if len(plans) == 0 {
		return plans
	}
	presentFiles := make([]string, 0, len(files))
	for _, f := range files {
		if f.RelPath != "" {
			presentFiles = append(presentFiles, filepath.Base(f.RelPath))
		}
	}
	// Which resolver binaries are actually installed on this host, by ecosystem.
	detected := map[string]bool{}
	detectedByEcosystem := map[string][]string{}
	for _, rb := range scan.ResolvePackageManagerBinaries(presentFiles) {
		if rb.Detected {
			detected[rb.Binary] = true
			detectedByEcosystem[rb.Ecosystem] = append(detectedByEcosystem[rb.Ecosystem], rb.Binary)
		}
	}

	// By ecosystem: a folder can hold a yarn.lock and a uv.lock.
	pmByDir := map[string]map[string]string{}
	for _, eco := range []string{"npm", "pypi"} {
		pmByDir[eco] = packageManagersByDir(slices.DeleteFunc(slices.Clone(files), func(f scan.DetectedFile) bool {
			base := filepath.Base(f.RelPath)
			return scan.ManifestFiles[base].Ecosystem != eco && unreadLocks[base] != eco
		}))
	}
	absByRel := map[string]string{}
	for _, f := range files {
		if f.Path != "" {
			absByRel[filepath.Clean(f.RelPath)] = f.Path
		}
	}
	yarnModernByDir := yarnModernByDir(files)
	out := append([]autofix.FixCandidate(nil), plans...)
	for i := range out {
		// No package manager installs from a file that is not a manifest (an
		// SBOM): BuildPlans left it manual with no command, and it stays so.
		// The file is classified at the path the scan found it, not by its
		// relative name, which would be read from the working directory.
		src := out[i].SourceFile
		if abs := absByRel[filepath.Clean(src)]; abs != "" && src != "" {
			src = abs
		}
		// The same holds for a name or a version that no command can carry, and for a plan that
		// BuildPlans left to the user without a command.
		if out[i].NoCommand() || out[i].Skipped && out[i].Command == "" || out[i].NotAManifest() || out[i].CommandProblem() != "" || !autofix.IsInstallableManifest(src) {
			out[i].Command = ""
			continue
		}
		eco := strings.ToLower(out[i].Ecosystem)
		dir := filepath.Dir(filepath.Clean(out[i].SourceFile))
		pm := pmByDir[eco][dir]
		if _, err := exec.LookPath(pm); pm != "" && err != nil {
			// Another manager would write a second lock file.
			if !out[i].Skipped {
				out[i].Skipped = true
				out[i].SkipReason = fmt.Sprintf("the lock file of this project belongs to %s, which was not found on PATH: install %s and try again", pm, pm)
			}
			out[i].Command = ""
			continue
		}
		if pm == "" {
			pm = defaultPackageManagerForEcosystem(eco)
		}
		// No lock file names a manager. If the usual one is not installed, fall back to any
		// installed resolver for the same ecosystem. If none is installed we
		// cannot install/re-resolve, so mark the fix manual rather than emit a
		// command that will fail.
		fallback := pm != "" && pmByDir[eco][dir] == "" && !detected[pm]
		if fallback {
			if eco == "pypi" && pm == "pip" && hasPip3(out[i].SourceFile) {
				pm = "pip3"
			} else if alt := firstInstalledForEcosystem(eco, detectedByEcosystem); alt != "" && (eco == "npm" || eco == "pypi") {
				pm = alt
			} else if requiresInstalledManager(eco) && !out[i].Skipped {
				out[i].Skipped = true
				out[i].SkipReason = fmt.Sprintf("no %s package manager detected on PATH to apply and re-resolve the fix (looked for %s)", eco, pm)
				continue
			}
		}
		out[i].PackageManager = pm
		switch eco {
		case "npm":
			out[i].Command = npmCommandForManager(out[i], pm, yarnModernByDir[dir])
			if out[i].Method == autofix.MethodParentUpgrade && memberDeclaresParent(absByRel[filepath.Clean(out[i].SourceFile)], out[i].ParentName) {
				// The parent is declared by a workspace member, whose manifest the
				// edit bumps; "add <parent>@<version>" at the root would also make
				// it a new dependency of the root. Re-resolving is all that is left.
				out[i].Command = npmInstallCommand(pm)
			}
		case "pypi":
			if !fallback {
				out[i].Command = pythonCommandForManager(out[i], pm)
				break
			}
			cmd := pythonFallbackCommand(out[i], pm)
			if cmd == "" && !out[i].Skipped {
				out[i].Skipped = true
				out[i].SkipReason = fmt.Sprintf("%s cannot install %s and no other Python package manager was detected on PATH", pm, filepath.Base(filepath.Clean(out[i].SourceFile)))
			}
			if cmd != "" {
				out[i].Command = cmd
			}
		}
	}
	return out
}

// defaultPackageManagerForEcosystem returns the conventional resolver when no
// lockfile narrowed the choice.
func defaultPackageManagerForEcosystem(ecosystem string) string {
	switch ecosystem {
	case "npm":
		return "npm"
	case "pypi":
		return "pip"
	case "golang":
		return "go"
	case "cargo":
		return "cargo"
	case "composer":
		return "composer"
	case "rubygems":
		return "bundle"
	case "maven":
		return "mvn"
	default:
		return ""
	}
}

func firstInstalledForEcosystem(ecosystem string, detectedByEcosystem map[string][]string) string {
	bins := detectedByEcosystem[ecosystem]
	if len(bins) == 0 {
		return ""
	}
	return bins[0]
}

// requiresInstalledManager reports whether applying a fix for the ecosystem
// requires an installed resolver to regenerate the lockfile.
func requiresInstalledManager(ecosystem string) bool {
	switch ecosystem {
	case "npm", "pypi", "golang", "cargo", "composer", "rubygems", "maven":
		return true
	default:
		return false
	}
}

// npmInstallCommand is the plain re-resolve command for an npm-family manager.
func npmInstallCommand(pm string) string {
	switch pm {
	case "yarn", "pnpm", "bun":
		return pm + " install"
	default:
		return "npm install"
	}
}

// memberDeclaresParent reports whether manifestPath is a JavaScript workspace
// root that does not declare parent itself while one of its members does.
func memberDeclaresParent(manifestPath, parent string) bool {
	if manifestPath == "" || parent == "" || filepath.Base(manifestPath) != "package.json" {
		return false
	}
	if packageJSONDeclares(manifestPath, parent) {
		return false
	}
	for _, m := range scan.NpmWorkspaceMemberManifests(filepath.Dir(manifestPath)) {
		if packageJSONDeclares(m, parent) {
			return true
		}
	}
	return false
}

// packageJSONDeclares reports whether a package.json lists name in any of its
// dependency maps.
func packageJSONDeclares(path, name string) bool {
	data, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	var pj map[string]json.RawMessage
	if json.Unmarshal(data, &pj) != nil {
		return false
	}
	for _, key := range []string{"dependencies", "devDependencies", "optionalDependencies", "peerDependencies"} {
		var deps map[string]string
		if raw, ok := pj[key]; ok && json.Unmarshal(raw, &deps) == nil {
			if _, ok := deps[name]; ok {
				return true
			}
		}
	}
	return false
}

// npmManagerForLock names the package manager that writes an npm-family lockfile.
func npmManagerForLock(base string) string {
	switch base {
	case "package-lock.json", "npm-shrinkwrap.json":
		return "npm"
	case "yarn.lock":
		return "yarn"
	case "pnpm-lock.yaml":
		return "pnpm"
	case "bun.lock", "bun.lockb":
		return "bun"
	}
	return ""
}

func packageManagersByDir(files []scan.DetectedFile) map[string]string {
	out := map[string]string{}
	for _, f := range files {
		dir := filepath.Dir(filepath.Clean(f.RelPath))
		base := filepath.Base(f.RelPath)
		if pm := npmManagerForLock(base); pm != "" {
			out[dir] = pm
			continue
		}
		switch base {
		case "uv.lock":
			out[dir] = "uv"
		case "poetry.lock":
			out[dir] = "poetry"
		case "pdm.lock":
			out[dir] = "pdm"
		case "Pipfile.lock":
			out[dir] = "pipenv"
		}
	}
	// A workspace member has no lockfile of its own: it is installed by the
	// root's package manager, which a bare default of npm would contradict
	// (npm install in a bun monorepo writes a second, competing lockfile).
	for _, f := range files {
		dir, base := filepath.Dir(filepath.Clean(f.RelPath)), filepath.Base(f.RelPath)
		if f.Path == "" || out[dir] != "" {
			continue
		}
		if base == "pyproject.toml" && fileExists(filepath.Join(filepath.Dir(f.Path), "pdm.lock")) {
			out[dir] = "pdm" // no scan reads this lock file
		}
		if base != "package.json" {
			continue
		}
		if ws, ok := scan.FindNpmWorkspace(filepath.Dir(f.Path)); ok {
			if ws.LockPath != "" {
				out[dir] = npmManagerForLock(filepath.Base(ws.LockPath))
			} else if fileExists(filepath.Join(ws.RootDir, "bun.lockb")) {
				out[dir] = "bun"
			}
		}
	}
	return out
}

func yarnModernByDir(files []scan.DetectedFile) map[string]bool {
	out := map[string]bool{}
	for _, f := range files {
		dir := filepath.Dir(filepath.Clean(f.RelPath))
		base := filepath.Base(f.RelPath)
		if base == "package.json" && packageJSONDeclaresModernYarn(f.Path) {
			out[dir] = true
		}
		if base == "yarn.lock" && yarnLockIsModern(f.Path) {
			out[dir] = true
		}
		if base == "yarn.lock" && f.Path != "" {
			if _, err := os.Stat(filepath.Join(filepath.Dir(f.Path), ".yarnrc.yml")); err == nil {
				out[dir] = true
			}
		}
	}
	return out
}

func packageJSONDeclaresModernYarn(path string) bool {
	if path == "" {
		return false
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	var manifest struct {
		PackageManager string `json:"packageManager"`
	}
	if err := json.Unmarshal(data, &manifest); err != nil {
		return false
	}
	pm := strings.ToLower(strings.TrimSpace(manifest.PackageManager))
	if !strings.HasPrefix(pm, "yarn@") {
		return false
	}
	ver := strings.TrimPrefix(pm, "yarn@")
	return ver != "" && !strings.HasPrefix(ver, "1.")
}

func yarnLockIsModern(path string) bool {
	if path == "" {
		return false
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	text := string(data)
	if strings.Contains(text, "# yarn lockfile v1") {
		return false
	}
	return strings.Contains(text, "\n__metadata:") || strings.HasPrefix(text, "__metadata:")
}

func npmCommandForManager(p autofix.FixCandidate, pm string, modernYarn bool) string {
	name := p.PackageName
	if p.Method == autofix.MethodParentUpgrade && p.ParentName != "" {
		name = p.ParentName
	}
	switch p.Method {
	case autofix.MethodDirectBump, autofix.MethodOverride:
		switch pm {
		case "yarn", "pnpm", "bun":
			return pm + " install"
		default:
			return "npm install"
		}
	case autofix.MethodParentUpdate:
		if p.ParentName != "" {
			name = p.ParentName
		}
		switch pm {
		case "yarn":
			if modernYarn {
				return "yarn up " + name
			}
			return "yarn upgrade " + name
		case "pnpm", "bun":
			return pm + " update " + name
		default:
			return "npm update " + name
		}
	case autofix.MethodParentUpgrade:
		// Install the PARENT at its resolved version (ParentTarget), not the child's
		// safe version (TargetVer) — upgrading the parent is what pulls the safe child.
		target := p.ParentTarget
		if target == "" {
			target = "<safe-version>"
		}
		switch pm {
		case "yarn":
			if modernYarn {
				return "yarn up " + name + "@" + target
			}
			return "yarn add " + name + "@" + target
		case "pnpm", "bun":
			return pm + " add " + name + "@" + target
		default:
			return "npm install " + name + "@" + target
		}
	default:
		// No method: a fix left for the user. Its suggestion was written as
		// "npm install <name>[@<version>]"; in a bun, pnpm or yarn project that
		// command writes a second lockfile, so say it in the project's manager.
		if rest, ok := strings.CutPrefix(p.Command, "npm install "); ok && rest != "" {
			switch pm {
			case "yarn", "pnpm", "bun":
				return pm + " add " + rest
			}
		}
		return p.Command
	}
}

func pythonCommandForManager(p autofix.FixCandidate, pm string) string {
	switch pm {
	case "uv":
		return "uv sync"
	case "poetry":
		return "poetry update " + p.PackageName
	case "pdm":
		return "pdm update " + p.PackageName
	case "pipenv":
		return "pipenv update " + p.PackageName
	default:
		return p.Command
	}
}

// hasPip3 reports whether a plain-pip plan for the manifest can run as pip3, which
// is the only pip name many Linux and Homebrew Pythons put on PATH. A Pipfile
// belongs to pipenv, so pip3 is no use to it.
func hasPip3(sourceFile string) bool {
	if filepath.Base(filepath.Clean(sourceFile)) == "Pipfile" {
		return false
	}
	_, err := exec.LookPath("pip3")
	return err == nil
}

// pythonFallbackCommand is the install for a manifest when no lockfile chose the
// manager and pip is missing, so pm is whichever resolver the host has. A manager
// is reached here by being installed, not by owning this project, so it gets only
// a command that can read this kind of manifest: `uv sync`, `poetry update` and
// `pdm update` need a pyproject.toml, and `uv sync` beside a requirements file
// stops with "No `pyproject.toml` found". "" means pm cannot install the manifest
// and the fix is manual.
func pythonFallbackCommand(p autofix.FixCandidate, pm string) string {
	base := filepath.Base(filepath.Clean(p.SourceFile))
	pip := autofix.PipCommand(p.SourceFile)
	usesPip := strings.HasPrefix(pip, "pip install")
	switch pm {
	case "pip":
		return p.Command
	case "pip3":
		if usesPip {
			return "pip3" + strings.TrimPrefix(pip, "pip")
		}
	case "uv":
		if base == "pyproject.toml" {
			return pythonCommandForManager(p, pm)
		}
		if usesPip {
			return "uv " + pip
		}
	case "poetry", "pdm":
		if base == "pyproject.toml" {
			return pythonCommandForManager(p, pm)
		}
	case "pipenv":
		if base == "pyproject.toml" || base == "Pipfile" {
			return pythonCommandForManager(p, pm)
		}
		if strings.HasPrefix(pip, "pip install -r ") {
			return "pipenv " + strings.TrimPrefix(pip, "pip ")
		}
	}
	return ""
}

// scanAfterAutofix re-parses the (post-fix) manifests and re-queries the VDB to
// determine which vulnerabilities remain. It routes through the same self-healing
// /v2/cli.sca path as the primary scan (confirmation mode: no reachability,
// snapshot, or persistence) — there is no legacy per-PURL fallback.
//
// It returns the packages it read as well: they are the proof of what is
// installed now. A file that the first scan read (before) and this one cannot is
// an error, because a package that was not read looks the same as one whose
// vulnerabilities are gone.
func scanAfterAutofix(files []scan.DetectedFile, before []cdx.LocalScanResult, root string) ([]scan.ScopedPackage, []scan.EnrichedVuln, error) {
	allPackages, err := packagesAfterAutofix(withNewLocks(files), before)
	if err != nil || len(allPackages) == 0 {
		return nil, nil, err
	}
	vulns, err := confirmVulnsViaCliSCA(allPackages, root)
	if err != nil {
		return nil, nil, err
	}
	return allPackages, vulns, nil
}

func packagesAfterAutofix(files []scan.DetectedFile, before []cdx.LocalScanResult) ([]scan.ScopedPackage, error) {
	wasRead := map[string]bool{}
	for _, r := range before {
		wasRead[r.File.RelPath] = true
	}
	var allPackages []scan.ScopedPackage
	for _, f := range files {
		if f.FileType == scan.FileTypeCycloneDX || f.FileType == scan.FileTypeSPDX {
			components, err := sbomComponentsForScan(f)
			if err != nil {
				if !wasRead[f.RelPath] {
					continue
				}
				return nil, fmt.Errorf("read %s again: %w", f.RelPath, err)
			}
			pkgs := buildPackagesFromCDX(components, f.RelPath)
			allPackages = append(allPackages, pkgs...)
			continue
		}
		if f.ManifestInfo == nil || !f.Supported {
			continue
		}
		pkgs, err := scan.ParseManifestWithScope(f.Path, f.ManifestInfo.Type)
		if err != nil {
			if !wasRead[f.RelPath] {
				continue
			}
			return nil, fmt.Errorf("read %s again: %w", f.RelPath, err)
		}
		for i := range pkgs {
			pkgs[i].SourceFile = f.RelPath
		}
		allPackages = append(allPackages, pkgs...)
	}
	return allPackages, nil
}

// resolvedAutofixFindings is what an autofix proved: per advisory, the version
// the first scan reported it for and the version that took its place. before and
// after are the packages of the two scans, remaining what the second one found.
//
// Nothing is claimed for an advisory the second scan still reports, for a
// version that is still there, or when the second scan read no new version. Each
// plan is judged by the place its file is installed at (readInstalled), so another
// project of the repository cannot stand in for it.
func resolvedAutofixFindings(files []scan.DetectedFile, plans []autofix.FixCandidate, before, after []scan.ScopedPackage, remaining []scan.EnrichedVuln) []*triage.TriageFinding {
	open := map[string]bool{}
	for _, ev := range remaining {
		open[autofixFindingKey(ev.CveID, ev.PackageName, ev.Ecosystem)] = true
	}
	filesAfter := withNewLocks(files)
	installedBefore, installedAfter := readInstalled(files, before), readInstalled(filesAfter, after)
	placeOf := map[string]string{}
	for _, f := range filesAfter {
		if f.ManifestInfo != nil {
			placeOf[filepath.Clean(f.RelPath)] = installPlace(f)
		}
	}

	var findings []*triage.TriageFinding
	claimed := map[string]bool{}
	for _, p := range plans {
		if p.Skipped || p.TargetVer == "" {
			continue
		}
		pkg := autofixPackageKey(p.PackageName, p.Ecosystem)
		place := placeOf[filepath.Clean(p.SourceFile)]
		was, is := installedBefore.versions(place, pkg), installedAfter.versions(place, pkg)
		affected := map[string][]string{}
		for _, in := range p.Found {
			affected[in.CveID] = append(affected[in.CveID], in.Version)
		}
		for _, in := range p.Found {
			key := autofixFindingKey(in.CveID, p.PackageName, p.Ecosystem)
			if open[key] || is[in.Version] {
				continue
			}
			// The version the upgrade put there: one that was not there before,
			// or the target itself when another manifest already had it.
			for _, version := range slices.Sorted(maps.Keys(is)) {
				if was[version] && version != p.TargetVer || slices.Contains(affected[in.CveID], version) {
					continue
				}
				if pair := key + "::" + in.Version + "::" + version; !claimed[pair] {
					claimed[pair] = true
					findings = append(findings, &triage.TriageFinding{
						CVEID:        in.CveID,
						Package:      p.PackageName,
						Ecosystem:    p.Ecosystem,
						InstalledVer: in.Version,
						FixedVer:     version,
						Status:       "fixed",
					})
				}
			}
		}
	}
	return findings
}

func autofixPackageKey(name, ecosystem string) string {
	return strings.ToLower(name) + "::" + strings.ToLower(ecosystem)
}

func autofixFindingKey(cveID, packageName, ecosystem string) string {
	return strings.ToLower(cveID) + "::" + strings.ToLower(packageName) + "::" + strings.ToLower(ecosystem)
}

// autofixAction is what an autofix says it did, in the VEX and in the memory file.
const autofixAction = "fixed by vulnesis sca --sca-autofix"

// autofixStatements says what an upgrade changed: the new version is fixed, and the version
// it replaced is still affected.
func autofixStatements(findings []*triage.TriageFinding) []*triage.TriageFinding {
	out := make([]*triage.TriageFinding, 0, 2*len(findings))
	said := map[string]bool{}
	add := func(f triage.TriageFinding) {
		key := autofixPersistedKey(f.CVEID, f.Package, f.InstalledVer) + "::" + f.Status
		if !said[key] {
			said[key] = true
			out = append(out, &f)
		}
	}
	for _, f := range findings {
		if f == nil {
			continue
		}
		fixed := *f
		fixed.InstalledVer, fixed.FixedVer = f.FixedVer, ""
		fixed.Status, fixed.ActionResponse = "fixed", autofixAction
		add(fixed)
		if f.InstalledVer != "" && f.InstalledVer != f.FixedVer {
			old := *f
			old.Status, old.ActionResponse = "affected", ""
			add(old)
		}
	}
	return out
}

func writeAutofixVEX(root string, findings []*triage.TriageFinding) (string, error) {
	if len(findings) == 0 {
		return "", nil
	}
	data, err := triage.GenerateOpenVEX(autofixStatements(findings), triage.OpenVEXOptions{Tooling: "vulnetix-cli sca-autofix"})
	if err != nil {
		return "", err
	}
	path := filepath.Join(root, ".vulnesis", "vex-autofix.json")
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return "", err
	}
	if err := os.WriteFile(path, data, 0o644); err != nil {
		return "", err
	}
	return path, nil
}

// autofixRows is what the server is told about each fix. fixedVersion stays empty: the
// server reads it as "an upgrade is available", for a version that is still affected.
func autofixRows(persisted []vdb.CliFindingResult, findings []*triage.TriageFinding, plans []autofix.FixCandidate, counts autofix.ProofCounts) []vdb.CliReachabilityPayload {
	byExact := map[string]vdb.CliFindingResult{}
	byPackage := map[string]vdb.CliFindingResult{}
	for _, f := range persisted {
		if f.FindingID == "" || f.PackageName == "" {
			continue
		}
		byPackage[autofixPersistedKey(f.FindingID, f.PackageName, "")] = f
		if f.PackageVersion != "" {
			byExact[autofixPersistedKey(f.FindingID, f.PackageName, f.PackageVersion)] = f
		}
	}

	planByFinding := map[string]autofix.FixCandidate{}
	for _, p := range plans {
		for _, id := range p.CveIDs {
			planByFinding[autofixFindingKey(id, p.PackageName, p.Ecosystem)] = p
		}
	}

	rows := make([]vdb.CliReachabilityPayload, 0, len(findings))
	for _, f := range findings {
		if f == nil || f.CVEID == "" || f.Package == "" {
			continue
		}
		persistedFinding := byExact[autofixPersistedKey(f.CVEID, f.Package, f.InstalledVer)]
		if persistedFinding.FindingUuid == "" {
			persistedFinding = byPackage[autofixPersistedKey(f.CVEID, f.Package, "")]
		}
		plan := planByFinding[autofixFindingKey(f.CVEID, f.Package, f.Ecosystem)]
		evidence, _ := json.Marshal(autofixEvidencePayload(f, plan, counts))
		rows = append(rows, vdb.CliReachabilityPayload{
			CveID:       f.CVEID,
			FindingUuid: persistedFinding.FindingUuid,
			PackageName: f.Package,
			// The statement is about the version that is installed now; the evidence names both.
			PackageVersion:  f.FixedVer,
			Ecosystem:       f.Ecosystem,
			Source:          "SYMBOL_FALLBACK",
			Verdict:         "UNREACHABLE",
			EvidenceJSON:    string(evidence),
			MemoryVexStatus: "fixed",
			MemoryVexAction: autofixAction,
		})
	}
	return rows
}

func postAutofixVEXToSnapshot(snapshotUuid string, persisted []vdb.CliFindingResult, findings []*triage.TriageFinding, plans []autofix.FixCandidate, counts autofix.ProofCounts, gitCtx *gitctx.GitContext, sysInfo *gitctx.SystemInfo, rootPath string, packages []scan.ScopedPackage, w io.Writer) {
	if snapshotUuid == "" || len(findings) == 0 || isUnauthenticatedScan() {
		return
	}
	if w == nil {
		w = os.Stderr
	}
	client := newCliClient()
	if client == nil {
		return
	}

	rows := autofixRows(persisted, findings, plans, counts)
	if len(rows) == 0 {
		return
	}

	env := buildCliEnv(gitCtx, sysInfo)
	enrichCliEnvForSCA(&env, rootPath, packages, gitCtx)
	resp, err := client.CliSCAReachability(env, vdb.CliSCAReachabilityRequest{
		IngestionSnapshotUuid: snapshotUuid,
		Results:               rows,
	})
	if err != nil {
		notice.Warnf(w, "autofix VEX publish failed: %v", err)
		return
	}
	if resp != nil && resp.Data.VEXUrl != "" {
		fmt.Fprintf(w, "  autofix VEX published: %s\n", resp.Data.VEXUrl)
	}
}

func autofixEvidencePayload(f *triage.TriageFinding, plan autofix.FixCandidate, counts autofix.ProofCounts) map[string]any {
	payload := map[string]any{
		"source":        "vulnetix-cli sca-autofix",
		"installed":     "",
		"fixed_version": "",
		"proof_of_work": map[string]int{
			"direct":                    counts.Direct,
			"transitive_parent_update":  counts.TransitiveParentUpdate,
			"transitive_parent_upgrade": counts.TransitiveParentUpgrade,
			"transitive_override":       counts.TransitiveOverride,
			"unresolved_deep_chains":    counts.UnresolvedDeepChains,
		},
	}
	if f != nil {
		payload["installed"] = f.InstalledVer
		payload["fixed_version"] = f.FixedVer
	}
	if plan.PackageName != "" {
		payload["package"] = plan.PackageName
		payload["ecosystem"] = plan.Ecosystem
		payload["method"] = string(plan.Method)
		payload["command"] = plan.Command
		payload["source_file"] = plan.SourceFile
		payload["target_version"] = plan.TargetVer
		payload["parent_name"] = plan.ParentName
		payload["parent_range"] = plan.ParentRange
		payload["parent_target"] = plan.ParentTarget
		payload["reason"] = plan.Reason
	}
	return payload
}

// noFixAction is the VEX action statement for a package without a fix. No person has accepted a risk.
const noFixAction = "no fix available: none of the versions checked is free of known vulnerabilities"

// skippedPlansWithNoSafeVersion returns the plans that were skipped because the server checked
// versions and every one of them has findings. A package that nobody checked is not among them.
func skippedPlansWithNoSafeVersion(plans []autofix.FixCandidate) []autofix.FixCandidate {
	var out []autofix.FixCandidate
	for _, p := range plans {
		if p.Skipped && p.SkipCause == autofix.SkipNoneClean {
			out = append(out, p)
		}
	}
	return out
}

// writeRiskAcceptedVEX generates an OpenVEX document for packages that could
// not be fixed because every version checked has vulnerabilities. It says
// "affected, no fix available" and is written to
// .vulnesis/vex-risk-accepted.json, whose name is older than that wording.
func writeRiskAcceptedVEX(root string, skipped []autofix.FixCandidate, enrichedVulns []scan.EnrichedVuln) (string, error) {
	if len(skipped) == 0 {
		return "", nil
	}

	skipSet := map[string]bool{}
	for _, p := range skipped {
		skipSet[strings.ToLower(p.PackageName+"::"+p.Ecosystem)] = true
	}

	var findings []*triage.TriageFinding
	seen := map[string]bool{}
	for i := range enrichedVulns {
		v := &enrichedVulns[i]
		if !skipSet[strings.ToLower(v.PackageName+"::"+v.Ecosystem)] {
			continue
		}
		key := strings.ToLower(v.CveID + "::" + v.PackageName)
		if seen[key] {
			continue
		}
		seen[key] = true
		findings = append(findings, &triage.TriageFinding{
			CVEID:          v.CveID,
			Package:        v.PackageName,
			Ecosystem:      v.Ecosystem,
			InstalledVer:   v.PackageVer,
			Status:         "affected",
			ActionResponse: noFixAction,
		})
	}
	if len(findings) == 0 {
		return "", nil
	}

	data, err := triage.GenerateOpenVEX(findings, triage.OpenVEXOptions{Tooling: "vulnetix-cli sca-autofix"})
	if err != nil {
		return "", err
	}
	path := filepath.Join(root, ".vulnesis", "vex-risk-accepted.json")
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return "", err
	}
	if err := os.WriteFile(path, data, 0o644); err != nil {
		return "", err
	}
	return path, nil
}

// postRiskAcceptedVEXToSnapshot posts VEX entries for packages of which every
// version checked has vulnerabilities. Mirrors postAutofixVEXToSnapshot but
// uses Verdict "AFFECTED" and VEX status "affected".
func postRiskAcceptedVEXToSnapshot(snapshotUuid string, persisted []vdb.CliFindingResult, skipped []autofix.FixCandidate, enrichedVulns []scan.EnrichedVuln, counts autofix.ProofCounts, gitCtx *gitctx.GitContext, sysInfo *gitctx.SystemInfo, rootPath string, packages []scan.ScopedPackage, w io.Writer) {
	if snapshotUuid == "" || len(skipped) == 0 || isUnauthenticatedScan() {
		return
	}
	if w == nil {
		w = os.Stderr
	}
	client := newCliClient()
	if client == nil {
		return
	}

	byExact := map[string]vdb.CliFindingResult{}
	byPackage := map[string]vdb.CliFindingResult{}
	for _, f := range persisted {
		if f.FindingID == "" || f.PackageName == "" {
			continue
		}
		byPackage[autofixPersistedKey(f.FindingID, f.PackageName, "")] = f
		if f.PackageVersion != "" {
			byExact[autofixPersistedKey(f.FindingID, f.PackageName, f.PackageVersion)] = f
		}
	}

	skipSet := map[string]bool{}
	planByFinding := map[string]autofix.FixCandidate{}
	for _, p := range skipped {
		skipSet[strings.ToLower(p.PackageName+"::"+p.Ecosystem)] = true
		for _, id := range p.CveIDs {
			planByFinding[autofixFindingKey(id, p.PackageName, p.Ecosystem)] = p
		}
	}

	seen := map[string]bool{}
	var rows []vdb.CliReachabilityPayload
	for i := range enrichedVulns {
		v := &enrichedVulns[i]
		if !skipSet[strings.ToLower(v.PackageName+"::"+v.Ecosystem)] {
			continue
		}
		key := strings.ToLower(v.CveID + "::" + v.PackageName)
		if seen[key] {
			continue
		}
		seen[key] = true

		pf := byExact[autofixPersistedKey(v.CveID, v.PackageName, v.PackageVer)]
		if pf.FindingUuid == "" {
			pf = byPackage[autofixPersistedKey(v.CveID, v.PackageName, "")]
		}
		plan := planByFinding[autofixFindingKey(v.CveID, v.PackageName, v.Ecosystem)]
		f := &triage.TriageFinding{
			CVEID:        v.CveID,
			Package:      v.PackageName,
			Ecosystem:    v.Ecosystem,
			InstalledVer: v.PackageVer,
		}
		evidence, _ := json.Marshal(autofixEvidencePayload(f, plan, counts))
		rows = append(rows, vdb.CliReachabilityPayload{
			CveID:                  v.CveID,
			FindingUuid:            pf.FindingUuid,
			PackageName:            v.PackageName,
			PackageVersion:         v.PackageVer,
			Ecosystem:              v.Ecosystem,
			Source:                 "SAFE_HARBOUR_ANALYSIS",
			Verdict:                "AFFECTED",
			EvidenceJSON:           string(evidence),
			MemoryVexStatus:        "affected",
			MemoryVexJustification: "",
			MemoryVexAction:        noFixAction,
		})
	}
	if len(rows) == 0 {
		return
	}

	env := buildCliEnv(gitCtx, sysInfo)
	enrichCliEnvForSCA(&env, rootPath, packages, gitCtx)
	resp, err := client.CliSCAReachability(env, vdb.CliSCAReachabilityRequest{
		IngestionSnapshotUuid: snapshotUuid,
		Results:               rows,
	})
	if err != nil {
		notice.Warnf(w, "VEX publish failed for packages without a fix: %v", err)
		return
	}
	if resp != nil && resp.Data.VEXUrl != "" {
		fmt.Fprintf(w, "  VEX (no fix available) published: %s\n", resp.Data.VEXUrl)
	}
}

func autofixPersistedKey(cveID, packageName, version string) string {
	return strings.ToLower(cveID) + "::" + strings.ToLower(packageName) + "::" + version
}

// recordAutofixMemoryEvents writes what an autofix fixed. The memory has one record for a
// vulnerability, whatever packages it is in. While the last scan still reports it (open),
// for another package or version, only the history says that this one was fixed. The same
// goes for one that somebody judged as not affected: that judgement is theirs.
func recordAutofixMemoryEvents(mem *memory.Memory, findings []*triage.TriageFinding, open []scan.EnrichedVuln) {
	if mem == nil || len(findings) == 0 {
		return
	}
	if mem.Findings == nil {
		mem.Findings = map[string]memory.FindingRecord{}
	}
	stillOpen := map[string]bool{}
	for _, v := range open {
		stillOpen[strings.ToUpper(v.CveID)] = true
	}
	now := time.Now().UTC().Format(time.RFC3339)
	for _, f := range findings {
		if f == nil || f.CVEID == "" {
			continue
		}
		rec := mem.Findings[f.CVEID]
		detail := fmt.Sprintf("%s %s -> %s via vulnesis sca --sca-autofix", f.Package, f.InstalledVer, f.FixedVer)
		if !hasAutofixHistory(rec, detail) {
			rec.History = append(rec.History, memory.HistoryEntry{
				Date:   now,
				Event:  "autofix-applied",
				Detail: detail,
			})
		}
		if stillOpen[strings.ToUpper(f.CVEID)] || rec.Status == "not_affected" {
			mem.Findings[f.CVEID] = rec
			continue
		}
		if rec.Package == "" {
			rec.Package = f.Package
		}
		if rec.Ecosystem == "" {
			rec.Ecosystem = f.Ecosystem
		}
		rec.Status = "fixed"
		rec.Source = "vulnetix-sca"
		rec.Tool = memory.ToolSCA
		rec.Justification = ""
		rec.ActionResponse = autofixAction
		if rec.Versions == nil {
			rec.Versions = &memory.VersionInfo{}
		}
		if rec.Versions.Current == "" {
			rec.Versions.Current = f.InstalledVer
		}
		rec.Versions.FixedIn = f.FixedVer
		rec.Versions.FixSource = "sca-autofix"
		if rec.Remediation == nil {
			rec.Remediation = &memory.RemediationData{}
		}
		rec.Remediation.FixAvailability = "available"
		rec.Remediation.FixVersion = f.FixedVer
		mem.Findings[f.CVEID] = rec
	}
}

func hasAutofixHistory(rec memory.FindingRecord, detail string) bool {
	for _, h := range rec.History {
		if h.Event == "autofix-applied" && h.Detail == detail {
			return true
		}
	}
	return false
}
