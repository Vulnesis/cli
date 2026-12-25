package cmd

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"

	autofix "github.com/vulnesis/cli/internal/fix"
	"github.com/vulnesis/cli/internal/scan"
	"github.com/vulnesis/cli/internal/triage"
)

// installedIn holds the versions that are installed, by place (installPlace) and package. An
// autofix edits a manifest, so what the manifest says afterwards is what we wrote. Where a
// lock file stands, only that one says what the package manager installed.
type installedIn map[string]map[string]map[string]bool

func (in installedIn) versions(place, pkg string) map[string]bool { return in[place][pkg] }

// readInstalled sorts the packages of a scan by place.
func readInstalled(files []scan.DetectedFile, packages []scan.ScopedPackage) installedIn {
	byPath := map[string]scan.DetectedFile{}
	locked := map[string]bool{}
	read := map[string]bool{} // the files that a package came from
	for _, p := range packages {
		read[filepath.Clean(p.SourceFile)] = true
	}
	// Two package managers in one place: it is not known which one installs, so a lock file
	// that was not read, or not understood, leaves the place without proof.
	unread := map[string]bool{}
	for _, f := range files {
		if f.ManifestInfo == nil {
			continue // an SBOM says what somebody wrote down, not what is installed here
		}
		byPath[filepath.Clean(f.RelPath)] = f
		// A lock file that this scan did not read still means that the manifest is no proof.
		place := installPlace(f)
		if isInstallLock(f) {
			locked[place] = true
			unread[place] = unread[place] || !read[filepath.Clean(f.RelPath)]
		}
		if f.Path == "" {
			continue
		}
		dir := installDir(f)
		for _, name := range installLocks(dir, f.ManifestInfo.Ecosystem) {
			locked[place] = true
			up, err := filepath.Rel(absDir(f.Path), filepath.Join(dir, name))
			unread[place] = unread[place] || err != nil || !read[filepath.Join(filepath.Dir(filepath.Clean(f.RelPath)), up)]
		}
	}
	replaced := map[string]map[string]bool{}
	out := installedIn{}
	for _, p := range packages {
		f, ok := byPath[filepath.Clean(p.SourceFile)]
		if !ok {
			continue
		}
		place := installPlace(f)
		if unread[place] || locked[place] && !isInstallLock(f) || !isInstalledVersion(p, isInstallLock(f)) {
			continue
		}
		if f.ManifestInfo.Ecosystem == "golang" && f.Path != "" {
			if replaced[f.Path] == nil {
				replaced[f.Path] = goReplaced(f.Path)
			}
			if replaced[f.Path][p.Name] {
				continue // the build uses something else than the version that go.mod requires
			}
		}
		key := autofixPackageKey(p.Name, p.Ecosystem)
		if out[place] == nil {
			out[place] = map[string]map[string]bool{}
		}
		if out[place][key] == nil {
			out[place][key] = map[string]bool{}
		}
		out[place][key][p.Version] = true
	}
	return out
}

// isInstallLock leaves out go.sum, a list of checksums: go.mod is what a Go build uses.
func isInstallLock(f scan.DetectedFile) bool {
	return f.ManifestInfo != nil && f.ManifestInfo.IsLock && f.ManifestInfo.Ecosystem != "golang"
}

// installPlace is where the files stand that are installed together: the directory and the
// ecosystem. A member of a workspace is installed at the root that has the lock file.
func installPlace(f scan.DetectedFile) string {
	dir := filepath.Dir(filepath.Clean(f.RelPath))
	if f.Path != "" {
		if up, err := filepath.Rel(absDir(f.Path), installDir(f)); err == nil {
			dir = filepath.Join(dir, up)
		}
	}
	eco := ""
	if f.ManifestInfo != nil {
		eco = f.ManifestInfo.Ecosystem
	}
	return filepath.ToSlash(dir) + "::" + eco
}

func absDir(path string) string {
	dir := filepath.Dir(path)
	if abs, err := filepath.Abs(dir); err == nil {
		return abs
	}
	return dir
}

// installDir is the directory of the lock file that covers a dependency file, which need not
// be among the scanned files, else the file's own. An npm workspace names its members. For
// the other ecosystems the nearest lock file above counts, up to the root of the repository.
func installDir(f scan.DetectedFile) string {
	own := absDir(f.Path)
	if f.ManifestInfo == nil || f.ManifestInfo.IsLock || f.ManifestInfo.Ecosystem == "" {
		return own
	}
	eco := f.ManifestInfo.Ecosystem
	switch {
	case len(installLocks(own, eco)) > 0:
		return own
	case eco == "npm":
		if ws, ok := scan.FindNpmWorkspace(own); ok && len(installLocks(ws.RootDir, eco)) > 0 {
			return ws.RootDir
		}
		return own
	case strings.HasPrefix(f.ManifestInfo.Type, "requirements"):
		return own // pip installs it by itself
	}
	for dir := own; ; {
		if scan.IsRepoRoot(dir) {
			return own
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return own
		}
		dir = parent
		if len(installLocks(dir, eco)) > 0 {
			return dir
		}
	}
}

// unreadLocks are lock files that no scan reads, with their ecosystem.
var unreadLocks = map[string]string{"pdm.lock": "pypi", "conda-lock.yml": "conda", "pixi.lock": "conda"}

// installLocks names the lock files of an ecosystem in dir.
func installLocks(dir, ecosystem string) []string {
	var out []string
	for name, eco := range unreadLocks {
		if st, err := os.Stat(filepath.Join(dir, name)); eco == ecosystem && err == nil && !st.IsDir() {
			out = append(out, name)
		}
	}
	for name, info := range scan.ManifestFiles {
		if !info.IsLock || info.Ecosystem != ecosystem || ecosystem == "golang" {
			continue
		}
		if st, err := os.Stat(filepath.Join(dir, name)); err == nil && !st.IsDir() {
			out = append(out, name)
		}
	}
	return out
}

// withNewLocks adds the lock files that the install wrote beside a manifest that had none.
func withNewLocks(files []scan.DetectedFile) []scan.DetectedFile {
	known := map[string]bool{}
	for _, f := range files {
		known[filepath.Clean(f.RelPath)] = true
	}
	out := append([]scan.DetectedFile(nil), files...)
	for _, f := range files {
		if f.ManifestInfo == nil || f.ManifestInfo.IsLock || f.Path == "" {
			continue
		}
		for _, name := range installLocks(filepath.Dir(f.Path), f.ManifestInfo.Ecosystem) {
			rel := filepath.Join(filepath.Dir(f.RelPath), name)
			if known[rel] {
				continue
			}
			known[rel] = true
			info, ok := scan.ManifestFiles[name]
			if !ok {
				continue // one of unreadLocks: readInstalled finds it on the disk
			}
			// bun.lockb is binary and is not read: it proves nothing, but it does say that
			// the manifest is not the proof.
			out = append(out, scan.DetectedFile{Path: filepath.Join(filepath.Dir(f.Path), name), RelPath: rel,
				FileType: f.FileType, ManifestInfo: &info, Supported: name != "bun.lockb"})
		}
	}
	return out
}

// goReplaced names the modules that a go.mod, or the go.work that covers it, replaces.
func goReplaced(goMod string) map[string]bool {
	out := map[string]bool{}
	addGoReplaces(out, goMod)
	for dir := absDir(goMod); ; dir = filepath.Dir(dir) {
		if work := filepath.Join(dir, "go.work"); fileExists(work) {
			addGoReplaces(out, work)
			return out
		}
		if scan.IsRepoRoot(dir) || filepath.Dir(dir) == dir {
			return out
		}
	}
}

func addGoReplaces(out map[string]bool, path string) {
	data, err := os.ReadFile(path)
	if err != nil {
		return
	}
	block := false
	for _, line := range strings.Split(string(data), "\n") {
		line, _, _ = strings.Cut(line, "//")
		f := strings.Fields(strings.ReplaceAll(line, "(", " ( "))
		switch {
		case len(f) == 0:
		case block && f[0] == ")":
			block = false
		case !block && f[0] == "replace" && len(f) > 1 && f[1] == "(":
			block = true
		case !block && f[0] == "replace" && len(f) > 1:
			out[strings.Trim(f[1], "\"`")] = true
		case block:
			out[strings.Trim(f[0], "\"`")] = true
		}
	}
}

// lockNotes says where to scan for the plans that stay unconfirmed because the lock file
// that covers them stands above the scanned folder.
func lockNotes(files []scan.DetectedFile, plans []autofix.FixCandidate, resolved []*triage.TriageFinding) []string {
	scanned := map[string]bool{}
	for _, f := range files {
		if isInstallLock(f) {
			scanned[installPlace(f)] = true
		}
	}
	var out []string
	for _, f := range files {
		if f.ManifestInfo == nil || f.Path == "" || scanned[installPlace(f)] {
			continue
		}
		dir := installDir(f)
		if dir == absDir(f.Path) {
			continue
		}
		for _, p := range plans {
			if !p.Skipped && filepath.Clean(p.SourceFile) == filepath.Clean(f.RelPath) && len(confirmedVersions(p, resolved)) == 0 {
				out = append(out, f.RelPath+" may be installed by the lock file in "+dir+". Scan that folder to confirm the fix.")
				break
			}
		}
	}
	return out
}

var (
	wildcardPart = regexp.MustCompile(`(^|\.)[xX*](\.|$)`)
	npmFull      = regexp.MustCompile(`^[v=\s]*\d+\.\d+\.\d+`)
)

// isInstalledVersion reports whether a package was read at one version. A range says what may
// be installed, and so does "1.x", "1.0.*" or, in a package.json, "1.2".
func isInstalledVersion(p scan.ScopedPackage, fromLock bool) bool {
	if !scan.IsResolvedVersion(p.Version) || strings.ContainsAny(p.Version, " ,<>=*") || wildcardPart.MatchString(p.Version) {
		return false
	}
	if fromLock {
		return true
	}
	if p.VersionSpec != "" && (!scan.IsVersionSpecPinnedFor(p.Ecosystem, p.VersionSpec) || strings.ContainsAny(p.VersionSpec, ",*|") || wildcardPart.MatchString(p.VersionSpec)) {
		return false
	}
	return p.Ecosystem != "npm" || npmFull.MatchString(p.Version)
}
