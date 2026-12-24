package cmd

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/vulnesis/cli/internal/scan"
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
	for _, f := range files {
		if f.ManifestInfo == nil {
			continue // an SBOM says what somebody wrote down, not what is installed here
		}
		byPath[filepath.Clean(f.RelPath)] = f
		// A lock file that this scan did not read still means that the manifest is no proof.
		if isInstallLock(f) || f.Path != "" && len(installLocks(installDir(f), f.ManifestInfo.Ecosystem)) > 0 {
			locked[installPlace(f)] = true
		}
	}
	out := installedIn{}
	for _, p := range packages {
		f, ok := byPath[filepath.Clean(p.SourceFile)]
		if !ok {
			continue
		}
		place := installPlace(f)
		if locked[place] && !isInstallLock(f) || !isInstalledVersion(p, isInstallLock(f)) {
			continue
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
		if _, err := os.Stat(filepath.Join(dir, ".git")); err == nil {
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

// installLocks names the lock files of an ecosystem in dir.
func installLocks(dir, ecosystem string) []string {
	var out []string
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
			info := scan.ManifestFiles[name]
			// bun.lockb is binary and is not read: it proves nothing, but it does say that
			// the manifest is not the proof.
			out = append(out, scan.DetectedFile{Path: filepath.Join(filepath.Dir(f.Path), name), RelPath: rel,
				FileType: f.FileType, ManifestInfo: &info, Supported: name != "bun.lockb"})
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
