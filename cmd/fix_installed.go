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
		if isInstallLock(f) {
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
// ecosystem. A member of an npm workspace is installed at the root that has the lock file.
func installPlace(f scan.DetectedFile) string {
	dir := filepath.Dir(filepath.Clean(f.RelPath))
	if filepath.Base(f.RelPath) == "package.json" && f.Path != "" && !hasInstallLock(filepath.Dir(f.Path), "npm") {
		if ws, ok := scan.FindNpmWorkspace(filepath.Dir(f.Path)); ok && ws.LockPath != "" {
			if member, err := filepath.Abs(filepath.Dir(f.Path)); err == nil {
				if up, err := filepath.Rel(member, ws.RootDir); err == nil {
					dir = filepath.Join(dir, up)
				}
			}
		}
	}
	eco := ""
	if f.ManifestInfo != nil {
		eco = f.ManifestInfo.Ecosystem
	}
	return filepath.ToSlash(dir) + "::" + eco
}

func hasInstallLock(dir, ecosystem string) bool {
	return len(installLocks(dir, ecosystem)) > 0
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
