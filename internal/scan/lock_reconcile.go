package scan

import (
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/BurntSushi/toml"
)

// ParsedManifest is one parsed dependency file as ReconcileWithSiblingLocks
// sees it: what the file declares (before the build-or-lock gate narrowed it)
// and what the scan keeps of it.
type ParsedManifest struct {
	RelPath  string
	Info     *ManifestInfo
	Declared []ScopedPackage
	Packages []ScopedPackage
}

// ReconcileWithSiblingLocks settles a manifest against the lock beside it, for
// every ecosystem at once. When a directory holds a manifest and a lock of the
// same ecosystem that was parsed (Cargo.toml + Cargo.lock, pyproject.toml +
// poetry.lock, Gemfile + Gemfile.lock, composer.json + composer.lock, ...):
//
//   - The lock holds the installed versions, so a version the manifest only
//     took from a requirement is not a version: Cargo's "1.0" means ^1.0, and
//     kept, tokio@1.0 was queried beside the tokio 1.40.0 the lock pins and
//     reported CRITICAL for advisories fixed years earlier. Such packages are
//     dropped from the manifest when the lock holds them. Exact pins stay, as
//     before, and so does a range the lock does not hold: it is reported
//     unresolved rather than vanishing.
//   - The manifest is what says which dependencies are direct, and most locks
//     (poetry.lock, Cargo.lock, composer.lock, Gemfile.lock) do not record it.
//     Each lock package the manifest declares directly is marked IsDirect, so
//     the dependency graph and --filter direct see it even when the manifest's
//     own entry was dropped for being a range.
//
// Go is left alone: go.mod is itself resolved (minimal version selection) and
// go.sum is a checksum list, not an install. A lock that yielded no packages
// (bun.lockb, which is never read) settles nothing.
func ReconcileWithSiblingLocks(files []ParsedManifest) {
	type dirEco struct{ dir, eco string }
	locks := map[dirEco][]int{}
	for i, f := range files {
		if f.Info == nil || !f.Info.IsLock || len(f.Packages) == 0 || !reconcilesWithLock(f.Info.Ecosystem) {
			continue
		}
		k := dirEco{filepath.Dir(f.RelPath), f.Info.Ecosystem}
		locks[k] = append(locks[k], i)
	}
	if len(locks) == 0 {
		return
	}
	for i := range files {
		f := &files[i]
		if f.Info == nil || f.Info.IsLock || !reconcilesWithLock(f.Info.Ecosystem) {
			continue
		}
		lockIdx := locks[dirEco{filepath.Dir(f.RelPath), f.Info.Ecosystem}]
		if len(lockIdx) == 0 {
			continue
		}
		eco := f.Info.Ecosystem
		direct := map[string]bool{}
		for _, p := range f.Declared {
			if p.IsDirect && p.Name != "" {
				direct[lockPackageKey(eco, p.Name)] = true
			}
		}
		inLock := map[string]bool{}
		for _, li := range lockIdx {
			lp := files[li].Packages
			for j := range lp {
				k := lockPackageKey(eco, lp[j].Name)
				inLock[k] = true
				if direct[k] {
					lp[j].IsDirect = true
				}
			}
		}
		kept := f.Packages[:0:0]
		for _, p := range f.Packages {
			// A parser that leaves VersionSpec empty and puts the range in Version
			// (deno.json's "jsr:@std/http@^1.0.0" → "^1.0.0") is judged by the
			// version itself. A range is dropped only when a sibling lock holds the
			// package: requirements-dev.txt's pytest>=8 beside a poetry.lock with no
			// pytest is not installed by that lock, and dropping it hid it from
			// the scan entirely instead of reporting it unresolved.
			if p.Version != "" && len(p.Checksums) == 0 && (!IsResolvedVersion(p.Version) || !IsVersionSpecPinnedFor(eco, p.VersionSpec)) &&
				inLock[lockPackageKey(eco, p.Name)] {
				continue
			}
			kept = append(kept, p)
		}
		f.Packages = kept
	}
}

// reconcilesWithLock reports whether a manifest of eco defers to a sibling lock.
func reconcilesWithLock(eco string) bool {
	switch eco {
	case "", "golang", "ci", "docker", "shell":
		return false
	}
	return true
}

// lockPackageKey is the name a manifest and its lock agree on: PyPI names are
// compared normalised (PEP 503), every other ecosystem case-insensitively.
func lockPackageKey(eco, name string) string {
	n := strings.ToLower(strings.TrimSpace(name))
	if eco == "pypi" {
		n = strings.NewReplacer("-", "_", ".", "_").Replace(n)
	}
	return n
}

// IsVersionSpecPinnedFor is IsVersionSpecPinned with the ecosystem's own
// meaning of a bare version. In a Cargo.toml a bare "1.0" is a caret
// requirement (^1.0) and only "=1.0.3" is exact.
func IsVersionSpecPinnedFor(eco, spec string) bool {
	spec = strings.TrimSpace(spec)
	if eco == "cargo" && spec != "" {
		return strings.HasPrefix(spec, "=")
	}
	return IsVersionSpecPinned(spec)
}

// DeclaredDependencies is what a manifest declares, for ReconcileWithSiblingLocks
// to mark direct in the lock beside it: the parsed packages, and for a
// pyproject.toml the Poetry tables the parser does not read
// ([tool.poetry.dependencies], [tool.poetry.dev-dependencies] and
// [tool.poetry.group.<name>.dependencies]). Without them a Poetry project had no
// direct dependency at all, and --filter direct reported it CLEAN.
//
// The Poetry names only mark lock packages direct; they are never queried, so
// Poetry's version syntax (a bare "2.32.3" is exact, "^2.32" a range) does not
// matter here. Reading them belongs in vdb-sca-match's pyproject parser; this
// covers the gap until it does.
func DeclaredDependencies(path, manifestType string, parsed []ScopedPackage) []ScopedPackage {
	if !strings.EqualFold(manifestType, "pyproject.toml") {
		return parsed
	}
	names := poetryDeclaredNames(path)
	if len(names) == 0 {
		return parsed
	}
	out := append([]ScopedPackage(nil), parsed...)
	have := map[string]bool{}
	for _, p := range parsed {
		have[lockPackageKey("pypi", p.Name)] = true
	}
	for _, n := range names {
		if have[lockPackageKey("pypi", n.name)] {
			continue
		}
		have[lockPackageKey("pypi", n.name)] = true
		out = append(out, ScopedPackage{Name: n.name, Ecosystem: "pypi", Scope: n.scope, IsDirect: true})
	}
	return out
}

type poetryName struct{ name, scope string }

// poetryDeclaredNames reads the dependency names of a pyproject.toml's Poetry
// tables, in file order of the tables. "python" is the interpreter, not a package.
func poetryDeclaredNames(path string) []poetryName {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var doc struct {
		Tool struct {
			Poetry struct {
				Dependencies    map[string]any `toml:"dependencies"`
				DevDependencies map[string]any `toml:"dev-dependencies"`
				Group           map[string]struct {
					Dependencies map[string]any `toml:"dependencies"`
				} `toml:"group"`
			} `toml:"poetry"`
		} `toml:"tool"`
	}
	if _, err := toml.Decode(string(data), &doc); err != nil {
		return nil
	}
	var out []poetryName
	add := func(m map[string]any, scope string) {
		keys := make([]string, 0, len(m))
		for k := range m {
			if !strings.EqualFold(k, "python") {
				keys = append(keys, k)
			}
		}
		sort.Strings(keys)
		for _, k := range keys {
			out = append(out, poetryName{k, scope})
		}
	}
	p := doc.Tool.Poetry
	add(p.Dependencies, ScopeProduction)
	add(p.DevDependencies, ScopeDevelopment)
	groups := make([]string, 0, len(p.Group))
	for g := range p.Group {
		groups = append(groups, g)
	}
	sort.Strings(groups)
	for _, g := range groups {
		scope := ScopeDevelopment
		if strings.EqualFold(g, "main") {
			scope = ScopeProduction
		}
		add(p.Group[g].Dependencies, scope)
	}
	return out
}
