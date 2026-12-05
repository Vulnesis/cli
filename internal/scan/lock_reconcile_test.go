package scan

import (
	"os"
	"path/filepath"
	"testing"
)

// TestReconcileDropsCargoRequirementsBesideTheLock is the rust-cargo-lock UAT
// case: Cargo.toml's "1.0" is ^1.0, and kept it was queried as tokio@1.0 beside
// the tokio 1.40.0 the lock pins, reporting advisories fixed years earlier.
func TestReconcileDropsCargoRequirementsBesideTheLock(t *testing.T) {
	cargo := &ManifestInfo{Type: "Cargo.toml", Ecosystem: "cargo"}
	lock := &ManifestInfo{Type: "Cargo.lock", Ecosystem: "cargo", IsLock: true}
	toml := []ScopedPackage{
		{Name: "tokio", Version: "1.0", VersionSpec: "1.0", IsDirect: true},
		{Name: "serde", Version: "1.0.210", VersionSpec: "=1.0.210", IsDirect: true},
	}
	files := []ParsedManifest{
		{RelPath: "Cargo.toml", Info: cargo, Declared: toml, Packages: toml},
		{RelPath: "Cargo.lock", Info: lock, Packages: []ScopedPackage{
			{Name: "tokio", Version: "1.40.0"}, {Name: "serde", Version: "1.0.210"}, {Name: "mio", Version: "1.0.2"},
		}},
	}
	ReconcileWithSiblingLocks(files)

	if got := files[0].Packages; len(got) != 1 || got[0].Name != "serde" {
		t.Fatalf("Cargo.toml should keep only the exact pin, got %+v", got)
	}
	direct := map[string]bool{}
	for _, p := range files[1].Packages {
		direct[p.Name] = p.IsDirect
	}
	if !direct["tokio"] || !direct["serde"] || direct["mio"] {
		t.Fatalf("lock direct-ness should follow the manifest: %v", direct)
	}
}

// TestReconcileLeavesAManifestWithoutALockAlone: no sibling lock, no change.
func TestReconcileLeavesAManifestWithoutALockAlone(t *testing.T) {
	cargo := &ManifestInfo{Type: "Cargo.toml", Ecosystem: "cargo"}
	pkgs := []ScopedPackage{{Name: "tokio", Version: "1.0", VersionSpec: "1.0", IsDirect: true}}
	files := []ParsedManifest{
		{RelPath: "a/Cargo.toml", Info: cargo, Declared: pkgs, Packages: pkgs},
		{RelPath: "b/Cargo.lock", Info: &ManifestInfo{Type: "Cargo.lock", Ecosystem: "cargo", IsLock: true},
			Packages: []ScopedPackage{{Name: "tokio", Version: "1.40.0"}}},
	}
	ReconcileWithSiblingLocks(files)
	if len(files[0].Packages) != 1 {
		t.Fatalf("a manifest in another directory than the lock must be kept: %+v", files[0].Packages)
	}
	if files[1].Packages[0].IsDirect {
		t.Fatal("a lock in another directory must not be marked from this manifest")
	}
}

// TestPoetryDependenciesMarkTheLockDirect is the python-poetry-lock UAT case:
// the pyproject parser does not read [tool.poetry.dependencies], so no package
// was direct and --filter direct said CLEAN over vulnerable requests/pydantic.
func TestPoetryDependenciesMarkTheLockDirect(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "pyproject.toml")
	if err := os.WriteFile(path, []byte(`[tool.poetry]
name = "x"

[tool.poetry.dependencies]
python = "^3.12"
requests = "2.32.3"
Pydantic = "^2.9"

[tool.poetry.group.dev.dependencies]
pytest = "^8"
`), 0o644); err != nil {
		t.Fatal(err)
	}
	declared := DeclaredDependencies(path, "pyproject.toml", nil)
	files := []ParsedManifest{
		{RelPath: "pyproject.toml", Info: &ManifestInfo{Type: "pyproject.toml", Ecosystem: "pypi"}, Declared: declared},
		{RelPath: "poetry.lock", Info: &ManifestInfo{Type: "poetry.lock", Ecosystem: "pypi", IsLock: true}, Packages: []ScopedPackage{
			{Name: "requests", Version: "2.32.3"}, {Name: "pydantic", Version: "2.9.2"},
			{Name: "pytest", Version: "8.3.0"}, {Name: "urllib3", Version: "2.2.3"},
		}},
	}
	ReconcileWithSiblingLocks(files)
	got := map[string]bool{}
	for _, p := range files[1].Packages {
		got[p.Name] = p.IsDirect
	}
	if !got["requests"] || !got["pydantic"] || !got["pytest"] || got["urllib3"] {
		t.Fatalf("poetry-declared packages should be direct in the lock, transitive ones not: %v", got)
	}
	g := BuildPypiDepGraph(nil, files[1].Packages)
	if !g.IsDirect("requests") || g.IsDirect("urllib3") {
		t.Fatalf("the pypi graph should read lock direct-ness: %v", g.DirectDeps)
	}
}

// TestReconcileKeepsARangeTheLockDoesNotHold: requirements-dev.txt's pytest>=8
// beside a poetry.lock with no pytest. Dropping it hid pytest from the scan;
// kept, it reaches Meta.Unresolved.
func TestReconcileKeepsARangeTheLockDoesNotHold(t *testing.T) {
	req := []ScopedPackage{
		{Name: "pytest", Version: ">=8", VersionSpec: ">=8", IsDirect: true},
		{Name: "Requests", Version: ">=2.0", VersionSpec: ">=2.0", IsDirect: true},
	}
	files := []ParsedManifest{
		{RelPath: "requirements-dev.txt", Info: &ManifestInfo{Type: "requirements.txt", Ecosystem: "pypi"}, Declared: req, Packages: req},
		{RelPath: "poetry.lock", Info: &ManifestInfo{Type: "poetry.lock", Ecosystem: "pypi", IsLock: true}, Packages: []ScopedPackage{
			{Name: "requests", Version: "2.32.3"},
		}},
	}
	ReconcileWithSiblingLocks(files)
	if got := files[0].Packages; len(got) != 1 || got[0].Name != "pytest" {
		t.Fatalf("pytest is not in the lock and must stay; requests is and must go: %+v", got)
	}
}
