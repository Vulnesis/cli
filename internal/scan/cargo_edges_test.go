package scan

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestCargoEdgesComeFromTheLockFile(t *testing.T) {
	root := t.TempDir()
	member := filepath.Join(root, "crates", "app")
	if err := os.MkdirAll(member, 0o755); err != nil {
		t.Fatal(err)
	}
	lock := `version = 4

[[package]]
name = "app"
version = "0.1.0"
dependencies = ["serde", "syn 2.0.1"]

[[package]]
name = "serde"
version = "1.0.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
`
	if err := os.WriteFile(filepath.Join(root, "Cargo.lock"), []byte(lock), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "Cargo.toml"), []byte("[workspace]\nmembers = [\"crates/*\"]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", "") // no cargo is needed
	for _, at := range [][2]string{{root, "."}, {root, "crates/app"}, {member, "."}} {
		dir := at[1]
		groups := []ManifestGroup{{Dir: dir, Ecosystem: "cargo", Graph: &DepGraph{}}}
		PopulateInstalledEdges(groups, at[0])
		if got := groups[0].Graph.Edges["app"]; !slices.Equal(got, []string{"serde", "syn"}) {
			t.Errorf("%s: app depends on %v", dir, got)
		}
	}
}

func TestALockFileOfAnotherCrateAboveIsNotUsed(t *testing.T) {
	root := t.TempDir()
	crate := filepath.Join(root, "vendor", "other")
	if err := os.MkdirAll(crate, 0o755); err != nil {
		t.Fatal(err)
	}
	for name, text := range map[string]string{"Cargo.lock": "version = 4\n", "Cargo.toml": "[package]\nname = \"app\"\n"} {
		if err := os.WriteFile(filepath.Join(root, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if got := cargoLockDir(crate); got != "" {
		t.Errorf("used the lock file in %s", got)
	}
}
