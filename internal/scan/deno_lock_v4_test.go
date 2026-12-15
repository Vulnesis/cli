package scan

import (
	"os"
	"path/filepath"
	"testing"
)

// Deno 2 writes lock version 4: specifiers at the top level, packages under
// "jsr" and "npm". The shared parser read none of it, so a deno project with a
// lock was scanned from deno.json's ranges and nothing could be checked.
func TestDenoLockV4IsRead(t *testing.T) {
	dir := t.TempDir()
	lock := `{
  "version": "4",
  "specifiers": {
    "jsr:@std/http@^1.0.0": "1.0.0",
    "npm:express@^4.18.0": "4.18.2"
  },
  "jsr": {
    "@std/http@1.0.0": {"integrity": "` + "aa00000000000000000000000000000000000000000000000000000000000001" + `", "dependencies": ["jsr:@std/path"]},
    "@std/path@1.0.8": {"integrity": "` + "aa00000000000000000000000000000000000000000000000000000000000002" + `"}
  },
  "npm": {
    "express@4.18.2": {"integrity": "sha512-abc", "dependencies": ["accepts"]},
    "accepts@1.3.8_peer@1.0.0": {"integrity": "sha512-def"}
  }
}`
	path := filepath.Join(dir, "deno.lock")
	if err := os.WriteFile(path, []byte(lock), 0o644); err != nil {
		t.Fatal(err)
	}
	pkgs, err := ParseManifestWithScope(path, "deno.lock")
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]ScopedPackage{}
	for _, p := range pkgs {
		got[p.Name+"@"+p.Version] = p
	}
	want := map[string]bool{"@std/http@1.0.0": true, "@std/path@1.0.8": false, "express@4.18.2": true, "accepts@1.3.8": false}
	if len(got) != len(want) {
		t.Fatalf("want %d packages, got %d: %+v", len(want), len(got), pkgs)
	}
	for key, direct := range want {
		p, ok := got[key]
		if !ok {
			t.Errorf("missing %s in %+v", key, pkgs)
			continue
		}
		if p.IsDirect != direct {
			t.Errorf("%s IsDirect=%v, want %v", key, p.IsDirect, direct)
		}
		if p.Ecosystem != "deno" || len(p.Checksums) != 1 {
			t.Errorf("%s: ecosystem %q checksums %v", key, p.Ecosystem, p.Checksums)
		}
	}
	if c := got["@std/http@1.0.0"].Checksums[0]; c.Alg != "SHA-256" {
		t.Errorf("jsr integrity is a sha256 hex digest, got %+v", c)
	}
	if c := got["express@4.18.2"].Checksums[0]; c.Alg != "SHA-512" || c.Value != "abc" {
		t.Errorf("npm integrity is SRI, got %+v", c)
	}
}
