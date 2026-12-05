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
		wantEco := "deno"
		if key == "express@4.18.2" || key == "accepts@1.3.8" {
			wantEco = "npm"
		}
		if p.Ecosystem != wantEco || len(p.Checksums) != 1 {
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

// TestDenoLockV4Deno2Shape is the lock Deno 2 actually writes: "specifiers"
// also lists transitive jsr ranges (jsr:@std/internal), so direct-ness comes
// from "workspace"; an npm package is npm, and its peer variants are one
// package.
func TestDenoLockV4Deno2Shape(t *testing.T) {
	dir := t.TempDir()
	lock := `{
  "version": "4",
  "specifiers": {
    "jsr:@std/assert@1": "1.0.8",
    "jsr:@std/internal@^1.0.5": "1.0.5",
    "npm:chalk@5": "5.3.0",
    "npm:react-dom@18": "18.3.1_react@18.3.1",
    "npm:react@18": "18.3.1"
  },
  "jsr": {
    "@std/assert@1.0.8": {"integrity": "aa00000000000000000000000000000000000000000000000000000000000001", "dependencies": ["jsr:@std/internal"]},
    "@std/internal@1.0.5": {"integrity": "aa00000000000000000000000000000000000000000000000000000000000002"}
  },
  "npm": {
    "chalk@5.3.0": {"integrity": "sha512-c"},
    "react@18.3.1": {"integrity": "sha512-r"},
    "react-dom@18.3.1_react@18.3.1": {"integrity": "sha512-d1", "dependencies": ["react"]},
    "react-dom@18.3.1_react@18.2.0": {"integrity": "sha512-d2", "dependencies": ["react"]}
  },
  "workspace": {
    "dependencies": ["jsr:@std/assert@1", "npm:chalk@5"],
    "members": {"web": {"dependencies": ["npm:react-dom@18"]}}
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
	type want struct {
		direct bool
		eco    string
	}
	wants := map[string]want{
		"@std/assert@1.0.8":   {true, "deno"},
		"@std/internal@1.0.5": {false, "deno"},
		"chalk@5.3.0":         {true, "npm"},
		"react-dom@18.3.1":    {true, "npm"},
		"react@18.3.1":        {false, "npm"},
	}
	if len(pkgs) != len(wants) {
		t.Fatalf("want %d packages (peer variants folded), got %d: %+v", len(wants), len(pkgs), pkgs)
	}
	for _, p := range pkgs {
		w, ok := wants[p.Name+"@"+p.Version]
		if !ok {
			t.Errorf("unexpected %s@%s", p.Name, p.Version)
			continue
		}
		if p.IsDirect != w.direct || p.Ecosystem != w.eco {
			t.Errorf("%s@%s: direct=%v eco=%q, want direct=%v eco=%q", p.Name, p.Version, p.IsDirect, p.Ecosystem, w.direct, w.eco)
		}
	}
}

// TestDenoJSONNPMImportsAreNPM: deno.json's "npm:" imports are npm packages,
// and reconcile still settles them against the lock's npm section.
func TestDenoJSONNPMImportsAreNPM(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "deno.json")
	if err := os.WriteFile(path, []byte(`{"imports": {"chalk": "npm:chalk@^5.0.0", "@std/assert": "jsr:@std/assert@^1.0.0"}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	pkgs, err := ParseManifestWithScope(path, "deno.json")
	if err != nil {
		t.Fatal(err)
	}
	eco := map[string]string{}
	for _, p := range pkgs {
		eco[p.Name] = p.Ecosystem
	}
	if eco["chalk"] != "npm" || eco["@std/assert"] != "deno" {
		t.Fatalf("ecosystems: %v", eco)
	}
	files := []ParsedManifest{
		{RelPath: "deno.json", Info: &ManifestInfo{Type: "deno.json", Ecosystem: "deno"}, Declared: pkgs, Packages: pkgs},
		{RelPath: "deno.lock", Info: &ManifestInfo{Type: "deno.lock", Ecosystem: "deno", IsLock: true}, Packages: []ScopedPackage{
			{Name: "chalk", Version: "5.3.0", Ecosystem: "npm"}, {Name: "@std/assert", Version: "1.0.8", Ecosystem: "deno"},
		}},
	}
	ReconcileWithSiblingLocks(files)
	if len(files[0].Packages) != 0 {
		t.Fatalf("deno.json ranges the lock holds must defer to it: %+v", files[0].Packages)
	}
	for _, p := range files[1].Packages {
		if !p.IsDirect {
			t.Errorf("%s should be direct", p.Name)
		}
	}
}
