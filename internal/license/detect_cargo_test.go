package license

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func writeFiles(t *testing.T, root string, files map[string]string) {
	t.Helper()
	for rel, body := range files {
		p := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

const mitLicenseFile = `MIT License

Copyright (c) 2026 Example

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT.
`

// cargoWorkspace is the layout #421 was found in: a workspace whose members
// declare their licence in their own Cargo.toml, directly, by inheriting the
// workspace's, or through a licence file.
func cargoWorkspace(t *testing.T) string {
	root := t.TempDir()
	writeFiles(t, root, map[string]string{
		"Cargo.toml": `[workspace]
members = ["frontend", "crates/*"]
exclude = ["crates/skipped"]

[workspace.package]
license = "Apache-2.0"
`,
		"frontend/Cargo.toml": `[package]
name = "malscan-frontend"
version = "0.1.0"
license = "MIT"

[dependencies]
serde = "1"
`,
		"crates/core/Cargo.toml": `[package]
name = "malscan-core"
version.workspace = true
license.workspace = true
`,
		"crates/lf/Cargo.toml": `[package]
name = "malscan-lf"
version = "0.1.0"
license-file = "LICENSE"
`,
		"crates/lf/LICENSE": mitLicenseFile,
		"crates/skipped/Cargo.toml": `[package]
name = "skipped"
license = "GPL-3.0-only"
`,
		"Cargo.lock": `version = 4

[[package]]
name = "malscan-core"
version = "0.1.0"

[[package]]
name = "malscan-frontend"
version = "0.1.0"
dependencies = ["serde"]

[[package]]
name = "malscan-lf"
version = "0.1.0"

[[package]]
name = "serde"
version = "1.0.210"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "c8e3592472072e6e22e0a54d5904d9febf8508f65fb8552499a1abc7d1078c3a"
`,
	})
	return root
}

func TestCargoLicenses(t *testing.T) {
	root := cargoWorkspace(t)
	tests := []struct {
		name string
		file string
		want map[string]string
	}{
		{"member declares its licence", "frontend/Cargo.toml", map[string]string{"": "MIT", "malscan-frontend": "MIT"}},
		{"member inherits the workspace licence", "crates/core/Cargo.toml", map[string]string{"": "Apache-2.0", "malscan-core": "Apache-2.0"}},
		{"member names a licence file", "crates/lf/Cargo.toml", map[string]string{"": "MIT", "malscan-lf": "MIT"}},
		{"virtual manifest has no package", "Cargo.toml", map[string]string{}},
		// A source-less lock entry is a workspace member or path crate; its
		// licence is in its own Cargo.toml. A registry crate is left to the
		// registry lookups, and an excluded directory is not a member.
		{"lock resolves workspace members", "Cargo.lock", map[string]string{
			"malscan-core": "Apache-2.0", "malscan-frontend": "MIT", "malscan-lf": "MIT",
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := extractManifestLicenses(filepath.Join(root, tc.file))
			if got == nil {
				got = map[string]string{}
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("got %v, want %v", got, tc.want)
			}
		})
	}
}

// A single crate with no workspace: its Cargo.lock lists the crate itself
// without a source, and the licence is in the Cargo.toml beside it.
func TestCargoLockSingleCrate(t *testing.T) {
	root := t.TempDir()
	writeFiles(t, root, map[string]string{
		"Cargo.toml": "[package]\nname = \"solo\"\nversion = \"1.0.0\"\nlicense = \"MIT OR Apache-2.0\"\n",
		"Cargo.lock": "version = 4\n\n[[package]]\nname = \"solo\"\nversion = \"1.0.0\"\n",
	})
	got := extractManifestLicenses(filepath.Join(root, "Cargo.lock"))
	if got["solo"] != NormalizeSPDX("MIT OR Apache-2.0") {
		t.Errorf("solo = %q, want %q", got["solo"], NormalizeSPDX("MIT OR Apache-2.0"))
	}
}
