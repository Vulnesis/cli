package bom

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// The programs of a language's version manager are in the first list, and an
// update of one is not another program.
func TestToolFolders(t *testing.T) {
	root := t.TempDir()
	for _, p := range []string{
		"/home/ann/.rustup/toolchains/stable-x86_64-unknown-linux-gnu/bin/rustc", "/home/ann/.nvm/versions/node/v22.1.0/bin/node",
		"/home/ann/.local/share/uv/python/cpython-3.13.1-linux-x86_64-gnu/bin/python3.13", "/home/ann/.rustup/downloads/rustc",
	} {
		full := filepath.Join(root, p)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte("\x7fELF program"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(root, "/home/ann/.nvm/versions/node/v22.1.0/bin/npm"), []byte("#!/usr/bin/env node"), 0o755); err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, p := range folderPrograms(root, []string{"/home/ann"}) {
		got = append(got, p.Path)
	}
	slices.Sort(got)
	want := []string{
		"/home/ann/.local/share/uv/python/cpython-*/bin/python3.13", "/home/ann/.nvm/versions/node/*/bin/node",
		"/home/ann/.rustup/toolchains/stable-x86_64-unknown-linux-gnu/bin/rustc",
	}
	if !slices.Equal(got, want) {
		t.Errorf("programs %q\nwant %q", got, want)
	}
}
