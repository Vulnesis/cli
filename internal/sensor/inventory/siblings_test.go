package inventory

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestSiblingsOfADeletedLibrary(t *testing.T) {
	root := t.TempDir()
	lib := filepath.Join(root, "usr/lib")
	if err := os.MkdirAll(lib, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"libssl.so", "libssl.so.3", "libssl.so.3.0.12", "libssl3.so", "libssl.a", "libsslx.so", "liba[b].so.1"} {
		if err := os.WriteFile(filepath.Join(lib, n), nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	s := newSiblings(root)
	for range 2 { // the second time from memory
		for path, want := range map[string][]string{
			"/usr/lib/libssl.so.3.0.11": {"/usr/lib/libssl.so", "/usr/lib/libssl.so.3", "/usr/lib/libssl.so.3.0.12"},
			"/usr/lib/liba[b].so.0":     {"/usr/lib/liba[b].so.1"},
			"/usr/lib/libgone.so.1":     nil,
			"/usr/bin/tool":             nil,
			"/nowhere/libssl.so.3":      nil,
			"/usr/lib/.so":              nil,
		} {
			if got := s.of(path); !slices.Equal(got, want) {
				t.Errorf("%s: %v, want %v", path, got, want)
			}
		}
	}
	if len(s.names) != 2 {
		t.Errorf("%d folders were listed", len(s.names))
	}
}
