package bomsync

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	cyclonedx "github.com/Vulnetix/vdb-cyclonedx"

	"github.com/vulnesis/cli/internal/sensor/bom"
)

// A program that was on the disk before the first list is not new when it is
// started for the first time, nor when a later sensor reads its folder. One that
// came after it is.
func TestOnTheDiskBeforeTheFirstList(t *testing.T) {
	for _, lost := range []bool{false, true} {
		m := newMachine(t, newSite(), filepath.Join(t.TempDir(), "bom"), nil)
		root := t.TempDir()
		write := func(p string) {
			t.Helper()
			full := filepath.Join(root, p)
			if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(full, []byte("x"), 0o755); err != nil {
				t.Fatal(err)
			}
		}
		write("/home/ann/src/old")
		write("/home/ann/src/started")
		time.Sleep(20 * time.Millisecond)
		m.now = time.Now()

		var listed []string
		start := func() {
			m.start(root)
			m.cfg.software = func(bom.Options) bom.Result {
				r := bom.Result{Complete: true}
				for _, p := range listed {
					r.Inventory.Packages = append(r.Inventory.Packages, cyclonedx.SBOMPackage{
						Type: "application", Name: filepath.Base(p), Ecosystem: "generic", SourceType: "program", InstalledPath: p,
						Evidence: []cyclonedx.SBOMEvidence{{Method: "program-file", Locator: p, Confidence: "high"}},
					})
				}

				return r
			}
		}
		start()
		m.read(t)
		m.site.first = m.now
		time.Sleep(20 * time.Millisecond)
		write("/home/ann/src/new")
		write("/mnt/stick/tool")
		if old := m.now.Add(-time.Hour); os.Chtimes(filepath.Join(root, "/home/ann/src/new"), old, old) != nil {
			t.Fatal("the file times could not be set")
		}

		if lost {
			if err := os.Remove(filepath.Join(m.dir, stateFile)); err != nil {
				t.Fatal(err)
			}
			start()
			m.read(t)
		}
		// Seen running, before any list has them.
		key := bom.Program{Path: "/home/ann/src/started", File: "/home/ann/src/started"}.Key()
		if !m.existing(key, "/home/ann/src/started") {
			t.Errorf("lost=%t: an old program that is started now counts as new", lost)
		}
		listed = []string{"/home/ann/src/old", "/home/ann/src/started", "/home/ann/src/new"}
		m.read(t)
		m.wantEvents(t, "a folder that is read for the first time", "new")
		doc := string(m.site.last().Document)
		if n := strings.Count(doc, `"value": "`+bom.RoleExisting+`"`); n != 2 {
			t.Errorf("lost=%t: %d programs are marked as there before, want 2", lost, n)
		}
		// It stays so when the file is renewed, and the list does not change for it.
		time.Sleep(20 * time.Millisecond)
		write("/home/ann/src/old")
		posts := len(m.site.posts)
		start()
		m.read(t)
		m.wantEvents(t, "an updated old program")
		m.wantPosts(t, "an updated old program", posts)
		if !slices.IsSorted(m.state.Existing) || len(m.state.Existing) != 2 {
			t.Errorf("lost=%t: kept %q", lost, m.state.Existing)
		}
	}
}

func TestOnDiskBefore(t *testing.T) {
	root := t.TempDir()
	for _, p := range []string{"/opt/a", "/mnt/stick/a", "/run/media/ann/stick/a"} {
		full := filepath.Join(root, p)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte("x"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	later := time.Now().Add(time.Hour)
	for _, c := range []struct {
		what, file string
		at         time.Time
		want       bool
	}{
		{"a file from before", "/opt/a", later, true},
		{"a file from after", "/opt/a", time.Now().Add(-time.Hour), false},
		{"no time", "/opt/a", time.Time{}, false},
		{"no file", "/opt/b", later, false},
		{"a program without a file", "", later, false},
		{"a folder", "/opt", later, false},
		{"another disk", "/mnt/stick/a", later, false},
		{"a stick", "/run/media/ann/stick/a", later, false},
	} {
		if got := bom.OnDiskBefore(root, c.file, c.at); got != c.want {
			t.Errorf("%s: %t, want %t", c.what, got, c.want)
		}
	}
}
