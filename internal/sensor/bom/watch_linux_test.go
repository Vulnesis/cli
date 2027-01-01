package bom

import (
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

// TestMain lets this test program stand in for a program that keeps running.
func TestMain(m *testing.M) {
	if os.Getenv("BOM_TEST_WAIT") != "" {
		_, _ = io.Copy(io.Discard, os.Stdin)
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func TestWatcherFindsLooseAndDeletedPrograms(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "bomtest")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	self, err := os.ReadFile("/proc/self/exe")
	if err != nil {
		t.Fatal(err)
	}
	start := func(file string) *exec.Cmd {
		if err := os.WriteFile(file, self, 0o755); err != nil { // nosec GOSEC-G306 -- it is run
			t.Fatal(err)
		}
		cmd := exec.Command(file)
		cmd.Env = []string{"BOM_TEST_WAIT=1"}
		in, err := cmd.StdinPipe()
		if err != nil {
			t.Fatal(err)
		}
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = in.Close(); _ = cmd.Wait() })

		return cmd
	}
	now := time.Now()
	w := &Watcher{Root: "/"}

	loose := start(filepath.Join(dir, "loose"))
	got := w.Look(now, loose.Process.Pid)
	if len(got) != 1 || got[0].RunsFrom != RunsFromTemporary || got[0].SHA256 == "" || got[0].Name != "loose" {
		t.Fatalf("a program in /tmp: %+v", got)
	}
	if again := w.Look(now, loose.Process.Pid); len(again) != 0 {
		t.Errorf("found twice: %+v", again)
	}

	w.Scan(now)
	if !w.Running(got[0].Path) {
		t.Errorf("%s runs, and a full pass does not say so", got[0].Path)
	}

	file := filepath.Join(dir, "gone")
	gone := start(file)
	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
	if got := w.Look(now, gone.Process.Pid); len(got) != 1 || got[0].RunsFrom != RunsFromDeleted || got[0].SHA256 == "" {
		t.Errorf("a deleted program: %+v", got)
	}

	// A process that ended before it could be read.
	if got := w.Look(now, 1<<30); got != nil {
		t.Errorf("a process that ended: %+v", got)
	}
}

func TestStillThere(t *testing.T) {
	root, now := t.TempDir(), time.Now()
	put(t, root, "srv/a", "x")
	old := now.Add(-8 * 24 * time.Hour).UnixMilli()
	for _, c := range []struct {
		p    Program
		want bool
	}{
		{Program{File: "/srv/a", LastSeen: old}, true},
		{Program{File: "/srv/b", LastSeen: now.UnixMilli()}, false},
		{Program{RunsFrom: RunsFromMemory, LastSeen: old}, false},
		{Program{RunsFrom: RunsFromMemory, LastSeen: now.Add(-time.Hour).UnixMilli()}, true},
	} {
		if got := c.p.StillThere(root, now); got != c.want {
			t.Errorf("%+v: %v", c.p, got)
		}
	}
}
