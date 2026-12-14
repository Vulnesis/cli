package memory

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The scan history names this machine's paths and runs, so it never lands in
// memory.yaml, which repositories commit (Vulnesis/cli#432).
func TestScanHistoryStaysOutOfMemoryYAML(t *testing.T) {
	dir := t.TempDir()
	m := &Memory{Version: "1"}
	m.RecordScan(ScanRecord{Path: "/home/someone/src/repo", Packages: 3})
	if err := Save(dir, m); err != nil {
		t.Fatal(err)
	}
	mem, err := os.ReadFile(filepath.Join(dir, FileName))
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"last_scan", "history", "/home/someone"} {
		if strings.Contains(string(mem), key) {
			t.Errorf("memory.yaml holds %q:\n%s", key, mem)
		}
	}
	ignore, err := os.ReadFile(filepath.Join(dir, StateDir, ".gitignore"))
	if err != nil || !strings.Contains(string(ignore), "\n*\n") {
		t.Errorf("state dir must ignore everything in it, got %q (%v)", ignore, err)
	}
	got, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if got.LastScan == nil || got.LastScan.Path != "/home/someone/src/repo" || len(got.History) != 1 {
		t.Errorf("history did not round-trip: %+v %+v", got.LastScan, got.History)
	}
}

// A memory.yaml written before the move keeps its history: Load reads it and
// the next Save moves it to the state file.
func TestScanHistoryMigratesOutOfAnOldMemoryYAML(t *testing.T) {
	dir := t.TempDir()
	old := "version: \"1\"\nlast_scan:\n  timestamp: \"2026-12-01T00:00:00Z\"\n  path: /tmp/r\n  files_scanned: 0\n  packages: 7\n  vulns: 0\n  critical: 0\n  high: 0\n  medium: 0\n  low: 0\nhistory:\n  - timestamp: \"2026-12-01T00:00:00Z\"\n    path: /tmp/r\n    files_scanned: 0\n    packages: 7\n    vulns: 0\n    critical: 0\n    high: 0\n    medium: 0\n    low: 0\n"
	if err := os.WriteFile(filepath.Join(dir, FileName), []byte(old), 0o644); err != nil {
		t.Fatal(err)
	}
	m, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if m.LastScan == nil || m.LastScan.Packages != 7 || len(m.History) != 1 {
		t.Fatalf("old history not read: %+v %+v", m.LastScan, m.History)
	}
	if err := Save(dir, m); err != nil {
		t.Fatal(err)
	}
	mem, _ := os.ReadFile(filepath.Join(dir, FileName))
	if strings.Contains(string(mem), "last_scan") {
		t.Errorf("history still in memory.yaml after save:\n%s", mem)
	}
	if _, err := os.Stat(filepath.Join(dir, StateDir, HistoryFileName)); err != nil {
		t.Errorf("history not moved to the state file: %v", err)
	}
}
