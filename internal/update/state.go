package update

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const updateCheckCooldown = 24 * time.Hour

// stateDir returns ~/.vulnesis/state, creating it if needed.
func stateDir() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	dir := filepath.Join(home, ".vulnesis", "state")
	if err := os.MkdirAll(dir, 0700); err != nil {
		return "", err
	}
	return dir, nil
}

// ShouldCheckForUpdate returns true if the last update check was more than
// 24 hours ago (or if the state file doesn't exist).
func ShouldCheckForUpdate() bool { return Due("last-update-check") }

// Due reports whether the named time was recorded more than 24 hours ago, or never.
func Due(name string) bool {
	dir, err := stateDir()
	if err != nil {
		return true
	}
	data, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil {
		return true
	}
	ts, err := strconv.ParseInt(strings.TrimSpace(string(data)), 10, 64)
	if err != nil {
		return true
	}
	return time.Since(time.Unix(ts, 0)) >= updateCheckCooldown
}

// RecordUpdateCheck writes the current timestamp to the state file.
func RecordUpdateCheck() { Record("last-update-check") }

// Record writes the current time under name, for Due.
func Record(name string) {
	dir, err := stateDir()
	if err != nil {
		return
	}
	ts := strconv.FormatInt(time.Now().Unix(), 10)
	_ = os.WriteFile(filepath.Join(dir, name), []byte(ts), 0600)
}
