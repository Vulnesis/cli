package cmd

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/spf13/cobra"
)

func exceptionsTestCmd(t *testing.T, root string, set map[string]string) *cobra.Command {
	t.Helper()
	c := &cobra.Command{}
	for _, f := range []string{"path", "file", "license", "purl", "name", "reason", "approver", "scope", "expires", "id", "output", "expiring-within"} {
		c.Flags().String(f, "", "")
	}
	c.Flags().StringArray("project", nil, "")
	_ = c.Flags().Set("path", root)
	_ = c.Flags().Set("output", "pretty")
	for k, v := range set {
		if err := c.Flags().Set(k, v); err != nil {
			t.Fatal(err)
		}
	}
	return c
}

// UAT scanners F14: an unknown SPDX id and an already-past expiry were written
// with [OK], and ls with no file failed.
func TestLicenseExceptionsAddRejectsUnknownLicence(t *testing.T) {
	root := t.TempDir()
	err := runLicenseExceptionsAdd(exceptionsTestCmd(t, root, map[string]string{"license": "NOT-A-LICENSE", "reason": "r"}), nil)
	if err == nil || !strings.Contains(err.Error(), "not a known SPDX") {
		t.Fatalf("want unknown-SPDX error, got %v", err)
	}
	if _, statErr := os.Stat(filepath.Join(root, defaultExceptionsPath)); statErr == nil {
		t.Error("a rejected exception was written")
	}
	for _, ok := range []string{"mpl-2.0", "LicenseRef-acme", "MIT OR Apache-2.0"} {
		if err := runLicenseExceptionsAdd(exceptionsTestCmd(t, root, map[string]string{"license": ok, "reason": "r"}), nil); err != nil {
			t.Errorf("%s rejected: %v", ok, err)
		}
	}
	data, _ := os.ReadFile(filepath.Join(root, defaultExceptionsPath))
	if !strings.Contains(string(data), "MPL-2.0") {
		t.Errorf("licence not stored canonically:\n%s", data)
	}
}

func TestLicenseExceptionsAddRejectsPastExpiry(t *testing.T) {
	root := t.TempDir()
	err := runLicenseExceptionsAdd(exceptionsTestCmd(t, root, map[string]string{"purl": "pkg:npm/lodash", "reason": "r", "expires": "2020-01-01"}), nil)
	if err == nil || !strings.Contains(err.Error(), "in the past") {
		t.Fatalf("want past-expiry error, got %v", err)
	}
	today := time.Now().Format("2006-01-02")
	if err := runLicenseExceptionsAdd(exceptionsTestCmd(t, root, map[string]string{"purl": "pkg:npm/lodash", "reason": "r", "expires": today}), nil); err != nil {
		t.Errorf("an exception expiring today is still valid today: %v", err)
	}
}

func TestLicenseExceptionsLsWithNoFileIsEmpty(t *testing.T) {
	root := t.TempDir()
	if err := runLicenseExceptionsLs(exceptionsTestCmd(t, root, nil), nil); err != nil {
		t.Errorf("ls with no exceptions file: %v", err)
	}
	if err := runLicenseExceptionsCheck(exceptionsTestCmd(t, root, nil), nil); err != nil {
		t.Errorf("check with no exceptions file: %v", err)
	}
	// A --file the caller named must exist.
	if err := runLicenseExceptionsLs(exceptionsTestCmd(t, root, map[string]string{"file": filepath.Join(root, "missing.yaml")}), nil); err == nil {
		t.Error("ls --file missing.yaml succeeded")
	}
}

// UNKNOWN and NOASSERTION are what a finding carries when no licence was
// found, and a package exception may name its registry's licence text; both
// were refused by add although a hand-written file accepted them.
func TestLicenseExceptionsAddAcceptsMarkersAndPackageText(t *testing.T) {
	root := t.TempDir()
	for _, set := range []map[string]string{
		{"license": "UNKNOWN", "reason": "r"},
		{"license": "noassertion", "reason": "r"},
		{"license": "Custom Vendor Licence", "purl": "pkg:npm/acme-lib", "reason": "r"},
		{"license": "Custom Vendor Licence", "name": "acme-lib", "reason": "r"},
	} {
		if err := runLicenseExceptionsAdd(exceptionsTestCmd(t, root, set), nil); err != nil {
			t.Errorf("%v rejected: %v", set, err)
		}
	}
	data, _ := os.ReadFile(filepath.Join(root, defaultExceptionsPath))
	if !strings.Contains(string(data), "NOASSERTION") {
		t.Errorf("NOASSERTION not stored canonically:\n%s", data)
	}
	// A blanket exception still needs a real id.
	if err := runLicenseExceptionsAdd(exceptionsTestCmd(t, root, map[string]string{"license": "Custom Vendor Licence", "reason": "r"}), nil); err == nil {
		t.Error("a blanket exception for a non-SPDX licence was accepted")
	}
}
