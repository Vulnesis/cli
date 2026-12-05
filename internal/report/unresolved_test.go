package report

import (
	"strings"
	"testing"
)

// A package with no resolved version is never looked up. A scan whose packages
// are all like that checked nothing, so it must not read "CLEAN no
// vulnerabilities in 5 packages" (the vcpkg.json / DESCRIPTION / Project.toml
// case); a scan where only some are unresolved says how many went unchecked.
func TestUnresolvedPackagesAreNeverReportedClean(t *testing.T) {
	five := []string{"a", "b", "c", "d", "e"}
	all := Report{Meta: Meta{ScannedPackages: 5, Unresolved: five}}
	plain := RenderPlain(all, Options{Command: "sca"}, nil)
	if strings.Contains(plain, "CLEAN") || !strings.Contains(plain, "NOT CHECKED") || !strings.Contains(plain, "5 packages") {
		t.Fatalf("all-unresolved plain view must say NOT CHECKED with the count, got:\n%s", plain)
	}
	js, err := RenderJSON(all)
	if err != nil || !strings.Contains(string(js), `"unresolved"`) {
		t.Fatalf("JSON meta must list the unresolved packages: %v\n%s", err, js)
	}

	some := Report{Meta: Meta{ScannedPackages: 7, Unresolved: []string{"x", "y"}}}
	plain = RenderPlain(some, Options{Command: "sca"}, nil)
	if !strings.Contains(plain, "no vulnerabilities in 5 packages") || !strings.Contains(plain, "2 not checked (no resolved version)") {
		t.Fatalf("partly unresolved plain view must count only checked packages and name the rest, got:\n%s", plain)
	}
	if got := (Meta{ScannedPackages: 3, Unresolved: five}).CheckedPackages(); got != 0 {
		t.Errorf("CheckedPackages never goes negative, got %d", got)
	}
}
