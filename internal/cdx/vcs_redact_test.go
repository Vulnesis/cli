package cdx

import (
	"strings"
	"testing"
)

// A remote URL with a credential must never reach a CycloneDX document,
// even if a caller hands normalizeVCSURL an unsanitised value.
func TestNormalizeVCSURLStripsCredentials(t *testing.T) {
	for _, in := range []string{
		"https://oauth2:SECRET@github.com/acme/demo.git",
		"https://SECRET@github.com/acme/demo.git",
	} {
		got := normalizeVCSURL(in)
		if strings.Contains(got, "SECRET") {
			t.Errorf("normalizeVCSURL(%q) = %q leaks the credential", in, got)
		}
		if got != "https://github.com/acme/demo" {
			t.Errorf("normalizeVCSURL(%q) = %q", in, got)
		}
	}
	if got := normalizeVCSURL("git@github.com:acme/demo.git"); got != "https://github.com/acme/demo" {
		t.Errorf("scp form: %q", got)
	}
}
