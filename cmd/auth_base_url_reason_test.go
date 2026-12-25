package cmd

import (
	"strings"
	"testing"
)

// A refused earlier address says why, not that it is no URL.
func TestBaseURLNamesTheReasonForAnEarlierAddress(t *testing.T) {
	for raw, want := range map[string]string{
		"https://api.vulnetix.app/v1":           "api.vulnetix.app is an earlier address that is not in use",
		" https://user:secret@vulnetix.app/v1 ": "vulnetix.app is an earlier address that is not in use",
		"notaurl":                               "--base-url must be an http(s) URL",
	} {
		_, err := parseAPIBaseURL(raw)
		if err == nil || !strings.Contains(err.Error(), want) || !strings.Contains(err.Error(), "--base-url") {
			t.Errorf("parseAPIBaseURL(%q) = %v, want %q", raw, err, want)
		}
		if err != nil && strings.Contains(err.Error(), "secret") {
			t.Errorf("the answer repeats the login of %q", raw)
		}
	}
	if got, err := parseAPIBaseURL("https://api.vdb.vulnetix.com/v1"); err != nil || got != "https://api-vdb.vulnes.is" {
		t.Errorf("a replaced address = %q, %v", got, err)
	}
}
