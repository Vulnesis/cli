package cmd

import (
	"strings"
	"testing"
)

func TestTeaPolicyFlags(t *testing.T) {
	for _, tc := range []struct {
		visibility    string
		flags         map[string]string
		refused       string
		authenticated bool
	}{
		{visibility: "internal"},
		{visibility: "public"},
		{visibility: "private"},
		{visibility: "private", flags: map[string]string{"confirm-authenticated": "true"}, authenticated: true},
		{visibility: "shared", flags: map[string]string{"org": "o1,o2"}},
		{visibility: "shared", refused: "at least one --org"},
		{visibility: "secret", refused: "must be internal, shared, private or public"},
		{visibility: "public", flags: map[string]string{"confirm-authenticated": "true"}, refused: "only applies to"},
	} {
		// Both commands take the same flags, and read them the same way.
		for _, cmd := range []string{"share", "release"} {
			c := newTeaShareCommand()
			if cmd == "release" {
				c = newTeaReleaseCommand()
			}
			for k, v := range tc.flags {
				if err := c.Flags().Set(k, v); err != nil {
					t.Fatal(err)
				}
			}
			policy, err := teaPolicyFlags(c, tc.visibility)
			if tc.refused != "" {
				if err == nil || !strings.Contains(err.Error(), tc.refused) {
					t.Errorf("%s %s %v: got %v, want %q", cmd, tc.visibility, tc.flags, err, tc.refused)
				}
				continue
			}
			if err != nil {
				t.Fatal(err)
			}
			if policy.Visibility != tc.visibility || policy.Authenticated != tc.authenticated {
				t.Errorf("%s %s %v: got %+v", cmd, tc.visibility, tc.flags, policy)
			}
		}
	}
}

// A level that does not exist stops the release before anything is uploaded.
func TestTeaReleaseRefusesAnUnknownLevelFirst(t *testing.T) {
	c := newTeaReleaseCommand()
	for k, v := range map[string]string{"product": "acme/web", "version": "1.0.0", "visibility": "secret", "dry-run": "true"} {
		if err := c.Flags().Set(k, v); err != nil {
			t.Fatal(err)
		}
	}
	if err := runTeaRelease(c, nil); err == nil || !strings.Contains(err.Error(), "--visibility must be") {
		t.Errorf("got %v", err)
	}
}
