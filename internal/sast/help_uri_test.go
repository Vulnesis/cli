package sast

import (
	"net/url"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/vulnesis/cli/pkg/brand"
)

// The rule files name their documentation by its earlier host. The link is mapped
// where the rules are loaded, so the text report, SARIF and the editor all get the
// current one.
func TestRuleHelpLinksUseTheCurrentHost(t *testing.T) {
	for _, r := range embeddedRules(t) {
		if r.HelpURI == "" {
			continue
		}
		u, err := url.Parse(r.HelpURI)
		if err != nil || brand.IsFormer(u.Host) {
			t.Fatalf("%s: help link %q, %v", r.ID, r.HelpURI, err)
		}
		if u.Host == "docs.vulnes.is" && !strings.HasPrefix(u.Path, "/sast/rules/") {
			t.Fatalf("%s: help link %q", r.ID, r.HelpURI)
		}
	}
}

// Only the host changes, and a rule pack's own documentation host is kept.
func TestRuleHelpLinkKeepsTheRest(t *testing.T) {
	for in, want := range map[string]string{
		"https://docs.vulnetix.com/sast/rules/secrets/saas/#vnx-sec-092": "https://docs.vulnes.is/sast/rules/secrets/saas/#vnx-sec-092",
		"https://rules.example.com/x#y":                                  "https://rules.example.com/x#y",
		"":                                                               "",
	} {
		rules, err := NewEngine(map[string]string{"t.rego": `package vulnetix.rules.help_link

import rego.v1

metadata := {"id": "TEST-1", "name": "n", "help_uri": "` + in + `"}

findings contains f if {
	false
	f := {}
}
`}, t.TempDir()).ListRules()
		require.NoError(t, err)
		require.Len(t, rules, 1)
		require.Equal(t, want, rules[0].HelpURI)
	}
}
