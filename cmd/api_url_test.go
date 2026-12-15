package cmd

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/cobra"

	"github.com/vulnesis/cli/pkg/auth"
	"github.com/vulnesis/cli/pkg/vdb"
)

// isolateAPIURL clears every API URL source and points config.json at a temp
// dir, so the test never reads or writes the real ~/.vulnesis.
func isolateAPIURL(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	t.Setenv(auth.CredentialsDirEnv, dir)
	t.Setenv(vdb.APIURLEnv, "")
	vdb.SetBaseURLOverride("")
	t.Cleanup(func() { vdb.SetBaseURLOverride("") })
	return dir
}

// A per-command --base-url defaults to empty, so commands that have one
// follow VULNESIS_API_URL instead of masking it with the production default.
func TestBaseURLFlagsDoNotMaskTheEnv(t *testing.T) {
	isolateAPIURL(t)
	t.Setenv(vdb.APIURLEnv, "http://xeon.lan:8080")
	t.Setenv("VULNESIS_API_KEY", "k")
	t.Setenv("VULNESIS_ORG_ID", "00000000-0000-0000-0000-000000000001")

	var walk func(c *cobra.Command)
	walk = func(c *cobra.Command) {
		if f := c.LocalFlags().Lookup("base-url"); f != nil && f.DefValue != "" && !strings.HasPrefix(c.CommandPath(), "vulnesis tea") {
			t.Errorf("%s --base-url defaults to %q; an API base default masks VULNESIS_API_URL", c.CommandPath(), f.DefValue)
		}
		for _, sub := range c.Commands() {
			walk(sub)
		}
	}
	walk(rootCmd)

	cmd := &cobra.Command{Use: "x"}
	cmd.Flags().String("base-url", "", baseURLFlagHelp)
	c, err := newPackageFirewallConfigClient(cmd)
	if err != nil {
		t.Fatal(err)
	}
	if c.BaseURL != "http://xeon.lan:8080" {
		t.Errorf("config client BaseURL = %q, want the VULNESIS_API_URL host", c.BaseURL)
	}
	if got := newEnrichmentClient().BaseURL; got != "http://xeon.lan:8080" {
		t.Errorf("enrichment client BaseURL = %q", got)
	}
}

func TestAuthStatusReportsAPIURL(t *testing.T) {
	isolateAPIURL(t)
	t.Setenv(vdb.APIURLEnv, "https://env.example/v1")
	doc := buildAuthStatusDoc()
	if doc.APIURL != "https://env.example" || doc.APIURLSource != vdb.SourceEnv {
		t.Errorf("status = %q (%s), want https://env.example (env)", doc.APIURL, doc.APIURLSource)
	}
}

func TestLoginSavesAPIURL(t *testing.T) {
	dir := isolateAPIURL(t)
	cmd := &cobra.Command{Use: "login"}
	cmd.Flags().String("api-url", "", "")
	if err := cmd.Flags().Set("api-url", "https://xeon.lan/v1"); err != nil {
		t.Fatal(err)
	}
	if err := saveLoginAPIURL(cmd, nil); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(dir, "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	var cfg map[string]string
	if err := json.Unmarshal(b, &cfg); err != nil || cfg["api_url"] != "https://xeon.lan" {
		t.Fatalf("config.json = %s (%v)", b, err)
	}

	// A login without --api-url leaves the saved value alone.
	if err := saveLoginAPIURL(&cobra.Command{Use: "login"}, nil); err != nil {
		t.Fatal(err)
	}
	if vdb.BaseURLSource() != vdb.SourceConfig {
		t.Fatalf("source = %q, want config", vdb.BaseURLSource())
	}
}
