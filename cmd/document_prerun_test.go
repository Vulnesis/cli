package cmd

import (
	"context"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

// cbom and aibom had no pre-run that resolved credentials, so vdbCreds stayed
// nil and isUnauthenticatedScan() was true for a signed-in user: the org's
// ignore rules were never fetched and suppressed assets came back.
func TestCBOMAndAIBOMResolveCredentials(t *testing.T) {
	savedOrg, savedKey, savedSecret, savedCreds := vdbOrgID, vdbAPIKey, vdbSecretKey, vdbCreds
	t.Cleanup(func() { vdbOrgID, vdbAPIKey, vdbSecretKey, vdbCreds = savedOrg, savedKey, savedSecret, savedCreds })

	for _, c := range []*cobra.Command{cbomCmd, aibomCmd} {
		vdbOrgID, vdbAPIKey, vdbSecretKey, vdbCreds = "11111111-1111-1111-1111-111111111111", "deadbeef", "", nil
		c.SetContext(context.Background())
		if c.PersistentPreRunE == nil {
			t.Fatalf("%s has no PersistentPreRunE: credentials are never resolved", c.Name())
		}
		if err := c.PersistentPreRunE(c, nil); err != nil {
			t.Fatalf("%s pre-run: %v", c.Name(), err)
		}
		if isUnauthenticatedScan() {
			t.Errorf("%s: isUnauthenticatedScan() is true with credentials set", c.Name())
		}
	}
}

// Every command that registers the deployment flags refuses a --tag that is
// not key=value before doing any work, as cdx and bom already did.
func TestDeploymentTagValidatedOnDocumentCommands(t *testing.T) {
	for _, c := range []*cobra.Command{licenseCmd, aibomCmd, cbomCmd, uploadCmd} {
		c.SetContext(context.Background())
		f := c.Flags().Lookup("tag")
		if f == nil {
			t.Fatalf("%s does not register --tag", c.Name())
		}
		if err := f.Value.Set("bad"); err != nil {
			t.Fatal(err)
		}
		f.Changed = true
		hook := c.PersistentPreRunE
		if hook == nil {
			hook = c.PreRunE
		}
		var err error
		if hook != nil {
			err = hook(c, nil)
		}
		_ = f.Value.(pflag.SliceValue).Replace([]string{})
		f.Changed = false
		if err == nil || !strings.Contains(err.Error(), "key=value") {
			t.Errorf("%s accepted --tag bad (err = %v)", c.Name(), err)
		}
	}
}
