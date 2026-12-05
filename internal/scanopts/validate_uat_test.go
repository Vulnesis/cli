package scanopts

import (
	"strings"
	"testing"

	"github.com/spf13/cobra"
)

// TestComponentPurlMustParse is UAT finding F24: --component-purl notapurl was
// written into metadata.component.purl unchecked.
func TestComponentPurlMustParse(t *testing.T) {
	if _, err := AuthoringInputsFromCommand(authoringCmd(t, "--component-purl", "notapurl")); err == nil ||
		!strings.Contains(err.Error(), "not a package URL") {
		t.Errorf("notapurl: err = %v, want a refusal", err)
	}
	in, err := AuthoringInputsFromCommand(authoringCmd(t, "--component-purl", "pkg:npm/%40acme/app@1.2.0"))
	if err != nil || in.Component.Purl != "pkg:npm/%40acme/app@1.2.0" {
		t.Errorf("valid purl: %+v, %v", in.Component, err)
	}
}

// TestDeploymentTagMustBeKeyValue is UAT finding F24: --tag bad was dropped
// silently and the run exited 0.
func TestDeploymentTagMustBeKeyValue(t *testing.T) {
	mk := func(args ...string) *cobra.Command {
		cmd := &cobra.Command{Use: "x", Run: func(*cobra.Command, []string) {}}
		AddDeploymentFlags(cmd.Flags())
		cmd.SetArgs(args)
		if err := cmd.Execute(); err != nil {
			t.Fatal(err)
		}
		return cmd
	}
	for _, bad := range []string{"bad", "=value", " =x"} {
		if err := ValidateDeploymentTags(mk("--tag", bad)); err == nil {
			t.Errorf("--tag %q accepted", bad)
		}
	}
	if err := ValidateDeploymentTags(mk("--tag", "team=payments", "--tag", "url=a=b")); err != nil {
		t.Errorf("valid tags refused: %v", err)
	}
	if err := ValidateDeploymentTags(mk()); err != nil {
		t.Errorf("no tags refused: %v", err)
	}
}
