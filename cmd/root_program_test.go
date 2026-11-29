package cmd

import (
	"strings"
	"testing"

	"github.com/vulnesis/cli/pkg/brand"
)

// The root command, and so every usage line and the command manifest, is
// named vulnesis. There is no vulnetix alias.
func TestRootCommandIsVulnesis(t *testing.T) {
	if rootCmd.Name() != brand.Program {
		t.Fatalf("root command is %q, want %q", rootCmd.Name(), brand.Program)
	}
	if !strings.HasPrefix(rootCmd.UseLine(), "vulnesis") {
		t.Fatalf("usage line %q does not start with vulnesis", rootCmd.UseLine())
	}
	for _, a := range rootCmd.Aliases {
		if a == "vulnetix" {
			t.Fatal("the root command must not keep a vulnetix alias")
		}
	}
}
