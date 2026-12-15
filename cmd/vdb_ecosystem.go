package cmd

import (
	"fmt"
	"strings"

	"github.com/spf13/cobra"
	"github.com/vulnetix/cli/v4/internal/display"
	"github.com/vulnetix/cli/v4/pkg/vdb"
)

// ecosystemCmd is the parent for ecosystem-scoped subcommands
var ecosystemCmd = &cobra.Command{
	Use:   "ecosystem",
	Short: "Ecosystem-scoped package and group lookups",
	Long: `Query packages and groups within a specific ecosystem.

Examples:
  vulnetix vdb ecosystem package npm express
  vulnetix vdb ecosystem package npm express --versions
  vulnetix vdb ecosystem group maven org.apache.commons commons-lang3`,
}

// ecosystemPackageCmd retrieves package info scoped to an ecosystem
var ecosystemPackageCmd = &cobra.Command{
	Use:   "package <ecosystem> <package-name>",
	Short: "Get package information within an ecosystem",
	Long: `Retrieve package information scoped to a specific ecosystem.
Use --versions to retrieve version information instead.

Examples:
  vulnetix vdb ecosystem package npm express
  vulnetix vdb ecosystem package npm express --versions
  vulnetix vdb ecosystem package pypi requests --output json`,
	Args: cobra.ExactArgs(2),
	RunE: func(cmd *cobra.Command, args []string) error {
		ecosystem := args[0]
		pkg := args[1]
		showVersions, _ := cmd.Flags().GetBool("versions")

		client := newVDBClient()
		if err := checkEcosystem(client, ecosystem); err != nil {
			return err
		}

		if showVersions {
			vdbLog(cmd).Infof("📦 Fetching versions for %s/%s...\n", ecosystem, pkg)

			result, err := client.GetEcosystemPackageVersions(ecosystem, pkg)
			if err != nil {
				return fmt.Errorf("failed to get ecosystem package versions: %w", err)
			}
			printRateLimit(client)
			recordVDBQuery("ecosystem package", ecosystem+"/"+pkg)
			return vdbRender(cmd, result, display.RenderGenericMap)
		}

		vdbLog(cmd).Infof("📦 Fetching package info for %s/%s...\n", ecosystem, pkg)

		result, err := client.GetEcosystemPackage(ecosystem, pkg)
		if err != nil {
			return fmt.Errorf("failed to get ecosystem package: %w", err)
		}
		printRateLimit(client)
		recordVDBQuery("ecosystem package", ecosystem+"/"+pkg)
		return vdbRender(cmd, result, display.RenderGenericMap)
	},
}

// ecosystemGroupCmd retrieves Maven-style group/artifact info
var ecosystemGroupCmd = &cobra.Command{
	Use:   "group <ecosystem> <group> <artifact>",
	Short: "Get group/artifact information (Maven-style coordinates)",
	Long: `Retrieve package information using Maven-style group/artifact coordinates
within a specific ecosystem.

Examples:
  vulnetix vdb ecosystem group maven org.apache.commons commons-lang3
  vulnetix vdb ecosystem group maven com.google.guava guava --output json`,
	Args: cobra.ExactArgs(3),
	RunE: func(cmd *cobra.Command, args []string) error {
		ecosystem := args[0]
		group := args[1]
		artifact := args[2]

		client := newVDBClient()
		if err := checkEcosystem(client, ecosystem); err != nil {
			return err
		}

		vdbLog(cmd).Infof("📦 Fetching %s/%s/%s...\n", ecosystem, group, artifact)

		result, err := client.GetEcosystemGroupPackage(ecosystem, group, artifact)
		if err != nil {
			return fmt.Errorf("failed to get ecosystem group package: %w", err)
		}
		printRateLimit(client)
		recordVDBQuery("ecosystem group", ecosystem+"/"+group+"/"+artifact)
		return vdbRender(cmd, result, display.RenderGenericMap)
	},
}

func init() {
	// Add ecosystem parent to vdb
	vdbCmd.AddCommand(ecosystemCmd)

	// Add subcommands
	ecosystemCmd.AddCommand(ecosystemPackageCmd)
	ecosystemCmd.AddCommand(ecosystemGroupCmd)

	// Flags
	ecosystemPackageCmd.Flags().Bool("versions", false, "Show version information instead of package info")
}

// ecosystemAliases are the spellings people use for an ecosystem the database
// names differently.
var ecosystemAliases = map[string]bool{
	"pip": true, "python": true, "pypa": true, "crates": true, "crates.io": true, "rust": true,
	"java": true, "php": true, "ruby": true, "node": true, "nodejs": true, "javascript": true,
	"dotnet": true, ".net": true, "elixir": true, "erlang": true, "haskell": true,
}

// checkEcosystem refuses an ecosystem the database does not know. The API
// resolves the package name and ignores an ecosystem it does not know, so
// "ecosystem package notaneco express" answered with npm's express. When the
// list cannot be fetched the ecosystem is sent unchecked.
func checkEcosystem(client *vdb.Client, ecosystem string) error {
	e := strings.ToLower(strings.TrimSpace(ecosystem))
	if ecosystemAliases[e] {
		return nil
	}
	known, err := client.GetEcosystems()
	if err != nil || len(known) == 0 {
		return nil
	}
	names := make([]string, 0, len(known))
	for _, k := range known {
		if strings.EqualFold(k.Name, e) {
			return nil
		}
		if k.Name != "unknown" {
			names = append(names, k.Name)
		}
	}
	return fmt.Errorf("unknown ecosystem %q: use one of %s (vulnetix vdb ecosystems lists them)", ecosystem, strings.Join(names, ", "))
}
