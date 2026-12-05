package cmd

import (
	"fmt"
	"strings"

	"github.com/spf13/cobra"
	"github.com/vulnesis/cli/internal/display"
	"github.com/vulnesis/cli/internal/purl"
	"github.com/vulnesis/cli/pkg/vdb"
)

// ecosystemCmd is the parent for ecosystem-scoped subcommands
var ecosystemCmd = &cobra.Command{
	Use:   "ecosystem",
	Short: "Ecosystem-scoped package and group lookups",
	Long: `Query packages and groups within a specific ecosystem.

Examples:
  vulnesis vdb ecosystem package npm express
  vulnesis vdb ecosystem package npm express --versions
  vulnesis vdb ecosystem group maven org.apache.commons commons-lang3`,
}

// ecosystemPackageCmd retrieves package info scoped to an ecosystem
var ecosystemPackageCmd = &cobra.Command{
	Use:   "package <ecosystem> <package-name>",
	Short: "Get package information within an ecosystem",
	Long: `Retrieve package information scoped to a specific ecosystem.
Use --versions to retrieve version information instead.

Examples:
  vulnesis vdb ecosystem package npm express
  vulnesis vdb ecosystem package npm express --versions
  vulnesis vdb ecosystem package pypi requests --output json`,
	Args: cobra.ExactArgs(2),
	RunE: func(cmd *cobra.Command, args []string) error {
		ecosystem := args[0]
		pkg := args[1]
		showVersions, _ := cmd.Flags().GetBool("versions")

		client := newVDBClient()
		ecosystem, err := checkEcosystem(client, ecosystem)
		if err != nil {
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
  vulnesis vdb ecosystem group maven org.apache.commons commons-lang3
  vulnesis vdb ecosystem group maven com.google.guava guava --output json`,
	Args: cobra.ExactArgs(3),
	RunE: func(cmd *cobra.Command, args []string) error {
		ecosystem := args[0]
		group := args[1]
		artifact := args[2]

		client := newVDBClient()
		ecosystem, err := checkEcosystem(client, ecosystem)
		if err != nil {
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

// ecosystemSynonyms are spellings that name the same ecosystem but are not a
// purl type, so the purl mapping alone does not reach them.
var ecosystemSynonyms = map[string]string{
	"go": "golang", "rubygems": "gem", "packagist": "composer", "crates.io": "cargo",
	"crates": "cargo", "pub.dev": "pub", "hex.pm": "hex",
}

// canonicalEcosystem is the comparable form of an ecosystem name: its purl
// type's database name where it has one (golang and go are Go, cargo is
// crates.io, gem is RubyGems, composer is Packagist), lower-cased.
func canonicalEcosystem(name string) string {
	e := strings.ToLower(strings.TrimSpace(name))
	if s, ok := ecosystemSynonyms[e]; ok {
		e = s
	}
	if db, ok := purl.EcosystemForType(e); ok {
		return strings.ToLower(db)
	}
	return e
}

// checkEcosystem refuses an ecosystem the database does not know, and returns
// the name to send: the database's own spelling when the one given is a
// common spelling of it (golang, go, cargo, gem, composer, any purl type). The
// API resolves the package name and ignores an ecosystem it does not know, so
// "ecosystem package notaneco express" answered with npm's express. When the
// list cannot be fetched the ecosystem is sent unchecked.
func checkEcosystem(client *vdb.Client, ecosystem string) (string, error) {
	e := strings.ToLower(strings.TrimSpace(ecosystem))
	if ecosystemAliases[e] {
		return ecosystem, nil
	}
	known, err := client.GetEcosystems()
	if err != nil || len(known) == 0 {
		return ecosystem, nil
	}
	for _, k := range known {
		if strings.EqualFold(k.Name, e) {
			return k.Name, nil
		}
	}
	want := canonicalEcosystem(e)
	names := make([]string, 0, len(known))
	for _, k := range known {
		if canonicalEcosystem(k.Name) == want {
			return k.Name, nil
		}
		if k.Name != "unknown" {
			names = append(names, k.Name)
		}
	}
	return "", fmt.Errorf("unknown ecosystem %q: use one of %s (vulnesis vdb ecosystems lists them)", ecosystem, strings.Join(names, ", "))
}
