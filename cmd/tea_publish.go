package cmd

// Publication commands, and the one-shot `tea release` a pipeline calls.

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"github.com/spf13/cobra"
	"github.com/vulnesis/cli/pkg/tea"
)

func newTeaPublishCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "publish",
		Short: "Create products, releases, collections and artifacts",
		Long: `Publish objects to your organisation's transparency log.

The object graph is not incidental: a product holds releases, a release has
exactly one collection, and a collection holds the artifacts. Each command
below takes the parent it belongs to.

For a release that has just been cut, ` + "`tea release`" + ` does all of this in one
command instead.`,
	}
	cmd.AddCommand(
		newTeaPublishProductCommand(),
		newTeaPublishReleaseCommand(),
		newTeaPublishCollectionCommand(),
		newTeaPublishArtifactCommand(),
		newTeaPublicationsCommand(),
		newTeaUnpublishCommand(),
	)
	return cmd
}

// teaObjectSegments maps the kinds a publisher can withdraw to their API path.
var teaObjectSegments = map[string]string{
	"product":           "product",
	"component":         "component",
	"product-release":   "productRelease",
	"component-release": "componentRelease",
	"artifact":          "artifact",
	"distribution":      "distribution",
}

func newTeaUnpublishCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "delete <kind> <uuid>",
		Short: "Withdraw a published object",
		Long: `Delete a published object and everything beneath it.

Kinds: product, component, product-release, component-release, artifact,
distribution.

Deleting a product does not reach the component published alongside it —
they are separate lineages, which is what lets a component outlive the
product that first shipped it — so withdrawing a release published by
` + "`tea release`" + ` means deleting both.

This stops the object being served. It does not reach anyone who already
fetched it, and it does not unpublish the files a distribution pointed at.`,
		Args: cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			segment, ok := teaObjectSegments[strings.ToLower(args[0])]
			if !ok {
				kinds := make([]string, 0, len(teaObjectSegments))
				for k := range teaObjectSegments {
					kinds = append(kinds, k)
				}
				sort.Strings(kinds)
				return fmt.Errorf("unknown kind %q; expected one of %s", args[0], strings.Join(kinds, ", "))
			}

			ctx, cancel := teaContext(cmd)
			defer cancel()

			if err := teaClient(cmd).DeleteObject(ctx, segment, args[1]); err != nil {
				return teaFail(err)
			}
			fmt.Fprintf(os.Stderr, "Deleted. Anyone who already fetched it still holds what they fetched.\n")
			return nil
		},
	}
}

func newTeaPublishProductCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "product <name>",
		Short: "Register a product",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx, cancel := teaContext(cmd)
			defer cancel()

			purl, _ := cmd.Flags().GetString("purl")
			var ids []tea.Identifier
			if purl != "" {
				ids = append(ids, tea.Identifier{IDType: "PURL", IDValue: purl})
			}

			// Keyed on the name, so re-running the same publish is a no-op
			// rather than a second product. A pipeline that retries after a
			// timeout must not leave a duplicate for a consumer to find.
			p, err := teaClient(cmd).CreateProduct(ctx, args[0], ids, "cli-product-"+args[0])
			if err != nil {
				return teaFail(err)
			}
			if teaJSONFlag(cmd) {
				return teaPrintJSON(p)
			}
			fmt.Printf("%s  %s\n", p.UUID, p.Name)
			fmt.Fprintln(os.Stderr, "\nInternal until you say otherwise: vulnesis tea share "+p.UUID+" --visibility public")
			return nil
		},
	}
	cmd.Flags().String("purl", "", "Package URL identifying the product")
	return cmd
}

func newTeaPublishReleaseCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "release <product-uuid> <version>",
		Short: "Publish a release of a product",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx, cancel := teaContext(cmd)
			defer cancel()

			date, _ := cmd.Flags().GetString("date")
			pre, _ := cmd.Flags().GetBool("pre-release")

			r, err := teaClient(cmd).CreateProductRelease(ctx, args[0], args[1], date, pre,
				"cli-release-"+args[0]+"-"+args[1])
			if err != nil {
				return teaFail(err)
			}
			if teaJSONFlag(cmd) {
				return teaPrintJSON(r)
			}
			fmt.Printf("%s  %s\n", r.UUID, args[1])
			return nil
		},
	}
	cmd.Flags().String("date", "", "release date (RFC3339); defaults to now")
	cmd.Flags().Bool("pre-release", false, "mark the release as a pre-release")
	return cmd
}

func newTeaPublishCollectionCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "collection <release-uuid>",
		Short: "Publish the next collection version for a release",
		Long: `Publish a new version of a release's collection.

An update reason is required by the server. A collection whose contents change
without saying why is indistinguishable, to a consumer, from one that was
tampered with.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx, cancel := teaContext(cmd)
			defer cancel()

			reason, _ := cmd.Flags().GetString("reason")
			comment, _ := cmd.Flags().GetString("comment")

			col, err := teaClient(cmd).PublishCollection(ctx, args[0],
				tea.UpdateReason{Type: reason, Comment: comment})
			if err != nil {
				return teaFail(err)
			}
			if teaJSONFlag(cmd) {
				return teaPrintJSON(col)
			}
			fmt.Printf("collection v%d\n", col.Version)
			return nil
		},
	}
	cmd.Flags().String("reason", "INITIAL_RELEASE",
		"why this version was published (INITIAL_RELEASE, ARTIFACT_ADDED, ARTIFACT_UPDATED, VEX_UPDATED, ARTIFACT_REMOVED)")
	cmd.Flags().String("comment", "", "free-text note recorded with the reason")
	return cmd
}

func newTeaPublishArtifactCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "artifact <collection-uuid> <file>",
		Short: "Publish an artifact and upload its content",
		Long: `Register an artifact in a collection and upload its bytes.

The file's SHA-256 is computed locally and sent as Content-Digest. The server
verifies it before storing anything, so a truncated upload fails loudly rather
than being published under a checksum saying it arrived intact.

The name, media type and artifact type are derived from the file unless given.`,
		Args: cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx, cancel := teaContext(cmd)
			defer cancel()

			collection, path := args[0], args[1]
			name, _ := cmd.Flags().GetString("name")
			mediaType, _ := cmd.Flags().GetString("media-type")
			artifactType, _ := cmd.Flags().GetString("type")

			if name == "" {
				name = filepath.Base(path)
			}
			if mediaType == "" {
				mediaType = tea.MediaTypeForFile(path)
			}
			if artifactType == "" {
				artifactType = tea.ArtifactTypeForFile(path)
			}

			c := teaClient(cmd)
			art, err := c.CreateArtifact(ctx, collection, name, artifactType,
				[]tea.Format{{MediaType: mediaType}}, "cli-artifact-"+collection+"-"+name)
			if err != nil {
				return teaFail(err)
			}
			res, err := c.UploadArtifactFile(ctx, art.UUID, 0, path, mediaType)
			if err != nil {
				return teaFail(err)
			}
			if teaJSONFlag(cmd) {
				return teaPrintJSON(res)
			}
			fmt.Printf("%s  %s  [%s]\n", art.UUID, name, artifactType)
			return nil
		},
	}
	cmd.Flags().String("name", "", "artifact name; defaults to the file name")
	cmd.Flags().String("media-type", "", "media type; derived from the file when omitted")
	cmd.Flags().String("type", "", "TEA artifact type; derived from the file when omitted")
	return cmd
}

func newTeaPublicationsCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "list",
		Short: "List what your organisation has published, and who can read it",
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx, cancel := teaContext(cmd)
			defer cancel()

			products, err := teaClient(cmd).Publications(ctx)
			if err != nil {
				return teaFail(err)
			}
			if teaJSONFlag(cmd) {
				return teaPrintJSON(products)
			}
			for _, p := range products {
				fmt.Printf("%-38s %-10s %d releases  %s\n",
					p.Product.UUID, p.AccessPolicy.Effective.Visibility, p.ReleaseCount, p.Product.Name)
			}
			return nil
		},
	}
}

// ── Sharing ─────────────────────────────────────────────────────────────────

func newTeaShareCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "share <uuid>",
		Short: "Show or change who may read a published object",
		Long: `Read or set an object's access policy.

With no flags this reports the policy in force, including what the object
inherits and from where — the difference between what an object declares and
what it effectively has is where accidental disclosure hides.

  --visibility internal  only your organisation (the default)
  --visibility shared    plus the organisations named with --org
  --visibility private   any signed-in user, with --confirm-authenticated
  --visibility public    anyone, unauthenticated

Private used to mean what internal means now. Without --confirm-authenticated it
is stored as internal, so a pipeline written before the change opens nothing.

Public cannot be undone. Setting an object back to internal later stops new
readers; it does not recall anything already fetched.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx, cancel := teaContext(cmd)
			defer cancel()

			c := teaClient(cmd)
			visibility, _ := cmd.Flags().GetString("visibility")

			if visibility == "" {
				status, err := c.AccessPolicy(ctx, args[0])
				if err != nil {
					return teaFail(err)
				}
				if teaJSONFlag(cmd) {
					return teaPrintJSON(status)
				}
				fmt.Printf("effective  %s\n", status.Effective.Visibility)
				if status.Declared == nil {
					where := status.InheritedFrom
					if where == "" {
						where = "the default"
					}
					fmt.Printf("declared   nothing — inherited from %s\n", where)
				} else {
					fmt.Printf("declared   %s\n", status.Declared.Visibility)
				}
				for _, g := range status.Effective.SharedWith {
					fmt.Printf("shared     %s %s\n", g.OrganizationUUID, g.OrganizationName)
				}
				return nil
			}

			policy, err := teaPolicyFlags(cmd, visibility)
			if err != nil {
				return err
			}
			status, err := c.SetAccessPolicy(ctx, args[0], policy)
			if err != nil {
				return teaFail(err)
			}
			if teaJSONFlag(cmd) {
				return teaPrintJSON(status)
			}
			fmt.Printf("effective  %s\n", status.Effective.Visibility)
			teaPrivateNotice(policy)
			return nil
		},
	}
	cmd.Flags().String("visibility", "", "internal, shared, private or public; omit to read the current policy")
	cmd.Flags().StringSlice("org", nil, "organisation UUID to share with (repeatable)")
	teaConfirmFlag(cmd)
	return cmd
}

// teaVisibilities are the access levels, narrowest first.
var teaVisibilities = []string{"internal", "shared", "private", "public"}

func teaConfirmFlag(cmd *cobra.Command) {
	cmd.Flags().Bool("confirm-authenticated", false,
		"with --visibility private, open it to any signed-in user; without this it is stored as internal")
}

// teaPolicyFlags reads the policy that --visibility, --org and
// --confirm-authenticated describe, and refuses one that says one thing and
// does another.
func teaPolicyFlags(cmd *cobra.Command, visibility string) (tea.AccessPolicy, error) {
	policy := tea.AccessPolicy{Visibility: visibility}
	if !slices.Contains(teaVisibilities, visibility) {
		return policy, fmt.Errorf("--visibility must be internal, shared, private or public, not %q", visibility)
	}
	policy.Authenticated, _ = cmd.Flags().GetBool("confirm-authenticated")
	if policy.Authenticated && visibility != "private" {
		return policy, fmt.Errorf("--confirm-authenticated only applies to --visibility private")
	}
	orgs, _ := cmd.Flags().GetStringSlice("org")
	if visibility == "shared" && len(orgs) == 0 {
		return policy, fmt.Errorf("--visibility shared needs at least one --org: " +
			"a shared policy with nobody named says one thing and does another")
	}
	for _, o := range orgs {
		policy.SharedWith = append(policy.SharedWith, tea.ShareGrant{OrganizationUUID: strings.TrimSpace(o)})
	}
	return policy, nil
}

// teaPrivateNotice says that an unconfirmed private was stored as internal.
func teaPrivateNotice(policy tea.AccessPolicy) {
	if policy.Visibility == "private" && !policy.Authenticated {
		fmt.Fprintln(os.Stderr, "\nStored as internal: only your organisation can read it. "+
			"Private now means any signed-in user; add --confirm-authenticated to set that.")
	}
}
