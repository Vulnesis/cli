package cmd

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"github.com/spf13/cobra"

	"github.com/vulnesis/cli/pkg/vdb"
)

var (
	rawSource string
	rawOutput string
)

var rawCmd = &cobra.Command{
	Use:   "raw",
	Short: "Fetch a CVE's advisory as its publisher wrote it",
	Long: `Fetch the unmodified advisory (JSON) that a publisher holds for a CVE.

The answer is the publisher's current text. When the publisher cannot be reached
or no longer has the record, the copy that Vulnesis stored is sent instead, if
there is one. That copy can be older. The "source:" line says which of the two
you got, and sha256 is the hash of the bytes you got.

The current text can differ from the text Vulnesis first read, so it does not
prove what an advisory said on an earlier day.

  vulnesis vdb raw sources                                # list the sources
  vulnesis vdb raw get --source mitre-cve CVE-2021-44228  # one record`,
}

var rawSourcesCmd = &cobra.Command{
	Use:   "sources",
	Short: "List the sources of raw advisories",
	RunE: func(cmd *cobra.Command, args []string) error {
		client := newVDBClient()
		client.APIVersion = "/v2"
		resp, err := client.V2RawSources()
		if err != nil {
			return fmt.Errorf("raw sources: %w", err)
		}
		printRateLimit(client)
		recordVDBQuery("raw-sources", "")
		body, err := json.MarshalIndent(resp, "", "  ")
		if err != nil {
			return err
		}
		return writeOutput(cmd, body, rawOutput)
	},
}

var rawGetCmd = &cobra.Command{
	Use:   "get <CVE-ID>",
	Short: "Fetch one CVE's advisory from its publisher",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		if rawSource == "" {
			return fmt.Errorf("--source required (run `vulnesis vdb raw sources` to list)")
		}
		cveID := strings.ToUpper(strings.TrimSpace(args[0]))
		client := newVDBClient()
		client.APIVersion = "/v2"
		rec, err := client.V2RawArchive(rawSource, cveID)
		if err != nil {
			return fmt.Errorf("raw get: %w", err)
		}
		printRateLimit(client)
		recordVDBQuery("raw-get", rawSource+"/"+cveID)
		out := rawOutput
		if out == "" {
			out = fmt.Sprintf("%s-%s.bin", rawSource, cveID)
		}
		if err := os.WriteFile(out, rec.Body, 0o644); err != nil {
			return fmt.Errorf("write: %w", err)
		}
		fmt.Fprintf(cmd.ErrOrStderr(), "wrote %d bytes to %s (content-type=%s, sha256=%s)\n", len(rec.Body), out, rec.ContentType, rec.SHA256)
		if from := rawRecordOrigin(rec); from != "" {
			fmt.Fprintf(cmd.ErrOrStderr(), "source: %s\n", from)
		}
		return nil
	},
}

// rawRecordOrigin says where the bytes came from: the publisher's address, or our
// stored copy. It is empty when the server names neither.
func rawRecordOrigin(rec *vdb.RawRecord) string {
	if rec.SourceURL != "" {
		return rec.SourceURL
	}
	if rec.StoredPath != "" {
		return "copy stored by Vulnesis (" + rec.StoredPath + ")"
	}
	return ""
}

func init() {
	rawGetCmd.Flags().StringVar(&rawSource, "source", "", "Source slug (mitre-cve, ghsa, osv, euvd, …)")
	for _, c := range []*cobra.Command{rawSourcesCmd, rawGetCmd} {
		c.Flags().StringVarP(&rawOutput, "output", "o", "", "Write to this file")
	}
	rawCmd.AddCommand(rawSourcesCmd)
	rawCmd.AddCommand(rawGetCmd)
	vdbCmd.AddCommand(rawCmd)
}
