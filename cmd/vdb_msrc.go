package cmd

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/spf13/cobra"
)

var msrcOutput string

var msrcCmd = &cobra.Command{
	Use:   "msrc",
	Short: "Microsoft Security Response Center patch-tuesday rollups",
	Long: `Microsoft Security Response Center monthly Patch Tuesday rollups.

  vulnesis vdb msrc patch-tuesdays
  vulnesis vdb msrc patch-tuesday 2026-04`,
}

var msrcListCmd = &cobra.Command{
	Use:   "patch-tuesdays",
	Short: "List Microsoft Patch Tuesday months on file",
	RunE: func(cmd *cobra.Command, args []string) error {
		client := newVDBClient()
		client.APIVersion = "/v2"
		body, err := client.DoRequest("GET", "/msrc/patch-tuesdays", nil)
		if err != nil {
			return fmt.Errorf("msrc patch-tuesdays: %w", err)
		}
		printRateLimit(client)
		recordVDBQuery("msrc-patch-tuesdays", "")
		var pretty any
		_ = json.Unmarshal(body, &pretty)
		out, _ := json.MarshalIndent(pretty, "", "  ")
		return writeOutput(cmd, out, msrcOutput)
	},
}

var msrcGetCmd = &cobra.Command{
	Use:   "patch-tuesday <YYYY-MM | YYYY-MM-DD>",
	Short: "Get a specific Patch Tuesday rollup by month or release date",
	Long: `Get one Patch Tuesday rollup. A month (2026-04) means that month's Patch
Tuesday, its second Tuesday; a full date (2026-04-14) names the release day,
for an out-of-band release.

  vulnesis vdb msrc patch-tuesday 2026-04
  vulnesis vdb msrc patch-tuesday 2026-04-14`,
	Args: cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		date, err := msrcReleaseDate(args[0])
		if err != nil {
			return err
		}
		client := newVDBClient()
		client.APIVersion = "/v2"
		body, err := client.DoRequest("GET", fmt.Sprintf("/msrc/patch-tuesday/%s", date), nil)
		if err != nil {
			return fmt.Errorf("msrc patch-tuesday: %w", err)
		}
		printRateLimit(client)
		recordVDBQuery("msrc-patch-tuesday", date)
		var pretty any
		_ = json.Unmarshal(body, &pretty)
		out, _ := json.MarshalIndent(pretty, "", "  ")
		return writeOutput(cmd, out, msrcOutput)
	},
}

func init() {
	for _, c := range []*cobra.Command{msrcListCmd, msrcGetCmd} {
		c.Flags().StringVarP(&msrcOutput, "output", "o", "", "Write JSON to this file")
	}
	msrcCmd.AddCommand(msrcListCmd)
	msrcCmd.AddCommand(msrcGetCmd)
	vdbCmd.AddCommand(msrcCmd)
}

// msrcReleaseDate turns the argument into the YYYY-MM-DD the API's
// /msrc/patch-tuesday/{date} route takes. The help always said <YYYY-MM>, and
// the API answered every month with a 400: a month now means its second
// Tuesday, which is Patch Tuesday.
func msrcReleaseDate(arg string) (string, error) {
	s := strings.TrimSpace(arg)
	if d, err := time.Parse("2006-01-02", s); err == nil {
		return d.Format("2006-01-02"), nil
	}
	m, err := time.Parse("2006-01", s)
	if err != nil {
		return "", fmt.Errorf("msrc patch-tuesday: %q is not a month (YYYY-MM) or a date (YYYY-MM-DD)", s)
	}
	offset := (int(time.Tuesday) - int(m.Weekday()) + 7) % 7
	return m.AddDate(0, 0, offset+7).Format("2006-01-02"), nil
}
