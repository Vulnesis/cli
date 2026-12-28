package cmd

// `vulnesis malscan submit <file>` is the command line form of "Submit a file" in the Malscan console: the same
// route (POST /v1/malscan/uploads), so the same result, scan log and limits. The server scans the file, and runs it
// only when the organisation has deeper malware analysis. It keeps no copy, unlike the samples that `malscan`
// uploads for its findings.

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"

	"github.com/vulnesis/cli/pkg/brand"
)

const (
	malscanSubmitPath = "/malscan/uploads"
	malscanCaseURL    = "https://malscan.vulnes.is/case?id="
)

var malscanSubmitCmd = &cobra.Command{
	Use:   "submit <file>",
	Short: "Send one file to Malscan to be checked",
	Long: `Send one file you have doubts about to Malscan: an email attachment, an install
script a vendor sent, or a package you have not installed yet. No repository is
needed. The result is also in the scan log at https://malscan.vulnes.is.

The file is scanned and not kept. With the deeper malware analysis add-on it is
also run, away from your systems, to see what it does, and deleted after the run.
Shell scripts, JavaScript, Python scripts, npm packages (.tgz) and Python wheels
are run. Any other file is scanned only.

The file may be up to 10 MB. It needs a signed-in organisation member. Exit status
is non-zero when the scan reports the file as malware or as suspicious. A run takes
some minutes: its result is on the page of the file, not in the exit status.

A directory named "submit" is scanned with "vulnesis malscan ./submit".`,
	Example: `  vulnesis malscan submit ./postinstall.sh
  vulnesis malscan submit invoice.tgz --note "sent by a supplier"
  vulnesis malscan submit setup.py -o json`,
	Args: cobra.ExactArgs(1),
	RunE: runMalscanSubmit,
}

func init() {
	malscanSubmitCmd.Flags().String("note", "", "Note for your colleagues, up to 500 characters")
	malscanSubmitCmd.Flags().StringP("output", "o", "pretty", "Terminal output format: pretty, json")
	malscanCmd.AddCommand(malscanSubmitCmd)
}

type malscanSubmitOptions struct {
	MaxBytes          int  `json:"maxBytes"`
	AnalysisAvailable bool `json:"analysisAvailable"`
	Used              *int `json:"used"`
	Limit             *int `json:"limit"`
}

type malscanSubmitResult struct {
	Rows []struct {
		ID       string `json:"id"`
		Name     string `json:"name"`
		Decision string `json:"decision"`
		Reason   string `json:"reason"`
	} `json:"rows"`
	Read struct {
		Files    int `json:"files"`
		TooLarge int `json:"tooLarge"`
		Skipped  int `json:"skipped"`
	} `json:"read"`
	// Analysis is nil when the file was only scanned because the organisation has no deeper analysis.
	Analysis *struct {
		Status string `json:"status"`
		Notice string `json:"notice"`
	} `json:"analysis"`
}

// malscanDecisionLabels are the words the console uses for each decision.
var malscanDecisionLabels = map[string]string{
	"MALWARE_CONFIRMED": "Malware confirmed",
	"MALWARE_LIKELY":    "Likely malware, needs review",
	"REVIEW_NEEDED":     "Suspicious, needs review",
	"PARTLY_CHECKED":    "Partly checked",
	"NOTHING_FOUND":     "Nothing harmful found",
	"NOT_CHECKED":       "Not checked",
	"CLEARED":           "Cleared after review",
}

func runMalscanSubmit(cmd *cobra.Command, args []string) error {
	format, _ := cmd.Flags().GetString("output")
	if format != "pretty" && format != "json" {
		return fmt.Errorf("unknown output format %q: use pretty or json", format)
	}
	note, _ := cmd.Flags().GetString("note")
	info, err := os.Stat(args[0])
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("%s is not a file; scan a directory with 'vulnesis malscan %s'", args[0], args[0])
	}
	if info.Size() == 0 {
		return fmt.Errorf("%s is empty", args[0])
	}

	cred, err := resolveConfigAuth()
	if err != nil {
		return errors.New("submitting a file needs an account: run 'vulnesis auth login' or set VULNESIS_API_KEY and VULNESIS_ORG_ID")
	}
	client := newSiteClient(cred, "malscan")
	ctx := cmd.Context()
	if ctx == nil {
		ctx = context.Background()
	}

	raw, err := client.Get(ctx, malscanSubmitPath, url.Values{})
	if err != nil {
		return err
	}
	var opts malscanSubmitOptions
	if err := json.Unmarshal(raw, &opts); err != nil || opts.MaxBytes <= 0 {
		return errors.New("malscan: the server's answer could not be read")
	}
	tooLarge := fmt.Errorf("%s is larger than %d MB and cannot be submitted", args[0], opts.MaxBytes>>20)
	if info.Size() > int64(opts.MaxBytes) {
		return tooLarge
	}
	f, err := os.Open(args[0])
	if err != nil {
		return err
	}
	defer f.Close()
	// Read one byte past the limit: the file can have grown since it was measured.
	data, err := io.ReadAll(io.LimitReader(f, int64(opts.MaxBytes)+1))
	if err != nil {
		return err
	}
	if len(data) > opts.MaxBytes {
		return tooLarge
	}

	// Said before the file leaves this machine, on stderr so that -o json stays clean.
	progress := cmd.ErrOrStderr()
	if opts.AnalysisAvailable {
		fmt.Fprintln(progress, "The file may be run to see what it does. It is run away from your systems and deleted afterwards.")
		if opts.Used != nil && opts.Limit != nil {
			fmt.Fprintf(progress, "%d of %d files used this month. The same file sent twice counts once.\n", *opts.Used, *opts.Limit)
		}
	} else {
		fmt.Fprintln(progress, "The file is only scanned. It is not run, and it is not kept.")
	}

	raw, _, err = client.do(ctx, http.MethodPost, malscanSubmitPath, nil, map[string]string{
		"name":    filepath.Base(args[0]),
		"note":    note,
		"content": base64.StdEncoding.EncodeToString(data),
	})
	if err != nil {
		return err
	}
	var res malscanSubmitResult
	if err := json.Unmarshal(raw, &res); err != nil || len(res.Rows) == 0 {
		return errors.New("malscan: the file was sent, but the answer could not be read; see the scan log at https://malscan.vulnes.is")
	}

	out := cmd.OutOrStdout()
	if format == "json" {
		if _, err := fmt.Fprintln(out, strings.TrimSpace(string(raw))); err != nil {
			return err
		}
	} else {
		renderMalscanSubmit(out, res)
	}

	bad := 0
	for _, row := range res.Rows {
		switch row.Decision {
		case "MALWARE_CONFIRMED", "MALWARE_LIKELY", "REVIEW_NEEDED":
			bad++
		}
	}
	if bad > 0 {
		return &MultiPolicyBreachError{Breaches: []GateBreach{{Gate: "malware", Count: bad, Message: "the submitted file is malware or suspicious"}}}
	}
	return nil
}

func renderMalscanSubmit(w io.Writer, res malscanSubmitResult) {
	for _, row := range res.Rows {
		label := malscanDecisionLabels[row.Decision]
		if label == "" {
			label = row.Decision
		}
		// Names inside an archive are chosen by whoever made it.
		fmt.Fprintf(w, "%s: %s\n  %s\n  %s%s\n", printable(label), printable(row.Name), printable(row.Reason), brand.URL(malscanCaseURL), url.QueryEscape(row.ID))
	}
	fmt.Fprintf(w, "Files read: %d\n", res.Read.Files)
	if missed := res.Read.TooLarge + res.Read.Skipped; missed > 0 {
		fmt.Fprintf(w, "Files or parts not read: %d\n", missed)
	}
	switch a := res.Analysis; {
	case a == nil:
	case a.Status == "waiting":
		fmt.Fprintln(w, "The file is being run to see what it does. This takes some minutes: open the result later.")
	case a.Notice != "":
		fmt.Fprintf(w, "The file was scanned, not run. %s\n", printable(a.Notice))
	default:
		fmt.Fprintln(w, "The file was scanned, not run. Submit it again later.")
	}
}
