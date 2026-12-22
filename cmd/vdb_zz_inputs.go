package cmd

// Every vulnerability-keyed vdb command takes every input kind.
//
// A command written for one vulnerability id (`vdb workarounds <vuln-id>`,
// `vdb exploits [vuln-id]`, `vdb kev get <CVE-ID>`, …) also takes, in that
// argument's place or through the input flags, a purl, a CPE, a TEI, a SWID tag,
// a package with --ecosystem and --package-version, a --vendor and --product, or
// a --cel expression. The input is resolved to vulnerability ids
// (GET /v2/inputs/resolve) and the command runs once for each, unchanged: a
// vulnerability id still goes straight to the command.
//
// This is done here, once, by wrapping the commands rather than in each of
// them, so a new vulnerability-keyed command gets it by naming its argument
// <vuln-id> or <CVE-ID>. The wrapping runs in an init function in a file whose
// name sorts after every vdb command file: Go runs a package's init functions
// in file-name order, and the commands must exist before they are wrapped
// (TestEveryVulnCommandTakesInputKinds holds this in place).

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"github.com/vulnesis/cli/internal/display"
	"github.com/vulnesis/cli/pkg/tty"
	"github.com/vulnesis/cli/pkg/vdb"
)

// maxInputFanout caps how many vulnerabilities one input runs a command for.
const maxInputFanout = 25

// vulnArgUse matches a command whose first argument is a vulnerability id.
var vulnArgUse = regexp.MustCompile(`[<\[](CVE-ID|vuln-id)[>\]]`)

func init() { wrapVulnCommands(vdbCmd) }

// wrapVulnCommands wraps every vulnerability-keyed command under parent.
func wrapVulnCommands(parent *cobra.Command) {
	for _, c := range parent.Commands() {
		wrapVulnCommands(c)
		if vulnArgUse.MatchString(c.Use) && c.RunE != nil {
			wrapVulnCommand(c)
			wrappedVulnCommands = append(wrappedVulnCommands, c.CommandPath())
		}
	}
}

// wrappedVulnCommands records what was wrapped, for the test that guards it.
var wrappedVulnCommands []string

func wrapVulnCommand(c *cobra.Command) {
	f := &inputFlags{}
	added, own := addMissingInputFlags(c.Flags(), f)
	orig, origArgs := c.RunE, c.Args

	// Accept no argument when an input flag names the target.
	c.Args = func(cmd *cobra.Command, args []string) error {
		if len(args) == 0 && (anyFlagChanged(cmd, added) || anyFlagChanged(cmd, own)) {
			return nil
		}
		if origArgs != nil {
			return origArgs(cmd, args)
		}
		return nil
	}

	c.RunE = func(cmd *cobra.Command, args []string) error {
		flagged, err := f.inputs(cmd.InOrStdin())
		if err != nil {
			return err
		}
		if len(args) == 0 {
			// With no id to narrow, a command's own flag of an input kind's name
			// (fixes --purl, --vendor, --product) can only mean the input: before,
			// `vdb fixes --purl X` printed help and --vendor/--product sent
			// --package-version to resolve on its own.
			if flagged, err = mergeOwnInputFlags(cmd, own, flagged); err != nil {
				return err
			}
		}
		flagged.VulnIDs = splitVulnIDs(flagged.VulnIDs)
		in := flagged
		rest := args
		if len(args) > 0 {
			fromArg, err := detectInput(args[0])
			fromArg.VulnIDs = splitVulnIDs(fromArg.VulnIDs)
			isID := err == nil && len(fromArg.Kinds()) == 1 && len(fromArg.VulnIDs) == 1
			if flagged.Empty() && (isID || err != nil) {
				// A vulnerability id, or something the command reads itself (an
				// id format no pattern here anticipates): the command as it always was.
				return orig(cmd, args)
			}
			if err != nil {
				return err
			}
			in, rest = mergeInputs(fromArg, flagged), args[1:]
		}
		if in.Empty() {
			return orig(cmd, args)
		}
		if len(in.Kinds()) == 1 && len(in.VulnIDs) == 1 {
			return orig(cmd, append([]string{in.VulnIDs[0]}, rest...))
		}

		var ids []string
		if onlyVulnIDs(in) {
			// Ids named directly are run as named, one each. Resolving them widened
			// every id through its alias group: --vuln-id A --vuln-id B ran 25 of 85.
			ids = splitVulnIDs(in.VulnIDs)
			if len(ids) == 1 {
				return orig(cmd, append([]string{ids[0]}, rest...))
			}
		} else {
			client := newVDBClient()
			client.APIVersion = "/v2"
			res, err := client.V2ResolveInputs(in)
			if err != nil {
				return fmt.Errorf("resolve %s: %w", in.Label(), err)
			}
			ids = fanoutOrder(res.VulnIDs)
		}
		if len(ids) == 0 {
			fmt.Fprintf(cmd.ErrOrStderr(), "%s resolves to no known vulnerability.\n", in.Label())
			return nil
		}
		if len(ids) > maxInputFanout {
			fmt.Fprintf(cmd.ErrOrStderr(), "%s resolves to %d vulnerability ids; running for the first %d (CVE, GHSA and CNVD first, newest first). Narrow it with --package-version or --vuln-id.\n",
				in.Label(), len(ids), maxInputFanout)
			ids = ids[:maxInputFanout]
		}
		var failed, skipped []string
		// An input that is not a vulnerability id always answers in the
		// fan-out shape, even when it resolves to one id: a script reading
		// .results must not have to guess whether the package had one advisory
		// or several. Ids named directly keep each command's own document.
		envelope := len(ids) > 1 || !onlyVulnIDs(in)
		docs := newFanoutDocs(cmd, in.Label())
		for i, id := range ids {
			if len(ids) > 1 {
				fmt.Fprintf(cmd.ErrOrStderr(), "\n── %s (%d of %d, from %s)\n", id, i+1, len(ids), in.Label())
			}
			var err error
			if envelope {
				err = docs.run(id, func() error { return orig(cmd, append([]string{id}, rest...)) })
			} else {
				err = orig(cmd, append([]string{id}, rest...))
			}
			if err != nil {
				if len(ids) > 1 && inapplicable(err) {
					skipped = append(skipped, id)
					continue
				}
				failed = append(failed, id+": "+err.Error())
			}
		}
		if werr := docs.flush(); werr != nil {
			return werr
		}
		if len(skipped) > 0 {
			fmt.Fprintf(cmd.ErrOrStderr(), "\nSkipped %d of %d ids this command does not read or has no record of: %s\n",
				len(skipped), len(ids), strings.Join(skipped, ", "))
		}
		if len(failed) > 0 {
			return fmt.Errorf("%d of %d failed:\n  %s", len(failed), len(ids), strings.Join(failed, "\n  "))
		}
		return nil
	}
}

// inapplicableAnswer matches an answer that says the id is not one the command
// reads (the traffic-filter and detection-rule routes take only CVE, GHSA and
// CNVD ids) or that it has no record of the id.
var inapplicableAnswer = regexp.MustCompile(`(?i)invalid vulnerability identifier|API error \(404\)|not found|is not in the vulnetix kev catalogue`)

// inapplicable reports whether a command's error for one of several ids from an
// input means "nothing here for this id" rather than a failure. One input names
// many advisories across many families, and an id the command cannot use is
// skipped, as the server does in its own fan-out.
func inapplicable(err error) bool { return inapplicableAnswer.MatchString(err.Error()) }

// fanoutOrder ranks the ids an input resolves to, so the capped run covers the
// ones that matter: CVE, GHSA and CNVD ids first, then the other families. The
// server already ranks /v2/inputs/resolve (known exploited first, then newest),
// and it alone knows which are exploited, so its order stands within a family.
// A server that sent them unranked (alphabetical) gets newest first instead.
func fanoutOrder(ids []string) []string {
	out := append([]string{}, ids...)
	rank := func(id string) int {
		u := strings.ToUpper(id)
		if strings.HasPrefix(u, "CVE-") || strings.HasPrefix(u, "GHSA-") || strings.HasPrefix(u, "CNVD-") {
			return 0
		}
		return 1
	}
	ranked := !sort.StringsAreSorted(ids)
	sort.SliceStable(out, func(i, j int) bool {
		if ri, rj := rank(out[i]), rank(out[j]); ri != rj {
			return ri < rj
		}
		return !ranked && naturalGreater(out[i], out[j])
	})
	return out
}

// naturalGreater compares ids by their dash-separated parts, numerically where
// both parts are numbers, so CVE-2024-10001 sorts above CVE-2024-9999.
func naturalGreater(a, b string) bool {
	pa, pb := strings.Split(a, "-"), strings.Split(b, "-")
	for i := 0; i < len(pa) && i < len(pb); i++ {
		if pa[i] == pb[i] {
			continue
		}
		na, ea := strconv.Atoi(pa[i])
		nb, eb := strconv.Atoi(pb[i])
		if ea == nil && eb == nil {
			return na > nb
		}
		return pa[i] > pb[i]
	}
	return len(pa) > len(pb)
}

// addMissingInputFlags registers the input flags a command does not already
// define, and returns the names it added and the names the command already
// had. A command's own flag of the same name (fixes --purl, remediation
// --vendor) keeps its meaning when an id is given; with none, it names the
// input (mergeOwnInputFlags).
func addMissingInputFlags(fs *pflag.FlagSet, f *inputFlags) (added, own []string) {
	all := pflag.NewFlagSet("inputs", pflag.ContinueOnError)
	addInputFlags(all, f)
	all.VisitAll(func(fl *pflag.Flag) {
		if fs.Lookup(fl.Name) == nil {
			fs.AddFlag(fl)
			added = append(added, fl.Name)
		} else {
			own = append(own, fl.Name)
		}
	})
	return added, own
}

// mergeOwnInputFlags reads the command's own flags that share an input kind's
// name into in, for a run that has no id argument.
func mergeOwnInputFlags(cmd *cobra.Command, own []string, in vdb.Inputs) (vdb.Inputs, error) {
	var extra inputFlags
	set := false
	for _, name := range own {
		fl := cmd.Flags().Lookup(name)
		if fl == nil || !fl.Changed {
			continue
		}
		set = true
		v := fl.Value.String()
		switch name {
		case "vuln-id":
			if sv, ok := fl.Value.(pflag.SliceValue); ok {
				extra.vulnIDs = sv.GetSlice()
			} else {
				extra.vulnIDs = []string{v}
			}
		case "package":
			extra.pkg = v
		case "ecosystem":
			extra.ecosystem = v
		case "package-version":
			extra.version = v
		case "vendor":
			extra.vendor = v
		case "product":
			extra.product = v
		case "cpe":
			extra.cpe = v
		case "purl":
			extra.purl = v
		case "swid":
			extra.swid = v
		case "tei":
			extra.tei = v
		case "cel":
			extra.cel = v
		}
	}
	if !set {
		return in, nil
	}
	got, err := extra.inputs(cmd.InOrStdin())
	if err != nil {
		return in, err
	}
	return mergeInputs(got, in), nil
}

// onlyVulnIDs reports whether the inputs name vulnerability ids and nothing else.
func onlyVulnIDs(in vdb.Inputs) bool {
	k := in.Kinds()
	return len(k) == 1 && k[0] == "vulnId"
}

// splitVulnIDs splits comma-separated ids (a JSON input or an argument can
// carry "A,B"), trims them and drops duplicates, keeping order.
func splitVulnIDs(ids []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, raw := range ids {
		for _, id := range strings.Split(raw, ",") {
			id = strings.TrimSpace(id)
			if id == "" || seen[strings.ToUpper(id)] {
				continue
			}
			seen[strings.ToUpper(id)] = true
			out = append(out, id)
		}
	}
	return out
}

func anyFlagChanged(cmd *cobra.Command, names []string) bool {
	for _, n := range names {
		if fl := cmd.Flags().Lookup(n); fl != nil && fl.Changed {
			return true
		}
	}
	return false
}

// fanoutDocs keeps a fan-out JSON run one JSON document. Each id's run prints
// its own document; printed one after another they were N concatenated
// documents that jq and every JSON parser reject. In a JSON run each id's
// output is captured, and flush writes them once as
//
//	{"input": "<label>", "results": [{"vulnId": "...", "result": {...}}, ...]}
//
// A YAML run is captured too and written as a YAML stream, one document per id
// separated by "---". Output that is not JSON (a pretty view, a file the
// command wrote) is written through as it was printed, in order.
type fanoutDocs struct {
	cmd     *cobra.Command
	label   string
	capture bool
	yaml    bool
	ids     []string
	chunks  [][]byte
}

func newFanoutDocs(cmd *cobra.Command, label string) *fanoutDocs {
	y := yamlOutputRequested(cmd)
	return &fanoutDocs{cmd: cmd, label: label, capture: y || jsonOutputRequested(cmd), yaml: y}
}

// yamlOutputRequested reports whether -o is the view and selects YAML.
func yamlOutputRequested(cmd *cobra.Command) bool {
	fl := cmd.Flags().Lookup("output")
	return fl != nil && fl.DefValue == "pretty" && strings.EqualFold(strings.TrimSpace(fl.Value.String()), "yaml")
}

// jsonOutputRequested reports whether the command will print JSON. Where -o
// is the view (json, yaml, pretty) that is -o json. Where -o names a file
// (kev get, attack-techniques get, exploits archived, …) the command prints
// JSON unless its --format chooses another syntax (snort-rules --format rules).
func jsonOutputRequested(cmd *cobra.Command) bool {
	val := func(name string) (string, bool) {
		fl := cmd.Flags().Lookup(name)
		if fl == nil {
			return "", false
		}
		return strings.ToLower(strings.TrimSpace(fl.Value.String())), true
	}
	if fl := cmd.Flags().Lookup("output"); fl != nil && fl.DefValue == "pretty" {
		v, _ := val("output")
		return v == "json"
	}
	if v, ok := val("format"); ok {
		return v == "json"
	}
	return true
}

// run runs fn for id, capturing what it prints to stdout in a JSON run.
func (d *fanoutDocs) run(id string, fn func() error) error {
	if !d.capture {
		return fn()
	}
	out, err := captureFanoutStdout(d.cmd, fn)
	d.ids = append(d.ids, id)
	d.chunks = append(d.chunks, out)
	return err
}

// captureFanoutStdout runs fn with os.Stdout and the command's output redirected to
// a buffer, and returns what was written.
func captureFanoutStdout(cmd *cobra.Command, fn func() error) ([]byte, error) {
	r, w, perr := os.Pipe()
	if perr != nil {
		return nil, fn()
	}
	origStdout := os.Stdout
	prevOut := cmd.OutOrStdout()
	var buf bytes.Buffer
	done := make(chan struct{})
	go func() {
		_, _ = io.Copy(&buf, r)
		close(done)
	}()
	os.Stdout = w
	cmd.SetOut(w)
	defer func() {
		os.Stdout = origStdout
		if prevOut == origStdout {
			cmd.SetOut(nil)
		} else {
			cmd.SetOut(prevOut)
		}
	}()
	err := fn()
	_ = w.Close()
	<-done
	_ = r.Close()
	return buf.Bytes(), err
}

// flush writes what run captured: one JSON document when every id that printed
// something printed JSON, else everything as it was printed.
func (d *fanoutDocs) flush() (err error) {
	display.BesideProgress(func() { err = d.write() })
	return err
}

func (d *fanoutDocs) write() error {
	if !d.capture {
		return nil
	}
	out := d.cmd.OutOrStdout()
	if d.yaml {
		first := true
		for _, c := range d.chunks {
			if len(bytes.TrimSpace(c)) == 0 {
				continue // skipped or failed: said on stderr
			}
			if !first {
				if _, err := io.WriteString(out, "---\n"); err != nil {
					return err
				}
			}
			first = false
			if _, err := out.Write(c); err != nil {
				return err
			}
		}
		return nil
	}
	type result struct {
		VulnID string          `json:"vulnId"`
		Result json.RawMessage `json:"result"`
	}
	results := []result{}
	allJSON := true
	for i, c := range d.chunks {
		t := bytes.TrimSpace(c)
		if len(t) == 0 {
			continue // skipped or failed: said on stderr
		}
		if !json.Valid(t) {
			allJSON = false
			break
		}
		results = append(results, result{VulnID: d.ids[i], Result: json.RawMessage(t)})
	}
	if allJSON && len(results) == 0 {
		return nil // nothing printed: every id was skipped or failed
	}
	if !allJSON {
		for _, c := range d.chunks {
			if _, err := out.Write(c); err != nil {
				return err
			}
		}
		return nil
	}
	body, err := json.MarshalIndent(struct {
		Input   string   `json:"input"`
		Results []result `json:"results"`
	}{d.label, results}, "", resolveIndent())
	if err != nil {
		return err
	}
	// Each id's document was captured through a pipe, so printOutput never
	// highlighted it; the envelope is highlighted here, as printOutput would.
	if (vdbHighlight == "dark" || vdbHighlight == "light") && out == io.Writer(os.Stdout) && tty.StdoutIsTerminal() {
		if h, herr := highlightJSON(string(body), vdbHighlight); herr == nil {
			_, err = fmt.Fprintln(out, strings.TrimSuffix(h, "\n"))
			return err
		}
	}
	_, err = fmt.Fprintln(out, string(body))
	return err
}
