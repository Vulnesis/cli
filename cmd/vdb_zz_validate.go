package cmd

// Every vdb command validates its paging and format flags before it asks the
// API. They were accepted as given: --limit -5 and --limit 0 silently became the
// server's default page, and --format xml printed JSON. This is done once here,
// by wrapping every vdb command, so a new command gets it without code. The
// file sorts after vdb_zz_inputs.go so the check wraps the input fan-out and
// runs once, before any request.

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

func init() { wrapFlagValidation(vdbCmd) }

func wrapFlagValidation(parent *cobra.Command) {
	for _, c := range parent.Commands() {
		wrapFlagValidation(c)
		if c.RunE == nil {
			continue
		}
		orig := c.RunE
		c.RunE = func(cmd *cobra.Command, args []string) error {
			if err := validateVDBFlags(cmd); err != nil {
				return err
			}
			return orig(cmd, args)
		}
	}
}

// validateVDBFlags checks --limit, --offset and --format.
//
//   - --limit is at least 1, or 0 where 0 is the default (it then means "all").
//   - --offset is 0 or more.
//   - --format is one of the values its help lists ("Output format: a | b").
func validateVDBFlags(cmd *cobra.Command) error {
	fs := cmd.Flags()
	if fl := fs.Lookup("limit"); fl != nil && fl.Changed {
		if n, err := fs.GetInt("limit"); err == nil {
			if n < 0 || (n == 0 && fl.DefValue != "0") {
				return fmt.Errorf("--limit must be 1 or more, not %d", n)
			}
		}
	}
	if fl := fs.Lookup("offset"); fl != nil && fl.Changed {
		if n, err := fs.GetInt("offset"); err == nil && n < 0 {
			return fmt.Errorf("--offset must be 0 or more, not %d", n)
		}
	}
	if fl := fs.Lookup("format"); fl != nil && fl.Changed {
		if choices := formatChoices(fl); len(choices) > 0 {
			v := strings.ToLower(strings.TrimSpace(fl.Value.String()))
			ok := false
			for _, c := range choices {
				if v == c {
					ok = true
					break
				}
			}
			if !ok {
				return fmt.Errorf("--format %q is not one this command writes; use %s", fl.Value.String(), strings.Join(choices, ", "))
			}
		}
	}
	return nil
}

var (
	formatChoiceSplit = regexp.MustCompile(`\s*(?:\||,|\bor\b)\s*`)
	formatChoiceWord  = regexp.MustCompile(`^[a-z][a-z0-9_-]*$`)
)

// formatChoices reads the values a --format flag's help lists after "Output
// format:". A flag whose help does not list them is not checked.
func formatChoices(fl *pflag.Flag) []string {
	usage := fl.Usage
	i := strings.Index(usage, "Output format:")
	if i < 0 {
		return nil
	}
	list := usage[i+len("Output format:"):]
	if j := strings.IndexAny(list, "(\n"); j >= 0 {
		list = list[:j]
	}
	var out []string
	for _, part := range formatChoiceSplit.Split(list, -1) {
		fields := strings.Fields(part)
		if len(fields) == 0 {
			continue
		}
		if w := strings.ToLower(fields[0]); formatChoiceWord.MatchString(w) {
			out = append(out, w)
		}
	}
	return out
}
