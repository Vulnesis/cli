package cmd

import (
	"strings"
	"testing"

	"github.com/spf13/pflag"
)

// --limit -5 and --limit 0 silently became the default page; --format xml
// printed JSON.
func TestVDBFlagValidation(t *testing.T) {
	for _, tc := range []struct {
		path string
		args []string
		bad  bool
	}{
		{"vulnetix vdb kev list", []string{"--limit", "-5"}, true},
		{"vulnetix vdb kev list", []string{"--limit", "0"}, false}, // 0 is the default: all
		{"vulnetix vdb kev list", []string{"--format", "xml"}, true},
		{"vulnetix vdb kev list", []string{"--format", "CSV"}, false},
		{"vulnetix vdb search", []string{"--limit", "0"}, true},
		{"vulnetix vdb affected", []string{"--limit", "-5"}, true},
		{"vulnetix vdb search", []string{"--offset", "-1"}, true},
		{"vulnetix vdb nuclei get", []string{"--format", "xml"}, true},
		{"vulnetix vdb snort-rules get", []string{"--format", "xml"}, true},
		{"vulnetix vdb snort-rules get", []string{"--format", "rules"}, false},
		{"vulnetix vdb virtual-patches counts", []string{"--format", "xml"}, true},
		{"vulnetix vdb virtual-patches get", []string{"--format", "awswaf"}, false},
		{"vulnetix vdb countermeasures list", []string{"--limit", "0"}, true},
	} {
		c := findCommand(t, tc.path)
		fs := c.Flags()
		// Reset what an earlier case set.
		resetFlags(fs, "limit", "offset", "format")
		if err := fs.Parse(tc.args); err != nil {
			t.Fatalf("%s %v: %v", tc.path, tc.args, err)
		}
		err := validateVDBFlags(c)
		if (err != nil) != tc.bad {
			t.Errorf("%s %v: err = %v, want bad=%v", tc.path, tc.args, err, tc.bad)
		}
		resetFlags(fs, "limit", "offset", "format")
	}
}

// Every vdb command runs the check: it wraps RunE, so a new command gets it.
func TestEveryVDBCommandValidatesFlags(t *testing.T) {
	c := findCommand(t, "vulnetix vdb kev list")
	_ = c.Flags().Set("limit", "-1")
	defer resetFlags(c.Flags(), "limit")
	err := c.RunE(c, nil)
	if err == nil || !strings.Contains(err.Error(), "--limit") {
		t.Fatalf("kev list --limit -1 ran: %v", err)
	}
}

func resetFlags(fs *pflag.FlagSet, names ...string) {
	for _, n := range names {
		if f := fs.Lookup(n); f != nil {
			_ = f.Value.Set(f.DefValue)
			f.Changed = false
		}
	}
}
