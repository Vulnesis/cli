package cmd

import (
	"strings"
	"testing"

	"github.com/vulnesis/cli/internal/pipeline"
	"github.com/vulnesis/cli/internal/scanopts"
	"github.com/vulnesis/cli/pkg/vdb"
)

func flagLine(flags []vdb.CliControlFlag) string {
	var out []string
	for _, f := range flags {
		out = append(out, f.Flag+" "+f.Value)
	}
	return strings.Join(out, ", ")
}

// Every --fail-on rule must leave a trace in the stored flags. A rule missing here
// cannot be found afterwards on the scans that passed.
func TestEveryFailOnRuleIsRecorded(t *testing.T) {
	want := map[string]string{
		"low": "--severity low", "medium": "--severity medium", "high": "--severity high", "critical": "--severity critical",
		"kev": "--exploits active", "exploit=poc": "--exploits poc", "exploit=active": "--exploits active",
		"exploit=weaponized": "--exploits weaponized",
		"malware":            "--block-malware true",
		"eol":                "--block-eol true, --block-eol-severity critical",
		"unpinned":           "--block-unpinned true",
		"unprotected":        "--fail-on unprotected",
		"lag=":               "--version-lag 3",
		"cooldown=":          "--cooldown 3",
	}
	for _, rule := range scanopts.FailOnRules {
		value := rule
		if strings.HasSuffix(rule, "=") {
			value += "3"
		}
		parsed, err := scanopts.ParseFailOn([]string{value})
		if err != nil {
			t.Fatalf("%s: %v", value, err)
		}
		var opts pipeline.Options
		parsed.ApplyTo(&opts)
		if got := flagLine(gateControlFlags(opts, "critical")); got == "" || got != want[rule] {
			t.Errorf("--fail-on %s is recorded as %q, want %q", value, got, want[rule])
		}
	}
}

func TestGateControlFlagsWithoutGates(t *testing.T) {
	if got := gateControlFlags(pipeline.Options{}, "critical"); len(got) != 0 {
		t.Errorf("flags recorded for a scan without gates: %s", flagLine(got))
	}
}

func TestGateControlFlagsRecordTheEOLSeverityInEffect(t *testing.T) {
	got := flagLine(gateControlFlags(pipeline.Options{BlockEOL: true, BlockMalware: true}, "high"))
	if want := "--block-malware true, --block-eol true, --block-eol-severity high"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}
