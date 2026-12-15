package cmd

import (
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"github.com/vulnetix/cli/v4/internal/analyze"
	"github.com/vulnetix/cli/v4/internal/display"
)

// TestAnalyzeRejectsUnknownOutput is the UAT repro: analyze -o bogus was
// accepted and ran the whole analysis.
func TestAnalyzeRejectsUnknownOutput(t *testing.T) {
	c := &cobra.Command{}
	c.Flags().StringP("output", "o", "pretty", "")
	if err := c.Flags().Set("output", "bogus"); err != nil {
		t.Fatal(err)
	}
	err := runAnalyze(c, []string{t.TempDir()})
	if err == nil || !strings.Contains(err.Error(), "--output must be one of") {
		t.Fatalf("want an --output error, got %v", err)
	}
}

// TestAnalyzeCaveatsPrintedOnce: each collector --no-forge skipped recorded the
// same caveat, and the terminal printed it five times.
func TestAnalyzeCaveatsPrintedOnce(t *testing.T) {
	msg := "GitHub: skipped (--no-forge)."
	r := &analyze.Report{}
	for i := 0; i < 5; i++ {
		r.Diagnostics = append(r.Diagnostics, analyze.Diagnostic{Level: "warning", Message: msg})
	}
	r.Diagnostics = append(r.Diagnostics, analyze.Diagnostic{Level: "note", Message: "other"})
	out := renderAnalyze(display.New(display.ModeText, false), r)
	if n := strings.Count(out, msg); n != 1 {
		t.Errorf("caveat printed %d times:\n%s", n, out)
	}
	if !strings.Contains(out, "other") {
		t.Errorf("distinct caveat lost:\n%s", out)
	}
}
