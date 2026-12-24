package cmd

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/vulnesis/cli/internal/cdx"
	"github.com/vulnesis/cli/internal/vex"
)

// A not_affected statement often gives only a justification. `vex apply --out` must keep
// that reason and still write a document that passes the CycloneDX schema.
func TestVEXApplyKeepsTheJustification(t *testing.T) {
	for _, tc := range []struct{ name, justification, wantField, wantDetail string }{
		{"OpenVEX", "component_not_present", "", "Justification: component_not_present."},
		{"CycloneDX", "code_not_reachable", "code_not_reachable", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			write := func(name, body string) string {
				p := filepath.Join(dir, name)
				if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
					t.Fatal(err)
				}
				return p
			}
			bomPath := write("bom.cdx.json", `{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,
			  "components":[{"type":"library","bom-ref":"a","name":"lodash","version":"4.17.20","purl":"pkg:npm/lodash@4.17.20"}],
			  "vulnerabilities":[{"id":"CVE-2020-8203","affects":[{"ref":"a"}]}]}`)
			vexPath := write("v.openvex.json", `{"@context":"https://openvex.dev/ns/v0.2.0","@id":"x","author":"a","version":1,
			  "timestamp":"2026-01-01T00:00:00Z","statements":[{"vulnerability":{"name":"CVE-2020-8203"},"status":"not_affected",
			  "justification":"`+tc.justification+`","products":[{"@id":"pkg:npm/lodash@4.17.20"}]}]}`)
			out := filepath.Join(dir, "out.cdx.json")

			for name, value := range map[string]string{"bom": bomPath, "out": out, "vex": vexPath} {
				if err := vexApplyCmd.Flags().Set(name, value); err != nil {
					t.Fatal(err)
				}
			}
			t.Cleanup(func() { resetVEXApplyFlags(t) })
			if err := runVEXApply(vexApplyCmd, nil); err != nil {
				t.Fatal(err)
			}

			imported, err := runBOMImport(BOMImportOptions{Path: out})
			if err != nil {
				t.Fatal(err)
			}
			bom := imported.Document.BOM
			a := bom.Vulnerabilities[0].Analysis
			if a == nil || a.State != "not_affected" || a.Justification != tc.wantField || a.Detail != tc.wantDetail {
				t.Fatalf("analysis = %+v, want field %q and detail %q", a, tc.wantField, tc.wantDetail)
			}
			if _, err := cdx.MarshalValidated(bom); err != nil {
				t.Errorf("the written document fails its schema: %v", err)
			}
		})
	}
}

// `bom enrich --vex` writes the same analysis, also when the input itself carries a value
// the schema does not know.
func TestBOMEnrichKeepsTheJustification(t *testing.T) {
	for justification, want := range map[string]string{
		"component_not_present": "Justification: component_not_present.",
		"update":                "Justification: update.", // not a response the author gave
	} {
		t.Run(justification, func(t *testing.T) {
			dir := t.TempDir()
			in, statements, out := filepath.Join(dir, "in.cdx.json"), filepath.Join(dir, "v.openvex.json"), filepath.Join(dir, "out.cdx.json")
			for path, body := range map[string]string{
				in: `{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,
				  "components":[{"type":"library","bom-ref":"a","name":"lodash","version":"4.17.20","purl":"pkg:npm/lodash@4.17.20"}],
				  "vulnerabilities":[{"id":"CVE-2020-8203","affects":[{"ref":"a"}]},
				    {"id":"CVE-2021-23337","affects":[{"ref":"a"}],"analysis":{"state":"false_positive","justification":"component_not_present"}}]}`,
				statements: `{"@context":"https://openvex.dev/ns/v0.2.0","@id":"x","author":"a","version":1,
				  "timestamp":"2026-01-01T00:00:00Z","statements":[{"vulnerability":{"name":"CVE-2020-8203"},"status":"not_affected",
				  "justification":"` + justification + `","impact_statement":"Only in the tests.","products":[{"@id":"pkg:npm/lodash@4.17.20"}]}]}`,
			} {
				if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := runBOMEnrichPass(nil, BOMEnrichOptions{InputPath: in, OutPath: out, VEXPaths: []string{statements}, NoLicenses: true, NoVulns: true}); err != nil {
				t.Fatal(err)
			}
			imported, err := runBOMImport(BOMImportOptions{Path: out})
			if err != nil {
				t.Fatal(err)
			}
			bom := imported.Document.BOM
			if a := bom.Vulnerabilities[0].Analysis; a.Justification != "" || len(a.Response) != 0 || a.Detail != "Only in the tests. "+want {
				t.Errorf("analysis = %+v, want the detail to end in %q", a, want)
			}
			if a := bom.Vulnerabilities[1].Analysis; a.Justification != "" || a.Detail != "Justification: component_not_present." {
				t.Errorf("the input's own analysis = %+v, want its justification in the detail", a)
			}
			if _, err := cdx.MarshalValidated(bom); err != nil {
				t.Errorf("the written document fails its schema: %v", err)
			}
		})
	}
}

func resetVEXApplyFlags(t *testing.T) {
	t.Helper()
	for _, name := range []string{"bom", "out"} {
		if err := vexApplyCmd.Flags().Set(name, ""); err != nil {
			t.Error(err)
		}
	}
	if v, ok := vexApplyCmd.Flags().Lookup("vex").Value.(interface{ Replace([]string) error }); ok {
		if err := v.Replace(nil); err != nil {
			t.Error(err)
		}
	}
}

// The list shows why a statement holds, whichever of the two fields says so.
func TestVEXReasonLabel(t *testing.T) {
	for want, s := range map[string]vex.Statement{
		"component_not_present": {Justification: "component_not_present", ImpactStatement: "Only in the tests."},
		"Only in the tests.":    {ImpactStatement: "Only in\n the tests."},
		"":                      {},
	} {
		if got := vexReasonLabel(s); got != want {
			t.Errorf("reason = %q, want %q", got, want)
		}
	}
}
