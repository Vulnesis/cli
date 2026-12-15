package report

import (
	"encoding/json"
	"strings"
	"testing"
)

// TestRenderRunJSONCarriesCodeFindings: --view json and -o json-report on a
// rule-engine scanner printed an empty package list. The code findings are in
// the report now, and a secret's message, which can quote the value, is not.
func TestRenderRunJSONCarriesCodeFindings(t *testing.T) {
	code := &CodeReport{Label: "SAST", Findings: []CodeFinding{
		{RuleID: "VNX-1", Kind: "sast", Severity: "high", Path: "a.go", Line: 3, Message: "bad call"},
		{RuleID: "VNX-SEC-1", Kind: "secrets", Severity: "high", Path: "b.env", Line: 1, Message: "token AKIAEXAMPLE", Snippet: "AKIAEXAMPLE"},
	}}
	data, err := RenderRunJSON(Report{}, code)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "AKIAEXAMPLE") {
		t.Fatalf("a secret's message or snippet must never be printed:\n%s", data)
	}
	var out struct {
		Counts   struct{ Code *int } `json:"counts"`
		Packages []any               `json:"packages"`
		Code     []struct {
			RuleID  string `json:"ruleId"`
			Message string `json:"message"`
		} `json:"code"`
	}
	if err := json.Unmarshal(data, &out); err != nil {
		t.Fatal(err)
	}
	if out.Counts.Code == nil || *out.Counts.Code != 2 || len(out.Code) != 2 {
		t.Fatalf("want two code findings counted and listed:\n%s", data)
	}
	if out.Code[0].Message != "bad call" || out.Code[1].Message != "" {
		t.Fatalf("a sast message is kept, a secret's is not: %+v", out.Code)
	}
	if out.Packages == nil {
		t.Fatal("packages should be an empty list, not null")
	}
	plain, _ := RenderJSON(Report{})
	if strings.Contains(string(plain), "\"code\"") {
		t.Fatalf("a run without the rule engine has no code section:\n%s", plain)
	}
}
