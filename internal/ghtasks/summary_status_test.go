package ghtasks

import (
	"bytes"
	"strings"
	"testing"

	"github.com/Vulnesis/vdb-sca-match/ghaudit"
)

// With no GitHub API data the settings and org rules cannot run. The table
// said "No GitHub misconfigurations found." over that; it must say the rules
// were not evaluated instead.
func TestNoFactsIsNotClean(t *testing.T) {
	for _, task := range []ghaudit.Task{ghaudit.TaskSettings, ghaudit.TaskOrg} {
		rep := ghaudit.Evaluate(&ghaudit.Input{Repository: "acme/demo", Tasks: []ghaudit.Task{task}})
		s := Summarise(rep, 0)
		if s.Status != StatusNotEvaluated {
			t.Errorf("%s: status %q, want %q (rules %d, unknown %d)", task, s.Status, StatusNotEvaluated, s.Rules, len(s.Unknown))
		}
		var b bytes.Buffer
		WriteTable(&b, rep, s, nil)
		if strings.Contains(b.String(), "No GitHub misconfigurations found") || !strings.Contains(b.String(), "NOT EVALUATED") {
			t.Errorf("%s table:\n%s", task, b.String())
		}
	}
}

func TestStatusIncompleteAndClean(t *testing.T) {
	rep := &ghaudit.Report{Rules: make([]*ghaudit.Rule, 3), Coverage: []ghaudit.Coverage{{RuleID: "A", State: "unknown"}, {RuleID: "B", State: "evaluated"}}}
	if s := Summarise(rep, 1); s.Status != StatusIncomplete {
		t.Errorf("status %q, want incomplete", s.Status)
	}
	rep.Coverage = rep.Coverage[1:]
	s := Summarise(rep, 1)
	if s.Status != StatusClean {
		t.Errorf("status %q, want clean", s.Status)
	}
	var b bytes.Buffer
	WriteTable(&b, rep, s, nil)
	if !strings.Contains(b.String(), "No GitHub misconfigurations found") {
		t.Errorf("clean table:\n%s", b.String())
	}
}
