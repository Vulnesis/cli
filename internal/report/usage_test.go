package report

import (
	"slices"
	"testing"
	"time"

	"github.com/vulnesis/cli/internal/defences"
	"github.com/vulnesis/cli/internal/scan"
)

func usagePackage(direct bool, usages ...string) *Package {
	p := &Package{Name: "x", Version: "1.0.0", Direct: direct}
	for i, u := range usages {
		ev := scan.EnrichedVuln{CodeUsage: u}
		ev.CveID = "CVE-2026-000" + string(rune('1'+i))
		p.Advisories = append(p.Advisories, newAdvisory(ev))
	}
	finish(p, defences.ControlSet{}, time.Now())
	return p
}

func labels(signals []Signal) []string {
	var out []string
	for _, s := range signals {
		out = append(out, s.Label)
	}
	return out
}

func TestUsageInTheList(t *testing.T) {
	for _, c := range []struct {
		name   string
		direct bool
		usages []string
		want   []string
	}{
		{"only the strongest word", true, []string{scan.UsageImported, scan.UsageFunction}, []string{"function used"}},
		{"imported", false, []string{scan.UsageImported}, []string{"imported"}},
		{"declared and never imported", true, []string{scan.UsageNone}, []string{"no import seen"}},
		{"a dependency of a dependency is normally not imported", false, []string{scan.UsageNone}, nil},
		{"not checked", true, []string{""}, nil},
	} {
		p := usagePackage(c.direct, c.usages...)
		if got := labels(p.Signals); !slices.Equal(got, c.want) {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}

// A use of the package is not proof that the vulnerable code is reached, so it must not move a finding.
func TestUsageChangesNoUrgency(t *testing.T) {
	plain := usagePackage(true, "")
	for _, u := range []string{scan.UsageFunction, scan.UsageImported, scan.UsageNone} {
		p := usagePackage(true, u)
		if p.Group != plain.Group || p.Severity != plain.Severity || p.threat != plain.threat {
			t.Errorf("%s: group %s, severity %s", u, p.Group, p.Severity)
		}
		for _, s := range p.Signals {
			if s.Strong {
				t.Errorf("%s is a strong signal", s.Label)
			}
		}
		if p.Advisories[0].Reach != "" {
			t.Errorf("%s set a reachability verdict", u)
		}
	}
}
