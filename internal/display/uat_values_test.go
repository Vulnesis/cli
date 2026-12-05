package display

import (
	"strings"
	"testing"
)

// A Unix time printed as 1.796467384e+09 in the pretty views.
func TestToStringValWritesNumbersInDecimal(t *testing.T) {
	for in, want := range map[float64]string{1796467384: "1796467384", 4.5: "4.5", 0: "0", 1e6: "1000000"} {
		if got := ToStringVal(in); got != want {
			t.Errorf("ToStringVal(%v) = %q, want %q", in, got, want)
		}
	}
}

// A missing date arrives as the epoch and printed as 1970-01-01T00:00:00Z.
func TestDateValDropsTheUnknownSpellings(t *testing.T) {
	for _, in := range []any{"1970-01-01T00:00:00Z", "1970-01-01", "0001-01-01T00:00:00Z", float64(0), float64(-1), nil, ""} {
		if got := DateVal(in); got != "" {
			t.Errorf("DateVal(%#v) = %q, want none", in, got)
		}
	}
	if got := DateVal("2021-12-10T00:00:00Z"); got != "2021-12-10T00:00:00Z" {
		t.Errorf("a real date changed: %q", got)
	}
	if got := DateVal(float64(1639094400)); got != "2021-12-10T00:00:00Z" {
		t.Errorf("a Unix date: %q", got)
	}
}

// The remediation plan printed "Published: 1970-01-01" and "Age: 20792 days"
// for a record with no published date.
func TestRemediationTimelineWithoutADateHasNoAge(t *testing.T) {
	ctx := &Context{Term: &Terminal{Width: 100}}
	out := RenderRemediationPlan(map[string]any{
		"timeline": map[string]any{"datePublished": "1970-01-01T00:00:00Z", "currentAgeDays": float64(20792), "lifecycleStage": "mature"},
	}, ctx)
	if strings.Contains(out, "1970") || strings.Contains(out, "20792") || !strings.Contains(out, "mature") {
		t.Errorf("rendered:\n%s", out)
	}
}

// scorecard search printed 0.0 for every repository: the API calls the score
// overallScore.
func TestScorecardSearchReadsOverallScore(t *testing.T) {
	ctx := &Context{Term: &Terminal{Width: 100}}
	out := RenderScorecardSearch(map[string]any{"results": []any{
		map[string]any{"repository": "github.com/openssl/openssl", "overallScore": 6.8},
	}}, ctx)
	if !strings.Contains(out, "6.8") {
		t.Errorf("rendered:\n%s", out)
	}
}
