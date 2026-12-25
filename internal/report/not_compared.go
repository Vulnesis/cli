package report

import (
	"fmt"
	"strings"
)

// NotCompared is a package that was compared with no advisory, and why.
type NotCompared struct {
	Purl   string `json:"purl"`
	Reason string `json:"reason"`
}

// NotComparedText counts the packages and says why, most useful reason first:
// "3 packages (2 without a known distribution, 1 lookup failed)".
func NotComparedText(n []NotCompared) string {
	count := map[string]int{}
	for _, p := range n {
		switch p.Reason {
		case "unknown_distribution", "unknown_version", "lookup_failed":
			count[p.Reason]++
		default: // a reason this version does not know
			count[""]++
		}
	}
	var why []string
	for _, r := range []struct{ reason, text string }{
		{"unknown_distribution", "without a known distribution"},
		{"unknown_version", "without a usable version"},
		{"lookup_failed", "lookup failed, run the scan again"},
		{"", "for another reason"},
	} {
		if c := count[r.reason]; c > 0 {
			why = append(why, fmt.Sprintf("%d %s", c, r.text))
		}
	}
	return plural(len(n), "package") + " (" + strings.Join(why, ", ") + ")"
}
