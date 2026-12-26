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

// MayPass says whether the package can be compared another time, by this server or a newer one. The
// other reasons lie in the package's own address.
func (n NotCompared) MayPass() bool {
	return n.Reason != "unknown_distribution" && n.Reason != "unknown_version"
}

// NotComparedText counts the packages and says why, most useful reason first:
// "3 packages (2 without a known distribution, 1 lookup failed)".
func NotComparedText(n []NotCompared) string {
	count := map[string]int{}
	for _, p := range n {
		switch p.Reason {
		case "unknown_distribution", "unknown_version", "lookup_failed", "old_server":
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
		{"old_server", "with a distribution that this server is too old to compare"},
		{"", "for another reason"},
	} {
		if c := count[r.reason]; c > 0 {
			why = append(why, fmt.Sprintf("%d %s", c, r.text))
		}
	}
	return plural(len(n), "package") + " (" + strings.Join(why, ", ") + ")"
}
