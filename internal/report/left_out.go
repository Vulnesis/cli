package report

import (
	"fmt"
	"maps"
	"slices"
)

// LeftOutText says how many advisories the lookup left out, and of how many packages:
// "5 advisories of 1 package not compared (it has more than one lookup takes)". It is empty when
// none were. The rest of such a package was compared, so the scan is complete and this is a note.
func LeftOutText(left map[string]int) string {
	total := 0
	for _, n := range left {
		total += n
	}
	if total == 0 {
		return ""
	}
	who := "it has"
	if len(left) > 1 {
		who = "they have"
	}
	return fmt.Sprintf("%d %s of %s not compared (%s more than one lookup takes)",
		total, pluralWord(total, "advisory", "advisories"), plural(len(left), "package"), who)
}

// leftOutNames are the packages of LeftOutText, in a stable order.
func leftOutNames(left map[string]int) []string { return slices.Sorted(maps.Keys(left)) }
