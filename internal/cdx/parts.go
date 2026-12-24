package cdx

import (
	"fmt"
	"strings"
)

// An entry has one analysis for everything it affects. Where its packages get
// different answers it is split into parts, and each part after the first gets a
// bom-ref of its own: the entry's, the mark, and a number.
const partMark = "#vex-"

// UsedRefs is every bom-ref the document's components and vulnerabilities have.
func UsedRefs(bom *BOM) map[string]bool {
	used := map[string]bool{}
	for i := range bom.Components {
		used[bom.Components[i].BOMRef] = true
	}
	for i := range bom.Vulnerabilities {
		used[bom.Vulnerabilities[i].BOMRef] = true
	}
	return used
}

// PartRef is a bom-ref for another part of the entry that has ref, and marks it
// used. An entry without one stays without.
func PartRef(ref string, used map[string]bool) string {
	if ref == "" {
		return ""
	}
	for n := 2; ; n++ {
		part := fmt.Sprintf("%s%s%d", entryRef(ref), partMark, n)
		if !used[part] {
			used[part] = true
			return part
		}
	}
}

// entryRef is the bom-ref of the entry that a part was split from.
func entryRef(ref string) string {
	i := strings.LastIndex(ref, partMark)
	if i <= 0 {
		return ref
	}
	number := ref[i+len(partMark):]
	if number == "" || strings.Trim(number, "0123456789") != "" {
		return ref
	}
	return ref[:i]
}
