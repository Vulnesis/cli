// Package retiredenv reports settings that are given only under their name from before
// v0.2.0. Those names are not read. For most of them that costs a sign-in, which people
// notice; the ones here would change where data goes or what is kept, without a sign.
//
// No message holds the value of a variable: an address can carry a login.
package retiredenv

import (
	"fmt"
	"os"
	"strings"
)

const (
	oldPrefix = "VULNETIX_"
	newPrefix = "VULNESIS_"
)

// Only reports whether a setting (its name without the prefix) is given under the old name
// and not under the new one.
func Only(setting string) bool {
	return strings.TrimSpace(os.Getenv(oldPrefix+setting)) != "" &&
		strings.TrimSpace(os.Getenv(newPrefix+setting)) == ""
}

// Message says what to rename.
func Message(setting string) string {
	return fmt.Sprintf("%s is an old name and is not read. Rename it to %s, or unset it",
		oldPrefix+setting, newPrefix+setting)
}

// Error returns an error that names every one of the settings that Only reports, or nil.
func Error(settings ...string) error {
	if found := Messages(settings...); len(found) > 0 {
		return fmt.Errorf("%s", strings.Join(found, "; "))
	}
	return nil
}

// Messages returns the message of every one of the settings that Only reports.
func Messages(settings ...string) []string {
	var out []string
	for _, s := range settings {
		if Only(s) {
			out = append(out, Message(s))
		}
	}
	return out
}
