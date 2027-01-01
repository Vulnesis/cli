package bom

import (
	"os"
	"slices"
	"strings"
	"time"

	cyclonedx "github.com/Vulnetix/vdb-cyclonedx"
)

// RoleExisting marks a program whose file was on the host before the host's first
// list, and that only a later list names: this version of the sensor reads its
// folder and the one before did not, or it was started for the first time. The
// platform lists it and raises nothing.
const RoleExisting = "existing"

// elsewhere are folders that other disks are attached under. A file there can be
// older than the first list and still be new to this host.
var elsewhere = []string{"/media/", "/mnt/", "/run/"}

// OnDiskBefore reports that the file was on the host at that time. It goes by the
// file's change time, which nobody but root can set back: copying, unpacking and
// moving a file all renew it. A file that cannot be read was not there.
func OnDiskBefore(root, file string, at time.Time) bool {
	if file == "" || at.IsZero() || slices.ContainsFunc(elsewhere, func(d string) bool { return strings.HasPrefix(file, d) }) {
		return false
	}
	info, err := os.Stat(under(root, file))
	if err != nil || !info.Mode().IsRegular() {
		return false
	}
	_, _, changed := fileIdentity(info)

	return changed != 0 && time.Unix(0, changed).Before(at)
}

// MarkExisting gives the role to the programs of the list that is says it of, by
// their key and their file. Packages, and parts of programs, are never asked for.
func (r *Result) MarkExisting(is func(key, file string) bool) {
	for i := range r.Inventory.Packages {
		p := &r.Inventory.Packages[i]
		if p.SourceType != "program" || p.Properties[cyclonedx.PropHostRole] != "" || len(p.Evidence) == 0 || p.Evidence[0].Method != "program-file" {
			continue
		}
		if is(cyclonedx.SoftwareKey(p.Purl, p.Name, p.InstalledPath), p.Evidence[0].Locator) {
			setProp(p, cyclonedx.PropHostRole, RoleExisting)
		}
	}
}
