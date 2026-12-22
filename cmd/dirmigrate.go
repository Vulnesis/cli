package cmd

import (
	"os"

	"github.com/vulnesis/cli/internal/dirmigrate"
	"github.com/vulnesis/cli/internal/notice"
)

// migrateStateDirs moves ~/.vulnetix, the user cache's vulnetix directory and
// the working project's .vulnetix to their Vulnesis names, once per host
// (internal/dirmigrate). Nothing reads the old names after this, so it runs
// before any command.
func migrateStateDirs() {
	wd, _ := os.Getwd()
	notes, err := dirmigrate.Run(dirmigrate.Options{
		Version:  version,
		Projects: dirmigrate.ProjectRoots(wd),
	})
	for _, n := range notes {
		notice.Notef(os.Stderr, "%s", n)
	}
	if err != nil {
		notice.Warnf(os.Stderr, "state directory migration incomplete, it will retry on the next run: %v", err)
	}
}
