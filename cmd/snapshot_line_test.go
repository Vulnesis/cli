package cmd

import (
	"testing"

	"github.com/vulnesis/cli/pkg/vdb"
)

func TestSnapshotLine(t *testing.T) {
	const link = "https://www.vulnes.is/resolve/scanner-results/abc"
	for _, tc := range []struct {
		in   vdb.CliIngestionSnapshot
		want string
	}{
		{vdb.CliIngestionSnapshot{Uuid: "abc", URL: link}, "Snapshot: " + link},
		{vdb.CliIngestionSnapshot{Uuid: "abc"}, "Snapshot saved: abc"},
	} {
		if got := snapshotLine(&tc.in); got != tc.want {
			t.Errorf("got %q, want %q", got, tc.want)
		}
	}
}
