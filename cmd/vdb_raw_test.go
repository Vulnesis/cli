package cmd

import (
	"testing"

	"github.com/vulnesis/cli/pkg/vdb"
)

func TestRawRecordOrigin(t *testing.T) {
	for want, rec := range map[string]vdb.RawRecord{
		"https://api.osv.dev/v1/vulns/CVE-1": {SourceURL: "https://api.osv.dev/v1/vulns/CVE-1"},
		"copy stored by Vulnesis (a/b.json)": {StoredPath: "a/b.json"},
		"":                                   {},
	} {
		if got := rawRecordOrigin(&rec); got != want {
			t.Errorf("rawRecordOrigin(%+v) = %q, want %q", rec, got, want)
		}
	}
}
