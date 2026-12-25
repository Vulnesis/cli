package cmd

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/vulnesis/cli/pkg/vdb"
)

func TestSnapshotLine(t *testing.T) {
	const link = "https://www.vulnes.is/resolve/scanner-results/abc"
	for _, tc := range []struct {
		what string
		in   vdb.CliIngestionSnapshot
		want string
	}{
		{"Snapshot", vdb.CliIngestionSnapshot{Uuid: "abc", URL: link}, "Snapshot: " + link},
		{"Snapshot", vdb.CliIngestionSnapshot{Uuid: "abc"}, "Snapshot saved: abc"},
		{"License snapshot", vdb.CliIngestionSnapshot{Uuid: "abc"}, "License snapshot saved: abc"},
	} {
		if got := snapshotLine(tc.what, &tc.in); got != tc.want {
			t.Errorf("got %q, want %q", got, tc.want)
		}
	}
}

// The gate result and exit code of a scan are recorded by the uuid returned here, so a
// saved scan must return it, with or without a link.
func TestSARIFSavedWithoutALink(t *testing.T) {
	for _, tc := range []struct {
		name, snapshot, base, uuid string
		saved                      bool
	}{
		{"with a link", `{"uuid":"abc","url":"https://x.example/abc"}`, "", "abc", true},
		{"without a link", `{"uuid":"abc","url":""}`, "", "abc", true},
		{"without a link, added to the scan's own", `{"uuid":"sca","url":""}`, "sca", "sca", true},
		{"not saved", `null`, "", "", false},
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			fmt.Fprintf(w, `{"data":{"ingestionSnapshot":%s}}`, tc.snapshot)
		}))
		c := vdb.NewClient("org", "key")
		c.BaseURL, c.APIVersion = srv.URL, "/v2"
		_, uuid, _, ok := submitSARIFKind(c, vdb.CliEnv{}, sarifKinds[0], kindBucket{}, nil, "", 0, tc.base, nil, io.Discard)
		srv.Close()
		if uuid != tc.uuid || ok != tc.saved {
			t.Errorf("%s: %q, saved %v", tc.name, uuid, ok)
		}
	}
}
