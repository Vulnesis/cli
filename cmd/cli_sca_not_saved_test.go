package cmd

import (
	"bytes"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/vulnesis/cli/pkg/vdb"
)

// The server answers a later request in full but cannot store it. The user must
// hear that, and still get the results.
func TestRunSCAJobsSaysWhatWasNotSaved(t *testing.T) {
	for _, conc := range []string{"1", "6"} {
		for _, stored := range []bool{true, false} {
			t.Setenv("VULNESIS_SCA_CONCURRENCY", conc)
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				state := `"persisted":true`
				if n := len(reqPurls(r)); n == 2 && !stored {
					state = `"persisted":false,"persistError":"results could not be stored"`
				}
				fmt.Fprintf(w, `{"meta":{"tier":"pro"},"data":{"cyclonedx":{"components":[],"vulnerabilities":[]},"findings":[{}],"ingestionSnapshot":{"uuid":"snap-1"},%s}}`, state)
			}))
			var snapshot *vdb.CliIngestionSnapshot
			findings := 0
			var out bytes.Buffer
			_, anyOK, _ := runSCAJobs(testSCAClient(srv.URL), []scaJob{
				{purls: []string{"pkg:npm/a@1"}, primary: true, manifestSlot: -1},
				{purls: []string{"pkg:npm/b@1", "pkg:npm/c@1"}, manifestSlot: -1},
				{purls: []string{"pkg:npm/d@1", "pkg:npm/e@1"}, manifestSlot: -1},
			}, func(job scaJob) (vdb.CliEnv, vdb.CliSCARequest, bool) {
				req := vdb.CliSCARequest{Purls: job.purls}
				if snapshot != nil {
					req.IngestionSnapshotUuid = snapshot.Uuid
				}
				return vdb.CliEnv{}, req, false
			}, func(job scaJob, resp *vdb.CliResponse[vdb.CliSCAResponse]) {
				if job.primary {
					snapshot = resp.Data.IngestionSnapshot
				}
				findings += len(resp.Data.Findings)
			}, &out)
			srv.Close()
			if !anyOK || findings != 3 {
				t.Errorf("%s: ok %v, %d findings, want 3", conc, anyOK, findings)
			}
			if said := strings.Contains(out.String(), "could not store the results of 4 package(s)"); said == stored {
				t.Errorf("%s: stored %v, but the output is %q", conc, stored, out.String())
			}
		}
	}
}
