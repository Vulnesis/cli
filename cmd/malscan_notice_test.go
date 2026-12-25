package cmd

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/vulnesis/malscan-engine/iocscan"

	"github.com/vulnesis/cli/internal/ecosystems"
)

// The upload's answer can say why a file was not analysed, and the user reads it.
func TestMalscanUploadPrintsTheNotice(t *testing.T) {
	for _, notice := range []string{"Analysis is paused. The file was not analysed.", ""} {
		asked := 0
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			if r.URL.Path == "/v2/cli.malscan" {
				asked++
			}
			_, _ = io.WriteString(w, `{"meta":{"tier":"pro"},"data":{"notice":"`+notice+`"}}`)
		}))
		t.Setenv("HOME", t.TempDir())
		t.Setenv("XDG_CACHE_HOME", t.TempDir())
		t.Setenv("VULNESIS_API_URL", srv.URL)
		t.Setenv("VULNESIS_API_TOKEN", "test")

		var out bytes.Buffer
		uploadMalscanTo(&malscanResult{Targets: []ecosystems.Target{{Ecosystem: "npm"}}, Host: iocscan.HostInfo{}}, nil, &out)
		srv.Close()

		if asked != 1 || strings.Contains(out.String(), "Analysis is paused") != (notice != "") {
			t.Errorf("notice %q: %d uploads, printed %q", notice, asked, out.String())
		}
	}
}
