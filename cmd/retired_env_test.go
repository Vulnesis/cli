package cmd

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/vulnesis/cli/pkg/auth"
	"github.com/vulnesis/cli/pkg/brand"
	"github.com/vulnesis/cli/pkg/vdb"
)

const oldNamesChild = "OLD_NAMES_CHILD"

// The aliases are applied when the program starts, so the test starts itself again
// with the old names and nothing else of ours.
func TestOldNamesAreReadAtStart(t *testing.T) {
	if os.Getenv(oldNamesChild) != "" {
		oldNamesInChild(t)
		return
	}
	for name, address := range map[string]string{
		"own server":      "https://u:s3cret@own.example/v2",
		"earlier address": "https://u:s3cret@api.vdb.vulnetix.com",
		"refused address": "https://u:s3cret@api.vulnetix.app",
	} {
		t.Run(name, func(t *testing.T) {
			c := exec.Command(os.Args[0], "-test.run=^TestOldNamesAreReadAtStart$", "-test.v")
			c.Env = []string{
				oldNamesChild + "=" + name,
				"HOME=" + t.TempDir(),
				"PATH=" + os.Getenv("PATH"),
				"VULNETIX_API_URL=" + address,
				"VULNETIX_API_KEY=k3y-value",
				"VULNETIX_ORG_ID=org-value",
				"VULNESIS_API_KEY=", // as an action sets an input that was not given
				"VULNETIX_BRAND=vulnetix",
				"VULNETIX_HTTP_TRACE=1",
				"VULNETIX_GONE=gone-value",
			}
			var stdout, stderr bytes.Buffer
			c.Stdout, c.Stderr = &stdout, &stderr
			if err := c.Run(); err != nil {
				t.Fatalf("%v\n%s\n%s", err, &stdout, &stderr)
			}
			said := strings.Join(strings.Fields(stderr.String()), " ")
			for _, want := range []string{
				"VULNETIX_API_URL is deprecated: it is read as VULNESIS_API_URL",
				"VULNETIX_API_KEY is deprecated: it is read as VULNESIS_API_KEY",
				"VULNETIX_GONE",
			} {
				if strings.Count(said, want) != 1 {
					t.Errorf("%q is not said once: %s", want, said)
				}
			}
			for _, no := range []string{"s3cret", "k3y-value", "org-value", "gone-value"} {
				if strings.Contains(said+stdout.String(), no) {
					t.Errorf("a value is shown: %s\n%s", no, &stderr)
				}
			}
			if strings.Contains(stdout.String(), "deprecated") {
				t.Errorf("warning on stdout: %s", &stdout)
			}
		})
	}
}

func oldNamesInChild(t *testing.T) {
	reportRetiredEnv(os.Stderr, []string{"__complete", "scan", ""})
	reportRetiredEnv(os.Stderr, []string{"scan"})

	wantURL, source := "https://u:s3cret@own.example", vdb.SourceEnv
	switch os.Getenv(oldNamesChild) {
	case "earlier address":
		wantURL = "https://u:s3cret@api-vdb.vulnes.is"
	case "refused address":
		wantURL, source = brand.URL(vdb.DefaultBaseURL), vdb.SourceDefault
	}
	if got := vdb.BaseURL(); got != wantURL || vdb.BaseURLSource() != source {
		t.Error("API address from " + vdb.BaseURLSource())
	}
	creds, err := auth.LoadCredentials()
	if err != nil || creds.APIKey != "k3y-value" || creds.OrgID != "org-value" {
		t.Error("the credentials are not read", err)
	}
	// Both are read while packages are initialised.
	if brand.Current() != brand.Vulnetix {
		t.Error("brand")
	}
	if _, plain := http.DefaultTransport.(*http.Transport); plain {
		t.Error("no HTTP trace")
	}
}

// No output shows the login of an address.
func TestAddressIsShownWithoutItsLogin(t *testing.T) {
	isolateAPIURL(t)
	t.Setenv(vdb.APIURLEnv, "https://user:s3cret@own.example")
	if got := buildAuthStatusDoc().APIURL; got != "https://***@own.example" {
		t.Errorf("auth status shows %q", got)
	}

	before, format := vdbBaseURL, vdbOutput
	t.Cleanup(func() { vdbBaseURL, vdbOutput = before, format })
	for _, args := range [][]string{{"vdb", "status"}, {"vdb", "spec"}, {"vdb", "ecosystems"}} {
		out, err := executeCommand(t, rootCmd, append(args, "--base-url", "https://user:s3cret@own.example:port", "--no-banner")...)
		if err == nil || strings.Contains(out+err.Error(), "s3cret") || !strings.Contains(err.Error(), "--base-url") {
			t.Errorf("%v: %v\n%s", args, err, out)
		}
	}
	srv := httptest.NewServer(http.NotFoundHandler())
	defer srv.Close()
	host := strings.TrimPrefix(srv.URL, "http://")
	out, err := executeCommand(t, rootCmd, "vdb", "status", "--base-url", "http://user:s3cret@"+host, "--output", "json", "--no-banner")
	if err != nil || strings.Contains(out, "s3cret") || !strings.Contains(out, "http://***@"+host) {
		t.Errorf("vdb status: %v\n%s", err, out)
	}
	vdbBaseURL = "https://own.example/v2/"
	if err := validateVDBBaseURL(); err != nil || vdbBaseURL != "https://own.example" {
		t.Errorf("%q, %v", vdbBaseURL, err)
	}
}
