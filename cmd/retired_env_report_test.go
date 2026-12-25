package cmd

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/vulnesis/cli/internal/agent"
	"github.com/vulnesis/cli/pkg/vdb"
)

// oldEnv sets the old and new names, and returns the exit code of the run, or -1.
func oldEnv(t *testing.T, stop bool, config string, env map[string]string) *int {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	for _, n := range []string{"API_URL", "WEB_URL", "NO_TOKEN_CACHE", "CREDENTIALS_DIR"} {
		t.Setenv("VULNETIX_"+n, env["VULNETIX_"+n])
		t.Setenv("VULNESIS_"+n, env["VULNESIS_"+n])
	}
	if config != "" {
		if err := os.MkdirAll(filepath.Join(home, ".vulnesis"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(home, ".vulnesis", "config.json"), []byte(config), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	code := -1
	wasStop, wasExit := stopOnOldAddress, exitForOldAddress
	stopOnOldAddress, exitForOldAddress, oldAddressWarned = stop, func(c int) { code = c }, sync.Map{}
	t.Cleanup(func() { stopOnOldAddress, exitForOldAddress = wasStop, wasExit })
	return &code
}

func TestReportRetiredEnv(t *testing.T) {
	rootCmd.InitDefaultCompletionCmd("completion", "bash") // Execute adds it
	scan := []string{"scan", "--path", "."}
	address := map[string]string{"VULNETIX_API_URL": "https://u:s3cret@own.example"}
	for name, c := range map[string]struct {
		env     map[string]string
		args    []string
		flag    string
		config  string
		address bool
		says    string
	}{
		"nothing old":             {args: scan},
		"API address":             {env: address, args: scan, address: true, says: "VULNESIS_API_URL"},
		"both names":              {env: map[string]string{"VULNETIX_API_URL": "https://a.example", "VULNESIS_API_URL": "https://b.example"}, args: scan, says: "VULNETIX_API_URL is an old name and is not read. Unset it"},
		"--api-url":               {env: address, args: scan, flag: "https://b.example", says: "VULNESIS_API_URL"},
		"api_url in config":       {env: address, args: scan, config: `{"api_url":"https://b.example"}`, says: "VULNESIS_API_URL"},
		"api_url, no address":     {env: address, args: scan, config: `{"api_url":"b.example"}`, address: true, says: "VULNESIS_API_URL"},
		"no arguments":            {env: address, address: true, says: "VULNESIS_API_URL"},
		"version":                 {env: address, args: []string{"version"}, says: "VULNESIS_API_URL"},
		"completion":              {env: address, args: []string{"completion", "bash"}},
		"completion request":      {env: address, args: []string{"__complete", "scan", ""}},
		"logout":                  {env: address, args: []string{"auth", "logout"}, says: "VULNESIS_API_URL"},
		"config validate":         {env: address, args: []string{"config", "validate"}, says: "VULNESIS_API_URL"},
		"web address, scan":       {env: map[string]string{"VULNETIX_WEB_URL": "https://a.example"}, args: scan, says: "VULNETIX_WEB_URL is an old name"},
		"token cache":             {env: map[string]string{"VULNETIX_NO_TOKEN_CACHE": "1"}, args: scan, says: "VULNESIS_NO_TOKEN_CACHE"},
		"credentials folder":      {env: map[string]string{"VULNETIX_CREDENTIALS_DIR": "/s3cret"}, args: scan, says: "VULNESIS_CREDENTIALS_DIR"},
		"token cache, both names": {env: map[string]string{"VULNETIX_NO_TOKEN_CACHE": "1", "VULNESIS_NO_TOKEN_CACHE": "1"}, args: scan, says: "VULNETIX_NO_TOKEN_CACHE is an old name and is not read. Unset it"},
		"completion, token cache": {env: map[string]string{"VULNETIX_NO_TOKEN_CACHE": "1"}, args: []string{"completion", "bash"}},
	} {
		for _, stop := range []bool{true, false} {
			t.Run(name, func(t *testing.T) {
				code := oldEnv(t, stop, c.config, c.env)
				before := apiURL
				apiURL = c.flag
				t.Cleanup(func() { apiURL = before })

				var out bytes.Buffer
				reportRetiredEnv(&out, c.args)
				want := -1
				if stop && c.address {
					want = ExitUsage
				}
				if *code != want {
					t.Errorf("stop=%v: exit %d, want %d", stop, *code, want)
				}
				said := strings.Join(strings.Fields(out.String()), " ")
				if (c.says == "") != (said == "") || !strings.Contains(said, c.says) || strings.Contains(said, "s3cret") {
					t.Errorf("stop=%v: says %q, want %q", stop, said, c.says)
				}
				// Once per run.
				out.Reset()
				if !stop && c.address {
					if reportRetiredEnv(&out, c.args); out.Len() != 0 {
						t.Errorf("said twice: %s", &out)
					}
				}
			})
		}
	}
}

// Only a request to the console reads the console's address.
func TestOldWebAddress(t *testing.T) {
	code := oldEnv(t, true, "", map[string]string{"VULNETIX_WEB_URL": "https://a.example"})
	if webBaseURL(); *code != -1 {
		t.Error("a link stopped the command")
	}
	if deviceAPIBase(); *code != ExitUsage {
		t.Error("sign-in went on")
	}
	*code = -1
	if siteBase(); *code != ExitUsage {
		t.Error("the site client went on")
	}
	t.Setenv("VULNESIS_WEB_URL", "https://b.example")
	*code = -1
	if siteBase(); *code != -1 {
		t.Error("stopped with the new name set")
	}
}

func TestHookSaysThatItDidNotCheck(t *testing.T) {
	env := map[string]string{"VULNETIX_API_URL": "https://u:s3cret@own.example"}
	oldEnv(t, true, "", env)
	resp, ok := oldAddressAnswer("PreToolUse")
	var out bytes.Buffer
	if err := resp.Encode(&out); err != nil || !ok {
		t.Fatal(ok, err)
	}
	if s := out.String(); !strings.Contains(s, "did not check") || !strings.Contains(s, "VULNESIS_API_URL") ||
		strings.Contains(s, "s3cret") || strings.Contains(s, "permissionDecision") {
		t.Errorf("answer %s", s)
	}
	oldEnv(t, false, "", env)
	if _, ok := oldAddressAnswer(agent.Event("PreToolUse")); ok {
		t.Error("no check although the run goes on")
	}
}

// --base-url is a choice of the API, except in the commands where it means something else.
func TestBaseURLIsAChoice(t *testing.T) {
	oldEnv(t, false, "", map[string]string{"VULNETIX_API_URL": "https://a.example"})
	for name, c := range map[string]struct {
		args []string
		old  bool
	}{
		"vdb":         {[]string{"vdb", "status"}, false},
		"upload":      {[]string{"upload"}, false},
		"auth verify": {[]string{"auth", "verify"}, false},
		"config":      {[]string{"config", "get", "package-firewall"}, false},
		"tea release": {[]string{"tea", "release"}, true},
	} {
		t.Run(name, func(t *testing.T) {
			cmd, _, err := rootCmd.Find(c.args)
			if err != nil || cmd.Flag("base-url") == nil {
				t.Fatalf("%s has no --base-url: %v", cmd.CommandPath(), err)
			}
			if !oldAPIAddress(c.args) {
				t.Error("not reported without the flag")
			}
			f := cmd.Flag("base-url")
			before := f.Value.String()
			t.Cleanup(func() { _ = f.Value.Set(before) })
			if err := f.Value.Set("https://b.example"); err != nil {
				t.Fatal(err)
			}
			if got := oldAPIAddress(c.args); got != c.old {
				t.Errorf("with the flag: %v", got)
			}
		})
	}
}

func TestHookAnswerHoldsTheWarning(t *testing.T) {
	silent := agent.Response{Event: agent.EventPreToolUse}
	block := agent.Response{Event: agent.EventPreToolUse, Decision: agent.Block, Message: "Do not install it."}
	start := agent.Response{Event: agent.EventSessionStart}

	oldEnv(t, false, "", map[string]string{"VULNETIX_API_URL": "https://u:s3cret@own.example"})
	if got := withOldAddress(silent, false); got != silent {
		t.Errorf("a hook with nothing to do says %+v", got)
	}
	for _, got := range []agent.Response{withOldAddress(silent, true), withOldAddress(start, false)} {
		if got.Decision != agent.Inform || !strings.Contains(got.Message, "VULNESIS_API_URL") || strings.Contains(got.Message, "s3cret") {
			t.Errorf("answer %+v", got)
		}
	}
	if got := withOldAddress(block, true); got.Decision != agent.Block || !strings.HasPrefix(got.Message, block.Message) ||
		!strings.Contains(got.Message, "VULNESIS_API_URL") {
		t.Errorf("answer %+v", got)
	}

	oldEnv(t, false, "", nil)
	if got := withOldAddress(block, true); got != block {
		t.Errorf("without an old name: %+v", got)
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

// The one old name that changes where data goes says which host gets it instead.
func TestOldAPIAddressNoticeNamesTheHost(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv("VULNESIS_API_URL", "")
	t.Setenv("VULNETIX_API_URL", "https://own.example")
	oldAddressWarned.Delete("API_URL")
	t.Cleanup(func() { oldAddressWarned.Delete("API_URL") })
	var out strings.Builder
	reportOldAddress(&out, "API_URL")
	for _, want := range []string{"VULNETIX_API_URL", "is not read", "VULNESIS_API_URL", "api-vdb.vulnes.is"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("want %q in %q", want, out.String())
		}
	}
	if strings.Contains(out.String(), "own.example") {
		t.Errorf("the value is printed: %q", out.String())
	}
}
