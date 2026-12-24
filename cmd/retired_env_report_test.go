package cmd

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestReportRetiredEnv(t *testing.T) {
	scan := []string{"scan", "--path", "."}
	for name, c := range map[string]struct {
		env    map[string]string
		args   []string
		flag   string
		config string
		stop   bool
		says   string
	}{
		"nothing old":        {args: scan},
		"API address":        {env: map[string]string{"VULNETIX_API_URL": "https://u:s3cret@own.example"}, args: scan, stop: true, says: "VULNESIS_API_URL"},
		"sign-in address":    {env: map[string]string{"VULNETIX_WEB_URL": "https://u:s3cret@own.example"}, args: []string{"auth", "login"}, stop: true, says: "VULNESIS_WEB_URL"},
		"both names":         {env: map[string]string{"VULNETIX_API_URL": "https://a.example", "VULNESIS_API_URL": "https://b.example"}, args: scan},
		"--api-url":          {env: map[string]string{"VULNETIX_API_URL": "https://a.example"}, args: scan, flag: "https://b.example"},
		"api_url in config":  {env: map[string]string{"VULNETIX_API_URL": "https://a.example"}, args: scan, config: `{"api_url":"https://b.example"}`},
		"version still runs": {env: map[string]string{"VULNETIX_API_URL": "https://a.example"}, args: []string{"version"}},
		"token cache":        {env: map[string]string{"VULNETIX_NO_TOKEN_CACHE": "1"}, args: scan, says: "VULNESIS_NO_TOKEN_CACHE"},
		"credentials folder": {env: map[string]string{"VULNETIX_CREDENTIALS_DIR": "/s3cret"}, args: scan, says: "VULNESIS_CREDENTIALS_DIR"},
	} {
		t.Run(name, func(t *testing.T) {
			home := t.TempDir()
			t.Setenv("HOME", home)
			for _, n := range []string{"API_URL", "WEB_URL", "NO_TOKEN_CACHE", "CREDENTIALS_DIR"} {
				t.Setenv("VULNETIX_"+n, c.env["VULNETIX_"+n])
				t.Setenv("VULNESIS_"+n, c.env["VULNESIS_"+n])
			}
			if c.config != "" {
				if err := os.MkdirAll(filepath.Join(home, ".vulnesis"), 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(home, ".vulnesis", "config.json"), []byte(c.config), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			before := apiURL
			apiURL = c.flag
			t.Cleanup(func() { apiURL = before })

			var out bytes.Buffer
			if stop := reportRetiredEnv(&out, c.args); stop != c.stop {
				t.Errorf("stop = %v, want %v: %s", stop, c.stop, &out)
			}
			if (c.says == "") != (out.Len() == 0) || !strings.Contains(strings.Join(strings.Fields(out.String()), " "), c.says) {
				t.Errorf("says %q, want %q", &out, c.says)
			}
			if strings.Contains(out.String(), "s3cret") {
				t.Errorf("the message holds a value: %s", &out)
			}
		})
	}
}
