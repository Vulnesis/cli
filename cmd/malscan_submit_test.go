package cmd

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/cobra"
)

func TestMalscanSubmit(t *testing.T) {
	cases := []struct {
		name, options, answer string
		breach                bool
		stdout, stderr        []string
	}{
		{
			name:    "run",
			options: `{"maxBytes":1048576,"analysisAvailable":true,"used":3,"limit":500}`,
			answer:  `{"rows":[{"id":"r_1","name":"x.sh","decision":"NOTHING_FOUND","reason":"No rule matched"}],"read":{"files":1},"analysis":{"status":"waiting"}}`,
			stdout:  []string{"Nothing harmful found: x.sh", "/case?id=r_1", "being run"},
			stderr:  []string{"may be run", "3 of 500"},
		},
		{
			name:    "suspicious, scan only, hostile name",
			options: `{"maxBytes":1048576,"analysisAvailable":false}`,
			answer:  `{"rows":[{"id":"r_2","name":"a\u001b[2Jb","decision":"REVIEW_NEEDED","reason":"A rule matched"}],"read":{"files":1,"skipped":2},"analysis":null}`,
			breach:  true,
			stdout:  []string{"Suspicious, needs review: a�[2Jb", "not read: 2"},
			stderr:  []string{"only scanned"},
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var sent map[string]string
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/api/site/v1/malscan/uploads" || !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") {
					w.WriteHeader(http.StatusNotFound)
					return
				}
				if r.Method == http.MethodGet {
					_, _ = io.WriteString(w, c.options)
					return
				}
				_ = json.NewDecoder(r.Body).Decode(&sent)
				_, _ = io.WriteString(w, c.answer)
			}))
			defer srv.Close()
			t.Setenv("HOME", t.TempDir())
			t.Setenv("VULNESIS_WEB_URL", srv.URL)
			t.Setenv("VULNESIS_API_TOKEN", "test")

			file := filepath.Join(t.TempDir(), "x.sh")
			if err := os.WriteFile(file, []byte("echo hi\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			var out, errOut bytes.Buffer
			cmd := &cobra.Command{}
			cmd.Flags().String("note", "from a supplier", "")
			cmd.Flags().String("output", "pretty", "")
			cmd.SetOut(&out)
			cmd.SetErr(&errOut)

			err := runMalscanSubmit(cmd, []string{file})
			var breach *MultiPolicyBreachError
			if errors.As(err, &breach) != c.breach || (!c.breach && err != nil) {
				t.Fatalf("error = %v, want breach %v", err, c.breach)
			}
			content, _ := base64.StdEncoding.DecodeString(sent["content"])
			if sent["name"] != "x.sh" || sent["note"] != "from a supplier" || string(content) != "echo hi\n" {
				t.Errorf("sent %v", sent)
			}
			for _, want := range c.stdout {
				if !strings.Contains(out.String(), want) {
					t.Errorf("stdout lacks %q:\n%s", want, out.String())
				}
			}
			for _, want := range c.stderr {
				if !strings.Contains(errOut.String(), want) {
					t.Errorf("stderr lacks %q:\n%s", want, errOut.String())
				}
			}
		})
	}
}

// A file over the server's limit is refused here, and nothing is sent.
func TestMalscanSubmitTooLarge(t *testing.T) {
	posted := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		posted = posted || r.Method == http.MethodPost
		_, _ = io.WriteString(w, `{"maxBytes":4}`)
	}))
	defer srv.Close()
	t.Setenv("HOME", t.TempDir())
	t.Setenv("VULNESIS_WEB_URL", srv.URL)
	t.Setenv("VULNESIS_API_TOKEN", "test")

	file := filepath.Join(t.TempDir(), "x.sh")
	if err := os.WriteFile(file, []byte("echo hi\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := &cobra.Command{}
	cmd.Flags().String("output", "pretty", "")
	if err := runMalscanSubmit(cmd, []string{file}); err == nil || !strings.Contains(err.Error(), "larger than") || posted {
		t.Errorf("error = %v, posted = %v", err, posted)
	}
}
