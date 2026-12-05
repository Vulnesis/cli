package gitctx

import (
	"os/exec"
	"strings"
	"testing"
)

func TestSanitizeRemoteURL(t *testing.T) {
	cases := map[string]string{
		"https://oauth2:SECRET@github.com/acme/demo.git":                "https://github.com/acme/demo.git",
		"https://SECRET@github.com/acme/demo.git":                       "https://github.com/acme/demo.git",
		"http://u:p@example.com:8080/r.git":                             "http://example.com:8080/r.git",
		"https://github.com/acme/demo.git":                              "https://github.com/acme/demo.git",
		"ssh://git:SECRET@github.com/acme/demo.git":                     "ssh://git@github.com/acme/demo.git",
		"ssh://git@github.com/acme/demo.git":                            "ssh://git@github.com/acme/demo.git",
		"git@github.com:acme/demo.git":                                  "git@github.com:acme/demo.git",
		"https://user:p%zz@host/x.git":                                  "https://host/x.git",
		"https://user:SE@CRET@host/x.git":                               "https://host/x.git",
		"/srv/git/demo.git":                                             "/srv/git/demo.git",
		"https://gitlab.com/acme/demo.git?private_token=SECRET":         "https://gitlab.com/acme/demo.git",
		"https://gitlab.com/acme/demo.git?access_token=SECRET#frag":     "https://gitlab.com/acme/demo.git",
		"https://u:SECRET@gitlab.com/acme/demo.git?access_token=SECRET": "https://gitlab.com/acme/demo.git",
		"https://user:p%zz@host/x.git?private_token=SECRET":             "https://host/x.git",
		"https://host/x.git?":                                           "https://host/x.git",
		"":                                                              "",
	}
	for in, want := range cases {
		if got := SanitizeRemoteURL(in); got != want {
			t.Errorf("SanitizeRemoteURL(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestCollectNeverReturnsRemoteCredentials(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	dir := t.TempDir()
	for _, args := range [][]string{
		{"init", "-q"},
		{"remote", "add", "origin", "https://oauth2:SECRETTOKEN@github.com/acme/demo.git"},
		{"remote", "add", "mirror", "ssh://git:SECRETPW@example.com/acme/demo.git"},
	} {
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	ctx := Collect(dir)
	if ctx == nil {
		t.Fatal("Collect returned nil")
	}
	if len(ctx.RemoteURLs) != 2 {
		t.Fatalf("RemoteURLs = %v", ctx.RemoteURLs)
	}
	for _, u := range ctx.RemoteURLs {
		if strings.Contains(u, "SECRET") {
			t.Errorf("credential leaked in remote URL %q", u)
		}
	}
}
