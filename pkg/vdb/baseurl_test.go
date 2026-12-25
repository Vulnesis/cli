package vdb

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/vulnesis/cli/pkg/auth"
	"github.com/vulnesis/cli/pkg/brand"
)

// isolate points the config file at a temp dir and clears every source, so
// no test reads or writes the real ~/.vulnesis.
func isolate(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	t.Setenv(auth.CredentialsDirEnv, dir)
	t.Setenv(APIURLEnv, "")
	SetBaseURLOverride("")
	t.Cleanup(func() { SetBaseURLOverride("") })
	return dir
}

func writeConfig(t *testing.T, dir string, v map[string]any) {
	t.Helper()
	b, _ := json.Marshal(v)
	if err := os.WriteFile(filepath.Join(dir, "config.json"), b, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestBaseURLPrecedence(t *testing.T) {
	dir := isolate(t)
	def := brand.URL(DefaultBaseURL)

	check := func(wantURL, wantSrc string) {
		t.Helper()
		if got := BaseURL(); got != wantURL {
			t.Errorf("BaseURL() = %q, want %q", got, wantURL)
		}
		if got := BaseURLSource(); got != wantSrc {
			t.Errorf("BaseURLSource() = %q, want %q", got, wantSrc)
		}
	}

	check(def, SourceDefault)

	// A ledger-only config.json (what dirmigrate writes) is the default.
	writeConfig(t, dir, map[string]any{"migrations": map[string]any{"x": map[string]any{"version": "1"}}})
	check(def, SourceDefault)

	writeConfig(t, dir, map[string]any{"migrations": map[string]any{}, "api_url": "https://cfg.example/v1/"})
	check("https://cfg.example", SourceConfig)

	t.Setenv(APIURLEnv, " http://env.example:8080/ ")
	check("http://env.example:8080", SourceEnv)

	SetBaseURLOverride("https://flag.example/v2")
	check("https://flag.example", SourceFlag)

	SetBaseURLOverride("")
	check("http://env.example:8080", SourceEnv)

	// A malformed env value is ignored (with a warning), not sent anywhere.
	t.Setenv(APIURLEnv, "env.example")
	check("https://cfg.example", SourceConfig)
}

func TestClientsUseResolvedBaseURL(t *testing.T) {
	isolate(t)
	t.Setenv(APIURLEnv, "http://xeon.lan:8080")
	if c := NewClient("org", "secret"); c.BaseURL != "http://xeon.lan:8080" {
		t.Errorf("NewClient BaseURL = %q", c.BaseURL)
	}
	if c := NewClientFromCredentials(&auth.Credentials{OrgID: "org"}); c.BaseURL != "http://xeon.lan:8080" {
		t.Errorf("NewClientFromCredentials BaseURL = %q", c.BaseURL)
	}
}

func TestNormalizeBaseURL(t *testing.T) {
	for in, want := range map[string]string{
		"https://a.example":       "https://a.example",
		"https://a.example/":      "https://a.example",
		"https://a.example/v1":    "https://a.example",
		"https://a.example/v2/":   "https://a.example",
		"  https://a.example/x  ": "https://a.example/x",
	} {
		if got := NormalizeBaseURL(in); got != want {
			t.Errorf("NormalizeBaseURL(%q) = %q, want %q", in, got, want)
		}
	}
	for _, bad := range []string{"a.example", "ftp://a.example", "https://", ""} {
		if _, err := ValidateBaseURL(bad); err == nil {
			t.Errorf("ValidateBaseURL(%q) accepted", bad)
		}
	}
}

func TestMaskLogin(t *testing.T) {
	for in, want := range map[string]string{
		"https://a.example/x":          "https://a.example/x",
		"https://u:s3cret@a.example/x": "https://***@a.example/x",
		"u:s3cret@a.example":           "***@a.example",
		"ftp://u:s3/c@ret@a.example":   "ftp://***@a.example",
		"htps:/u:s3cret@a.example":     "***@a.example",
		"":                             "",
	} {
		if got := MaskLogin(in); got != want {
			t.Errorf("MaskLogin(%q) = %q, want %q", in, got, want)
		}
	}
	if _, err := ValidateBaseURL("u:s3cret@a.example"); err == nil || strings.Contains(err.Error(), "s3cret") {
		t.Errorf("error %v", err)
	}
}

func TestSaveConfigAPIURLKeepsOtherKeys(t *testing.T) {
	dir := isolate(t)
	writeConfig(t, dir, map[string]any{"migrations": map[string]any{"k": map[string]any{"version": "v1"}}})

	if err := SaveConfigAPIURL("https://saved.example/v1"); err != nil {
		t.Fatal(err)
	}
	if got := BaseURL(); got != "https://saved.example" {
		t.Fatalf("BaseURL after save = %q", got)
	}
	raw := map[string]json.RawMessage{}
	b, _ := os.ReadFile(filepath.Join(dir, "config.json"))
	if err := json.Unmarshal(b, &raw); err != nil {
		t.Fatal(err)
	}
	if _, ok := raw["migrations"]; !ok {
		t.Fatal("migrations ledger was dropped")
	}

	if err := SaveConfigAPIURL("not a url"); err == nil {
		t.Fatal("invalid URL saved")
	}
	if err := SaveConfigAPIURL(""); err != nil {
		t.Fatal(err)
	}
	if src := BaseURLSource(); src != SourceDefault {
		t.Fatalf("source after removal = %q", src)
	}
}
