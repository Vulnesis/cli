package retiredenv

import (
	"strings"
	"testing"
)

func TestOnly(t *testing.T) {
	for name, c := range map[string]struct {
		old, now string
		want     bool
	}{
		"neither": {"", "", false},
		"old":     {"x", "", true},
		"both":    {"x", "y", false},
		"new":     {"", "y", false},
		"blank":   {" ", "", false},
	} {
		t.Setenv("VULNETIX_API_URL", c.old)
		t.Setenv("VULNESIS_API_URL", c.now)
		if got := Only("API_URL"); got != c.want {
			t.Errorf("%s: %v", name, got)
		}
	}
}

func TestErrorNamesTheVariablesAndNotTheirValues(t *testing.T) {
	t.Setenv("VULNETIX_API_URL", "https://user:s3cret@db.internal.example")
	t.Setenv("VULNETIX_WEB_URL", "https://console.internal.example")
	t.Setenv("VULNESIS_API_URL", "")
	t.Setenv("VULNESIS_WEB_URL", "")
	err := Error("API_URL", "WEB_URL", "ENDPOINT")
	if err == nil {
		t.Fatal("no error")
	}
	for _, want := range []string{"VULNETIX_API_URL", "VULNESIS_API_URL", "VULNETIX_WEB_URL", "VULNESIS_WEB_URL"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("%q does not name %s", err, want)
		}
	}
	for _, no := range []string{"s3cret", "internal.example", "ENDPOINT"} {
		if strings.Contains(err.Error(), no) {
			t.Errorf("%q contains %s", err, no)
		}
	}
	if err := Error("ENDPOINT"); err != nil {
		t.Errorf("unset: %v", err)
	}
}
