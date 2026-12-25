package retiredenv

import (
	"go/scanner"
	"go/token"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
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

// read by a script or a step of ours only, and never set by a person.
var notSettings = []string{
	"ALLOW_REPOSITORY_MALWARE_RULES", // added after the rename: it never had an old name
	"BIN",                            // benchmark/
	"CLI_INSTALLED",                  // from one step of an action to the next
	"FEED_PUBLIC_KEY",                // a build variable, compiled in
	"RELEASE_PUBLIC_KEY",             // a build variable, compiled in
	"SCA_FIXTURES",                   // benchmark/
}

// The list must name every variable that is read, and nothing else: a name that
// is missing would be ignored under its old name.
func TestSettingsMatchWhatIsRead(t *testing.T) {
	const root = "../.."
	list := exec.Command("git", "ls-files", "-z", "--cached", "--others", "--exclude-standard")
	list.Dir = root
	out, err := list.Output()
	if err != nil {
		t.Skipf("not a git checkout: %v", err)
	}
	// A leading "_" is an internal name such as __VULNESIS_EXECGUARD_CHILD.
	name := regexp.MustCompile(`(^|[^A-Za-z0-9_])VULNESIS_([A-Z0-9_]+)`)
	shell := regexp.MustCompile(`\$\{?VULNESIS_([A-Z0-9_]+)`)
	read := map[string]string{}
	for _, f := range strings.Split(strings.TrimRight(string(out), "\x00"), "\x00") {
		if strings.Contains(f, "testdata/") || strings.HasPrefix(f, "third_party/") || strings.HasPrefix(f, "internal/retiredenv/") {
			continue
		}
		isGo := strings.HasSuffix(f, ".go") && !strings.HasSuffix(f, "_test.go")
		isScript := strings.HasSuffix(f, ".sh") || strings.HasSuffix(f, "/wrapper") ||
			filepath.Base(f) == "action.yml"
		if !isGo && !isScript {
			continue
		}
		b, err := os.ReadFile(filepath.Join(root, f))
		if os.IsNotExist(err) {
			continue // removed, not yet committed
		}
		if err != nil {
			t.Fatal(err)
		}
		if isScript {
			for _, m := range shell.FindAllStringSubmatch(string(b), -1) {
				read[m[1]] = f
			}
			continue
		}
		// String literals only, so that a name in a comment does not count.
		var s scanner.Scanner
		fs := token.NewFileSet()
		s.Init(fs.AddFile(f, -1, len(b)), b, nil, 0)
		for {
			_, tok, lit := s.Scan()
			if tok == token.EOF {
				break
			}
			if tok != token.STRING {
				continue
			}
			v, err := strconv.Unquote(lit)
			if err != nil {
				t.Fatal(err)
			}
			for _, m := range name.FindAllStringSubmatch(v, -1) {
				read[m[2]] = f
			}
		}
	}
	for n, f := range read {
		switch {
		case n == "AIFW_": // the start of the name of each provider, see hasCounterpart
		case strings.HasSuffix(n, "_"):
			t.Errorf("%s builds names from VULNESIS_%s: teach hasCounterpart about them", f, n)
		case !hasCounterpart(n) && !slices.Contains(notSettings, n):
			t.Errorf("%s names VULNESIS_%s, which is not in settings", f, n)
		}
	}
	for _, n := range settings {
		if _, ok := read[n]; !ok {
			t.Errorf("settings holds %s, which nothing reads", n)
		}
	}
}

// Every old name gets one line that says it is not read, and never its value.
func TestRestNamesEveryOldName(t *testing.T) {
	got := Rest([]string{
		"VULNETIX_API_KEY=k3y",
		"VULNETIX_ORG_ID=old-org",
		"VULNESIS_ORG_ID=new-org",
		"VULNETIX_INSECURE_SKIP_VERIFY=1",
		"VULNETIX_NOT_A_SETTING=hidden",
		"VULNETIX_SIEM_TOKEN=",
		"VULNETIX_WEB_URL=https://u:s3cret@own.example",
		"OTHER=x",
	}, "WEB_URL")
	want := []string{
		"VULNETIX_API_KEY is an old name and is not read. Rename it to VULNESIS_API_KEY, or unset it",
		"VULNETIX_INSECURE_SKIP_VERIFY is an old name and is not read. Unset it",
		"VULNETIX_NOT_A_SETTING is an old name and is not read. No current setting has the name: unset it",
		"VULNETIX_ORG_ID is an old name and is not read. Unset it",
	}
	if !slices.Equal(got, want) {
		t.Errorf("lines:\n%s", strings.Join(got, "\n"))
	}
}

// The analytics opt-out is the one old name that is still read, so its line says so.
func TestRestOnTheAnalyticsOptOut(t *testing.T) {
	got := Rest([]string{"VULNETIX_NO_ANALYTICS=1"})
	want := []string{"VULNETIX_NO_ANALYTICS is an old name. It still turns analytics off: rename it to VULNESIS_NO_ANALYTICS"}
	if !slices.Equal(got, want) {
		t.Errorf("lines:\n%s", strings.Join(got, "\n"))
	}
}
