package retiredenv

import (
	"go/scanner"
	"go/token"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

func TestApply(t *testing.T) {
	set := map[string]string{}
	got := apply([]string{
		"VULNETIX_API_URL=https://u:s3cret@own.example",
		"VULNETIX_ORG_ID=old-org",
		"VULNESIS_ORG_ID=new-org",
		"VULNETIX_API_KEY=k3y",
		"VULNESIS_API_KEY=", // a GitHub Action input that was not given
		"VULNETIX_WEB_URL=https://same.example",
		"VULNESIS_WEB_URL=https://same.example",
		"VULNETIX_SIEM_TOKEN=",
		"VULNETIX_AIFW_OPENAI_BASE_URL=https://ai.example",
		"VULNETIX_NOT_A_SETTING=hidden-1",
		"VULNETIX_AIFW_BASE_URL=hidden-2",
		"OTHER=x",
	}, func(n, v string) error { set[n] = v; return nil })

	if want := map[string]string{
		"VULNESIS_API_URL":              "https://u:s3cret@own.example",
		"VULNESIS_API_KEY":              "k3y",
		"VULNESIS_AIFW_OPENAI_BASE_URL": "https://ai.example",
	}; !reflect.DeepEqual(set, want) {
		t.Errorf("set %v", set)
	}
	want := []string{
		"VULNETIX_AIFW_OPENAI_BASE_URL is deprecated: it is read as VULNESIS_AIFW_OPENAI_BASE_URL. Rename it",
		"VULNETIX_API_KEY is deprecated: it is read as VULNESIS_API_KEY. Rename it",
		"VULNETIX_API_URL is deprecated: it is read as VULNESIS_API_URL. Rename it",
		"VULNETIX_ORG_ID is deprecated and not used, because VULNESIS_ORG_ID is set. Unset it",
		"ignored, because no current setting has the name: VULNETIX_AIFW_BASE_URL, VULNETIX_NOT_A_SETTING",
	}
	if !slices.Equal(got, want) {
		t.Errorf("warnings:\n%s", strings.Join(got, "\n"))
	}
	for _, no := range []string{"s3cret", "example", "k3y", "-org", "hidden"} {
		if strings.Contains(strings.Join(got, "\n"), no) {
			t.Errorf("a warning holds the value %q", no)
		}
	}
}

// read by a script or a step of ours only, and never set by a person; and names added after the
// rename, which have no old form.
var notSettings = []string{
	"ALLOW_REPOSITORY_MALWARE_RULES", // added after the rename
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
