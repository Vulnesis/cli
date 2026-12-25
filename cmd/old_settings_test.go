package cmd

import (
	"bytes"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/vulnesis/cli/internal/managedfile"
	aifw "github.com/vulnesis/cli/pkg/aifirewall"
	pfw "github.com/vulnesis/cli/pkg/packagefirewall"
)

const settingsOrg = "00000000-0000-4000-8000-000000000001"

var earlierKey, currentKey = strings.Repeat("a", 64), strings.Repeat("b", 64)

func settingsHome(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))
	t.Setenv("SHELL", "/bin/bash")
	return home
}

// filesNaming lists the files below root with the text in them, without the backups.
func filesNaming(t *testing.T, root, text string) []string {
	t.Helper()
	var out []string
	if err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || strings.HasSuffix(p, managedfile.BackupSuffix) {
			return err
		}
		data, err := os.ReadFile(p)
		if strings.Contains(string(data), text) {
			rel, _ := filepath.Rel(root, p)
			out = append(out, rel)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	sort.Strings(out)
	return out
}

// Setting a package manager up again leaves nothing of the earlier address or its key.
func TestPackageSetupReplacesTheEarlierAddress(t *testing.T) {
	tested := 0
	for _, eco := range pfw.All() {
		if pfw.RequireWriter(eco) != nil {
			continue
		}
		t.Run(eco.ID, func(t *testing.T) {
			home := settingsHome(t)
			setup := func(host, key string) {
				t.Helper()
				if _, err := upsertNetrc(filepath.Join(home, ".netrc"), host, settingsOrg, key, false); err != nil {
					t.Fatal(err)
				}
				files, err := pfw.ConfigFiles(eco, pfw.ConfigOptions{HomeDir: home, ProxyURL: "https://" + host, OrgID: settingsOrg, APIKey: key})
				if err != nil {
					t.Skip(err)
				}
				for _, f := range files {
					if _, err := upsertPackageFirewallConfigFile(f, false); err != nil {
						t.Fatal(err)
					}
				}
			}
			setup("packages.vulnetix.com", earlierKey)
			before := findOldSettings(home, "", nil)
			if len(before) < 2 {
				t.Errorf("found only %v in %v", before, filesNaming(t, home, "vulnetix.com"))
			}
			setup("packages.vulnes.is", currentKey)
			if left := findOldSettings(home, "", nil); len(left) != 0 {
				t.Errorf("still found: %v", left)
			}
			if left := filesNaming(t, home, "packages.vulnetix.com"); len(left) != 0 {
				t.Errorf("the earlier address is still in %v", left)
			}
			if left := filesNaming(t, home, earlierKey); len(left) != 0 {
				t.Errorf("the earlier key is still in %v", left)
			}
		})
		tested++
	}
	if tested < 10 {
		t.Errorf("only %d package managers", tested)
	}
}

// The same for the clients of the AI Firewall.
func TestAISetupReplacesTheEarlierAddress(t *testing.T) {
	home := settingsHome(t)
	setup := func(gateway, key string) {
		t.Helper()
		o := aifw.Options{Gateway: gateway, OrgUUID: settingsOrg, APIKey: key, EmbedKey: true, Home: home, Model: "m", Targets: aifw.Providers()}
		path, block, err := aifw.ShellFile(o)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := managedfile.UpsertBlockFile(path, block, aifw.Markers, false); err != nil {
			t.Fatal(err)
		}
		for _, file := range []func(aifw.Options) (managedfile.File, bool){
			aifw.ClaudeCodeFile, aifw.ClaudeCodeSecretsFile, aifw.CodexFile, aifw.ContinueFile, aifw.ContinueSecretsFile, aifw.AiderFile,
		} {
			if f, ok := file(o); ok {
				if _, err := managedfile.UpsertFile(f, aifw.Markers, false); err != nil {
					t.Fatal(err)
				}
			}
		}
	}
	setup("https://guardrails.vulnetix.com", earlierKey)
	if found := findOldSettings(home, "", nil); len(found) < 4 {
		t.Errorf("found only %v in %v", found, filesNaming(t, home, "vulnetix.com"))
	}
	setup("https://guardrails.vulnes.is", currentKey)
	if left := findOldSettings(home, "", nil); len(left) != 0 {
		t.Errorf("still found: %v", left)
	}
	if left := filesNaming(t, home, earlierKey); len(left) != 0 {
		t.Errorf("the earlier key is still in %v", left)
	}
}

// Only an entry in the exact form of the setup is ours.
func TestDropOldNetrcEntries(t *testing.T) {
	ours := "machine packages.vulnetix.com\nlogin " + settingsOrg + "\npassword " + earlierKey + "\n"
	other := "machine example.org\nlogin me\npassword x\n"
	for name, c := range map[string]struct{ in, want string }{
		"only ours":         {ours, ""},
		"before another":    {ours + "\n" + other, "\n" + other},
		"after another":     {other + "\n" + ours, other},
		"between two":       {other + "\n" + ours + "\n# mine\n" + other, other + "\n# mine\n" + other},
		"comment follows":   {ours + "# mine\n" + other, "# mine\n" + other},
		"no newline at end": {other + strings.TrimSuffix(ours, "\n"), strings.TrimSuffix(other, "\n")},
		"another login":     {strings.Replace(ours, settingsOrg, "me", 1), ""},
		"another password":  {strings.Replace(ours, earlierKey, "secret", 1), ""},
		"a line was added":  {ours + "account x\n", ""},
		"account below":     {ours + "\naccount x\n", ""},
		"macro below":       {other + "\n" + ours + "\nmacdef init\ncd /\n", ""},
		"account, comment":  {ours + "# mine\naccount x\n", ""},
		"on one line":       {strings.ReplaceAll(strings.TrimSpace(ours), "\n", " ") + "\n", ""},
		"another host":      {strings.Replace(ours, "packages.vulnetix.com", "packages.example.org", 1), ""},
		"the current host":  {strings.Replace(ours, "vulnetix.com", "vulnes.is", 1), ""},
		"inside a macro":    {"macdef init\n" + ours + "\n" + other, ""},
	} {
		got, removed := dropOldNetrcEntries(c.in)
		switch keeps := map[string]bool{"another login": true, "another password": true, "a line was added": true, "account below": true, "macro below": true, "account, comment": true, "on one line": true, "another host": true, "the current host": true, "inside a macro": true}[name]; {
		case keeps && (got != c.in || len(removed) != 0):
			t.Errorf("%s: changed to %q", name, got)
		case !keeps && (got != c.want || len(removed) != 1):
			t.Errorf("%s: %q, want %q (%v)", name, got, c.want, removed)
		}
	}
}

func TestNetrcSetupKeepsABackup(t *testing.T) {
	path := filepath.Join(settingsHome(t), ".netrc")
	before := "machine example.org\nlogin me\npassword x\n\nmachine packages.vulnetix.com\nlogin " + settingsOrg + "\npassword " + earlierKey + "\n"
	if err := os.WriteFile(path, []byte(before), 0o600); err != nil {
		t.Fatal(err)
	}
	if said, err := upsertNetrc(path, "packages.vulnes.is", settingsOrg, currentKey, true); err != nil || !strings.Contains(said, "remove the entry of packages.vulnetix.com") {
		t.Errorf("dry run: %q, %v", said, err)
	}
	if data, _ := os.ReadFile(path); string(data) != before {
		t.Error("the dry run changed the file")
	}
	// An earlier backup that others can read must not pass its rights on.
	if err := os.WriteFile(path+managedfile.BackupSuffix, []byte("earlier"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := upsertNetrc(path, "packages.vulnes.is", settingsOrg, currentKey, false); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(path)
	if s := string(data); strings.Contains(s, "vulnetix") || !strings.Contains(s, "machine example.org\nlogin me\npassword x\n") || !strings.Contains(s, currentKey) {
		t.Errorf("file: %q", s)
	}
	if data, _ := os.ReadFile(path + managedfile.BackupSuffix); string(data) != before {
		t.Errorf("backup: %q", data)
	}
	if st, err := os.Stat(path + managedfile.BackupSuffix); err != nil || st.Mode().Perm()&0o077 != 0 {
		t.Errorf("others can read the backup: %v %v", st, err)
	}
}

// An entry of the current host is replaced; the notes beside it and the backup stay.
func TestNetrcSetupKeepsComments(t *testing.T) {
	path := filepath.Join(settingsHome(t), ".netrc")
	before := "machine example.org\nlogin me\npassword x\n\nmachine packages.vulnes.is\nlogin " + settingsOrg + "\npassword " + earlierKey + "\n# work\nmacdef init\ncd /\n\nmachine example.net\nlogin me\npassword y\n"
	if err := os.WriteFile(path, []byte(before), 0o600); err != nil {
		t.Fatal(err)
	}
	said, err := upsertNetrc(path, "packages.vulnes.is", settingsOrg, currentKey, false)
	if err != nil || !strings.Contains(said, "with its keys") {
		t.Errorf("%q, %v", said, err)
	}
	data, _ := os.ReadFile(path)
	want := "machine example.org\nlogin me\npassword x\n\n# work\nmachine example.net\nlogin me\npassword y\n\nmachine packages.vulnes.is\nlogin " + settingsOrg + "\npassword " + currentKey + "\n"
	if string(data) != want {
		t.Errorf("file: %q\nwant: %q", data, want)
	}
	if data, _ := os.ReadFile(path + managedfile.BackupSuffix); string(data) != before {
		t.Errorf("backup: %q", data)
	}
	if said, err := upsertNetrc(path, "packages.vulnes.is", settingsOrg, currentKey, false); err != nil || said != "already configured" {
		t.Errorf("second run: %q, %v", said, err)
	}
	if data, _ := os.ReadFile(path + managedfile.BackupSuffix); string(data) != before {
		t.Error("a run that changes nothing replaced the backup")
	}
}

func TestWarnOldSettingsOnceADay(t *testing.T) {
	home := settingsHome(t)
	t.Chdir(home)
	t.Setenv("PWD", "/src/packages.vulnetix.com")
	t.Setenv("OLDPWD", "/src/packages.vulnetix.com")
	t.Setenv(noSettingsWarning, "")
	wasSilent := silent
	silent = false
	t.Cleanup(func() { silent = wasSilent })
	said := func() bool {
		var out bytes.Buffer
		warnOldSettings(&out, []string{"scan"})
		return out.Len() > 0
	}
	if said() {
		t.Error("a directory is no setting")
	}
	if err := os.WriteFile(filepath.Join(home, ".npmrc"), []byte("registry=https://packages.vulnetix.com/npm/\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	silent = true
	if said() {
		t.Error("speaks although --silent is set")
	}
	silent = false
	t.Setenv(noSettingsWarning, "1")
	if said() {
		t.Error("speaks although it is turned off")
	}
	t.Setenv(noSettingsWarning, "")
	if !said() {
		t.Error("says nothing")
	}
	if said() {
		t.Error("says it twice a day")
	}
}

func TestReportOldSettings(t *testing.T) {
	home := settingsHome(t)
	t.Chdir(home)
	write := func(name, text string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(home, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	said := func(args ...string) string {
		var out bytes.Buffer
		reportOldSettings(&out, args)
		return strings.Join(strings.Fields(out.String()), " ")
	}
	t.Setenv("OPENAI_BASE_URL", "")
	t.Setenv("GOPROXY", "")
	write(".npmrc", "# https://packages.vulnetix.com\nemail=me@vulnetix.com\nregistry=https://packages.vulnes.is/npm/\n")
	if s := said("scan"); strings.Contains(s, "npmrc") {
		t.Errorf("a comment and a mail address are no setting: %s", s)
	}

	write(".npmrc", "registry=https://packages.vulnetix.com/npm/\n//packages.vulnetix.com/npm/:_auth=s3cret\n")
	t.Setenv("OPENAI_BASE_URL", "https://user:s3cret@guardrails.vulnetix.com/openai/v1")
	s := said("scan")
	for _, want := range []string{"2 setting(s)", ".npmrc line 1", "vulnesis package-firewall npm", "OPENAI_BASE_URL", "vulnesis ai-firewall install"} {
		if !strings.Contains(s, want) {
			t.Errorf("%q is missing in: %s", want, s)
		}
	}
	if strings.Contains(s, "s3cret") {
		t.Errorf("names a secret: %s", s)
	}
	if s := said("__complete", "scan", ""); s != "" {
		t.Errorf("speaks into a completion: %s", s)
	}
}
