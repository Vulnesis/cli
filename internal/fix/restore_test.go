package fix

import (
	"os"
	"path/filepath"
	"regexp"
	"testing"

	"github.com/stretchr/testify/require"
)

// Copies of replaced files never go to the real cache folder in a test.
func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "fix-cache-*")
	if err != nil {
		panic(err)
	}
	userCacheDir = func() (string, error) { return dir, nil }
	code := m.Run()
	_ = os.RemoveAll(dir)
	os.Exit(code)
}

func TestPutBackKeepsWhatItReplaces(t *testing.T) {
	root := t.TempDir()
	changed, created := filepath.Join(root, "package.json"), filepath.Join(root, "package-lock.json")
	require.NoError(t, os.WriteFile(changed, []byte("before"), 0o600))
	saved, err := saveFiles([]string{changed, created})
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(changed, []byte("meanwhile"), 0o600))
	require.NoError(t, os.WriteFile(created, []byte("new lock"), 0o600))

	said := saved.putBack(root)
	require.Equal(t, "before", fileText(t, changed))
	require.NoFileExists(t, created)
	paths := regexp.MustCompile(`[^ ,:]*vulnesis-kept-[^,\n]*`).FindAllString(said, -1)
	require.Len(t, paths, 2, said)
	require.Equal(t, "new lock", fileText(t, paths[0]))
	require.Equal(t, "meanwhile", fileText(t, paths[1]))
}

// A file that cannot be written back is not lost: its earlier text is stored elsewhere.
func TestPutBackStoresWhatItCannotWrite(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "package.json")
	require.NoError(t, os.WriteFile(path, []byte("before"), 0o600))
	saved, err := saveFiles([]string{path})
	require.NoError(t, err)
	require.NoError(t, os.Remove(path))
	require.NoError(t, os.Mkdir(path, 0o700)) // nothing can be renamed over a folder

	said := saved.putBack(root)
	require.Contains(t, said, "COULD NOT be put back")
	at := regexp.MustCompile(`it was: ([^)]*)\)`).FindStringSubmatch(said)
	require.Len(t, at, 2, said)
	require.Equal(t, "before", fileText(t, at[1]))
	left, err := filepath.Glob(filepath.Join(root, ".vulnesis-*"))
	require.NoError(t, err)
	require.Empty(t, left)
}

func TestWriteFileKeepsALink(t *testing.T) {
	root := t.TempDir()
	real, link := filepath.Join(root, "real.json"), filepath.Join(root, "package.json")
	require.NoError(t, os.WriteFile(real, []byte("before"), 0o600))
	if err := os.Symlink("real.json", link); err != nil {
		t.Skipf("symlink: %v", err)
	}
	require.NoError(t, rewrite(link, []byte("after")))
	to, err := os.Readlink(link)
	require.NoError(t, err)
	require.Equal(t, "real.json", to)
	require.Equal(t, "after", fileText(t, real))
	st, err := os.Stat(real)
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0o600), st.Mode().Perm())
}

func TestSkipUneditableLetsTheRestGoOn(t *testing.T) {
	pom := `<project><dependencies><dependency><groupId>g</groupId><artifactId>a</artifactId><version>${a.version}</version></dependency></dependencies></project>`
	root := project(t, map[string]string{"pom.xml": pom, "package.json": fooManifest})
	plans := SkipUneditable(root, []FixCandidate{
		{PackageName: "g:a", Ecosystem: "maven", SourceFile: "pom.xml", TargetVer: "2.0.0", Method: MethodDirectBump, Command: "mvn install"},
		npmPlan("foo", "package.json", "npm install"),
	})
	require.True(t, plans[0].Skipped)
	require.Empty(t, plans[0].Command)
	require.Contains(t, plans[0].SkipReason, "set g:a to 2.0.0 by hand")
	require.NotContains(t, plans[0].SkipReason, "no Safe-Harbour")
	require.False(t, plans[1].Skipped)
	require.Equal(t, pom, fileText(t, root, "pom.xml"))
	require.Equal(t, fooManifest, fileText(t, root, "package.json"))
}

func TestKeepNeverOverwritesACopy(t *testing.T) {
	var k keeper
	first, err := k.keep("package.json", []byte("one"))
	require.NoError(t, err)
	second, err := k.keep("../package.json", []byte("two"))
	require.NoError(t, err)
	require.NotEqual(t, first, second)
	require.Equal(t, "one", fileText(t, first))
}

// Without a copy, a new file is not removed.
func TestPutBackRemovesNothingWithoutACopy(t *testing.T) {
	root := t.TempDir()
	created, notAFolder := filepath.Join(root, "package-lock.json"), filepath.Join(root, "file")
	saved, err := saveFiles([]string{created})
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(created, []byte("new"), 0o600))
	require.NoError(t, os.WriteFile(notAFolder, nil, 0o600))
	was := userCacheDir
	userCacheDir = func() (string, error) { return notAFolder, nil }
	t.Cleanup(func() { userCacheDir = was })
	t.Setenv("TMPDIR", notAFolder)

	require.Contains(t, saved.putBack(root), "not removed")
	require.Equal(t, "new", fileText(t, created))
}
