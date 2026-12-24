package cmd

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"

	"github.com/vulnesis/cli/internal/gitctx"
	"github.com/vulnesis/cli/internal/scan"
	"github.com/vulnesis/cli/pkg/vdb"
)

const maxFoundFiles = 10000 // the server refuses more

// withFoundFiles adds to the coverage of a scan which manifest files are in the scanned folder, so that
// the server can tell a deleted file from one the scan did not read. It adds nothing when the scan
// cannot say that: no git checkout or not all of it, a folder that could not be read, ignored files
// left out, or a manifest in read that the walk did not come across (one in an install folder).
func withFoundFiles(c *vdb.CliScanCoverage, walk *scan.WalkOptions, read []string, gitCtx *gitctx.GitContext) *vdb.CliScanCoverage {
	// Windows writes the paths of the manifests with backslashes; nobody has tested the comparison there.
	if walk == nil || walk.Report == nil || walk.Report.Unreadable || walk.RespectGitignore || runtime.GOOS == "windows" ||
		gitCtx == nil || gitCtx.RepoRootPath == "" || !wholeCheckout(gitCtx.RepoRootPath) {
		return c
	}
	rel := func(path string) (string, bool) {
		abs, err := filepath.Abs(path)
		if err != nil {
			return "", false
		}
		r, err := filepath.Rel(gitCtx.RepoRootPath, abs)
		return r, err == nil && r != ".." && !strings.HasPrefix(r, "../")
	}
	all := func(paths []string) ([]string, bool) {
		out := make([]string, 0, len(paths))
		for _, p := range paths {
			r, ok := rel(p)
			if !ok {
				return nil, false
			}
			out = append(out, r)
		}
		slices.Sort(out)
		return out, true
	}
	root, ok := rel(walk.RootPath)
	found, okFound := all(walk.Report.Manifests)
	pruned, okPruned := all(walk.Report.Pruned)
	if !ok || !okFound || !okPruned || len(found) == 0 || len(found) > maxFoundFiles {
		return c
	}
	for _, m := range read {
		if _, ok := slices.BinarySearch(found, m); !ok {
			return c
		}
	}
	excludes := slices.Clone(walk.Excludes)
	slices.Sort(excludes)
	how, err := json.Marshal(struct {
		Version, Depth         int
		Root                   string
		Excludes, PrunedByRule []string
	}{1, walk.MaxDepth, root, excludes, pruned})
	if err != nil {
		return c
	}
	sum := sha256.Sum256(how)
	if c == nil {
		c = &vdb.CliScanCoverage{Manifests: []string{}, Packages: []string{}}
	}
	c.Found, c.Walk = found, hex.EncodeToString(sum[:])
	return c
}

// wholeCheckout reports whether every file of the commit should be in the working tree. In a sparse
// checkout some are not, and a submodule may not be checked out.
func wholeCheckout(repoRoot string) bool {
	missing := func(path string) bool {
		_, err := os.Lstat(path)
		return errors.Is(err, fs.ErrNotExist)
	}
	gitDir := filepath.Join(repoRoot, ".git")
	if info, err := os.Stat(gitDir); err != nil {
		return false
	} else if !info.IsDir() { // a linked worktree names its folder in a file
		b, err := os.ReadFile(gitDir)
		dir, ok := strings.CutPrefix(strings.TrimSpace(string(b)), "gitdir: ")
		if err != nil || !ok {
			return false
		}
		if !filepath.IsAbs(dir) {
			dir = filepath.Join(repoRoot, dir)
		}
		gitDir = dir
	}
	return missing(filepath.Join(gitDir, "info", "sparse-checkout")) && missing(filepath.Join(repoRoot, ".gitmodules"))
}
