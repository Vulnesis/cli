package cmd

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/vulnesis/cli/internal/gitctx"
	"github.com/vulnesis/cli/internal/scan"
	"github.com/vulnesis/cli/pkg/vdb"
)

const maxFoundFiles = 10000 // the server refuses more

// walkVersion goes into the hash of the walk. Raise it with every change of the file names a scan
// recognises or of the folders it leaves out: otherwise a file that is only no longer looked for counts
// as deleted.
const walkVersion = 1

// withFoundFiles adds to the coverage of a scan which manifest files are in the scanned folder and
// which others are in the commit, so that the server can tell a deleted file from one the scan did not
// read, or one that moved to where it does not look. It adds nothing when the scan
// cannot say that: no git checkout or not all of it, a folder that could not be read, ignored files
// left out, a file of the commit that is not in the working tree, or a manifest in read that the walk did not come across (one in an install folder).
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
	committed, ok := committedManifests(gitCtx.RepoRootPath, found)
	if found = append(found, committed...); !ok || len(found) > maxFoundFiles {
		return c
	}
	slices.Sort(found)
	excludes := slices.Clone(walk.Excludes)
	slices.Sort(excludes)
	how, err := json.Marshal(struct {
		Version, Depth         int
		Root                   string
		Excludes, PrunedByRule []string
	}{walkVersion, walk.MaxDepth, root, excludes, pruned})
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

// committedManifests returns the manifest files of the commit that are not in found: they are deeper than
// the scan looks, in a folder it leaves out, or outside the scanned folder. ok is false when git
// cannot say it, or when a file of the commit is not in the working tree: it may be deleted, or just not
// checked out.
func committedManifests(repoRoot string, found []string) (others []string, ok bool) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	git := func(args ...string) ([]byte, bool) {
		out, err := exec.CommandContext(ctx, "git", append([]string{"-C", repoRoot}, args...)...).Output()
		return out, err == nil
	}
	if gone, ok := git("diff-index", "-z", "--name-only", "--no-renames", "--diff-filter=D", "HEAD"); !ok || len(gone) > 0 {
		return nil, false
	}
	list, ok := git("ls-tree", "-r", "-z", "--name-only", "--full-tree", "HEAD")
	if !ok {
		return nil, false
	}
	for _, name := range strings.Split(strings.TrimSuffix(string(list), "\x00"), "\x00") {
		if _, known := slices.BinarySearch(found, name); known {
			continue
		}
		path := filepath.Join(repoRoot, name)
		if _, manifest := scan.DetectManifest(path); !manifest {
			continue
		}
		// diff-index does not name a file that is marked to be left out of the working tree.
		if _, err := os.Lstat(path); err != nil {
			return nil, false
		}
		others = append(others, name)
	}
	return others, true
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
