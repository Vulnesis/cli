package fix

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"syscall"

	"github.com/vulnesis/cli/internal/scan"
)

// Run edits the manifests and installs, all or nothing: when a step fails or is interrupted, it
// puts every manifest and lock file back, and the error says which. The plans that it returns
// say what was done.
func Run(ctx context.Context, root string, plans []FixCandidate, w io.Writer) ([]FixCandidate, error) {
	stops := []os.Signal{os.Interrupt, syscall.SIGTERM}
	if !signal.Ignored(syscall.SIGHUP) { // nohup
		stops = append(stops, syscall.SIGHUP)
	}
	ctx, stop := signal.NotifyContext(ctx, stops...)
	defer stop()

	before, err := saveFiles(filesOf(root, plans))
	if err != nil {
		return plans, fmt.Errorf("nothing was changed: %w", err)
	}
	plans = slices.Clone(plans)
	if err := Apply(root, plans); err != nil {
		return plans, fmt.Errorf("%w\n%s", err, before.putBack(root))
	}
	batches := GroupBatches(root, plans)
	err = RunInstall(ctx, batches, false, w)
	plans = plans[:0]
	for _, b := range batches {
		plans = append(plans, b.Plans...)
	}
	if err != nil {
		return plans, fmt.Errorf("%w\n%s\nInstalled packages (node_modules, vendor folders and the like) cannot be put back and may have changed.", err, before.putBack(root))
	}
	return plans, nil
}

// moreFiles are files that package managers rewrite and that no scan reads.
var moreFiles = map[string][]string{
	"npm":    {"pnpm-workspace.yaml", ".yarnrc.yml", ".pnp.cjs", ".pnp.loader.mjs"},
	"pypi":   {"pdm.lock"},
	"golang": {"go.work", "go.work.sum"},
}

// filesOf lists the manifests and lock files that the plans or their package managers can write,
// also those that do not exist yet: beside the manifest, in the folders above it that belong to
// a project of the same ecosystem (a workspace root), and in the members of an npm workspace.
func filesOf(root string, plans []FixCandidate) []string {
	var out []string
	seen := map[string]bool{}
	for _, p := range plans {
		if p.Skipped {
			continue
		}
		path, eco := filepath.Join(root, p.SourceFile), strings.ToLower(p.Ecosystem)
		out = append(out, path)
		own := filepath.Dir(path)
		if seen[own+"::"+eco] {
			continue
		}
		seen[own+"::"+eco] = true
		names := slices.Clone(moreFiles[eco])
		for name, info := range scan.ManifestFiles {
			if info.Ecosystem == eco {
				names = append(names, name)
			}
		}
		for dir := own; ; dir = filepath.Dir(dir) {
			var files []string
			used := dir == own
			for _, name := range names {
				file := filepath.Join(dir, name)
				_, err := os.Stat(file)
				used = used || err == nil
				files = append(files, file)
			}
			if used {
				out = append(out, files...)
				if eco == "npm" {
					out = append(out, scan.NpmWorkspaceMemberManifests(dir)...)
				}
			}
			if scan.IsRepoRoot(dir) || filepath.Dir(dir) == dir {
				break
			}
		}
	}
	return out
}

// savedFiles are files as they were before the fix, by path; nil for one that did not exist.
type savedFiles map[string]*savedFile

type savedFile struct {
	data []byte
	mode os.FileMode
}

func saveFiles(paths []string) (savedFiles, error) {
	out := savedFiles{}
	for _, path := range paths {
		st, err := os.Stat(path)
		if errors.Is(err, fs.ErrNotExist) {
			out[path] = nil
			continue
		}
		if err != nil {
			return nil, err
		}
		if st.IsDir() {
			continue
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		out[path] = &savedFile{data, st.Mode().Perm()}
	}
	return out, nil
}

// putBack restores the files that differ and says what it did.
func (s savedFiles) putBack(root string) string {
	var back, removed, failed []string
	for _, path := range slices.Sorted(maps.Keys(s)) {
		name := path
		if rel, err := filepath.Rel(root, path); err == nil {
			name = rel
		}
		old := s[path]
		st, err := os.Stat(path)
		if old == nil {
			if errors.Is(err, fs.ErrNotExist) {
				continue
			}
			if err := os.Remove(path); err != nil {
				failed = append(failed, name)
			} else {
				removed = append(removed, name)
			}
			continue
		}
		if err == nil && st.Mode().Perm() == old.mode {
			if now, err := os.ReadFile(path); err == nil && bytes.Equal(now, old.data) {
				continue
			}
		}
		err = os.WriteFile(path, old.data, old.mode)
		if err == nil {
			err = os.Chmod(path, old.mode)
		}
		if err != nil {
			failed = append(failed, name)
		} else {
			back = append(back, name)
		}
	}
	var out []string
	for _, l := range []struct {
		what  string
		files []string
	}{{"Put back: ", back}, {"Removed, because this run created it: ", removed}, {"COULD NOT be put back, check by hand: ", failed}} {
		if len(l.files) > 0 {
			out = append(out, l.what+strings.Join(l.files, ", "))
		}
	}
	if len(out) == 0 {
		return "No manifest or lock file was changed."
	}
	return strings.Join(out, "\n")
}
