package fix

import (
	"fmt"
	"path/filepath"
	"slices"
	"strings"
)

// SelectManifests keeps the plans of the one manifest that was asked for: its path below root
// or its absolute path. A bare file name counts when exactly one of the scanned files has it.
func SelectManifests(plans []FixCandidate, manifest, root string, files []string) ([]FixCandidate, error) {
	if manifest == "" {
		return plans, nil
	}
	all := append([]string(nil), files...)
	for _, p := range plans {
		all = append(all, p.SourceFile)
	}
	want := filepath.Clean(manifest)
	if rel, err := filepath.Rel(root, want); err == nil && filepath.IsAbs(want) {
		want = rel
	}
	var named []string
	exact := false
	for _, f := range all {
		f = filepath.Clean(f)
		exact = exact || f == want
		if filepath.Base(f) == manifest && !slices.Contains(named, f) {
			named = append(named, f)
		}
	}
	if !exact && len(named) > 1 {
		slices.Sort(named)
		return nil, fmt.Errorf("--sca-autofix-manifest %q matches several files; name one of them: %s", manifest, strings.Join(named, ", "))
	}
	if !exact && len(named) == 1 {
		want = named[0]
	}
	var out []FixCandidate
	for _, p := range plans {
		if filepath.Clean(p.SourceFile) == want {
			out = append(out, p)
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("--sca-autofix-manifest %q did not match any fixable finding", manifest)
	}
	return out, nil
}
