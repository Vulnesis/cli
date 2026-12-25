package fix

import (
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	manifest "github.com/Vulnesis/vdb-manifest"
	"github.com/vulnesis/cli/internal/scan"
)

// edits are the new texts of manifests by path. They are written when all of them are known.
type edits map[string]string

// Apply makes the manifest edits of all plans, or none when one of them cannot be made. Run
// also puts files back when a write or an install fails.
func Apply(root string, plans []FixCandidate) error {
	e := edits{}
	for i, p := range plans {
		if p.Skipped || p.TargetVer == "" {
			continue
		}
		alone := edits{} // two plans can make the same edit
		if err := alone.add(root, p); err != nil {
			return err
		}
		if err := e.add(root, p); err != nil {
			return err
		}
		plans[i].NotEdited = !alone.change()
	}
	for _, path := range slices.Sorted(maps.Keys(e)) {
		if err := rewrite(path, []byte(e[path])); err != nil {
			return err
		}
	}
	return nil
}

// change reports whether an edit differs from the file on disk.
func (e edits) change() bool {
	for path, text := range e {
		if data, err := os.ReadFile(path); err != nil || string(data) != text {
			return true
		}
	}
	return false
}

// text is the manifest as the edits so far leave it.
func (e edits) text(path string) (string, error) {
	if text, ok := e[path]; ok {
		return text, nil
	}
	data, err := os.ReadFile(path)
	return string(data), err
}

func (e edits) add(root string, p FixCandidate) error {
	path := filepath.Join(root, p.SourceFile)
	switch p.Method {
	case MethodParentUpdate:
		// No manifest edit: a Safe-Harbour child already satisfies the
		// parent's declared range, so the install command re-resolves it.
		return nil
	case MethodParentUpgrade:
		// Bump the direct parent's declared range so the lockfile re-resolves
		// the vulnerable child to a safe version.
		if p.ParentName == "" || p.ParentTarget == "" {
			return fmt.Errorf("no parent version is known that brings %s %s in %s", p.PackageName, p.TargetVer, p.SourceFile)
		}
		p.PackageName, p.TargetVer = p.ParentName, p.ParentTarget
	case MethodOverride:
		return e.pin(path, p)
	}
	text, err := e.text(path)
	if err != nil {
		return err
	}
	if next, found := editManifest(text, p); found {
		e[path] = next
		return nil
	}
	found, err := e.addToMembers(path, p)
	if err != nil || found {
		return err
	}
	if p.Method == MethodParentUpgrade && p.commandNames(p.PackageName) {
		return nil
	}
	return fmt.Errorf("%w: could not locate %s in %s for autofix edit", errNotStated, p.PackageName, p.SourceFile)
}

var errNotStated = errors.New("no version to change")

// SkipUneditable marks the plans whose manifest edit cannot be made, so that the other fixes go
// on. It writes nothing.
func SkipUneditable(root string, plans []FixCandidate) []FixCandidate {
	out := slices.Clone(plans)
	for i, p := range out {
		if p.Skipped || p.TargetVer == "" {
			continue
		}
		err := edits{}.add(root, p)
		if err == nil {
			continue
		}
		why := err.Error()
		if errors.Is(err, errNotStated) {
			why = fmt.Sprintf("%s does not state a version of %s that fix can change (it may come from a property, a BOM or a workspace): set %s to %s by hand and install",
				p.SourceFile, p.PackageName, p.PackageName, p.TargetVer)
		}
		out[i].Skipped, out[i].SkipReason, out[i].Command = true, why, ""
	}
	return out
}

// addToMembers applies a version edit to the workspace members that
// declare the package, when the manifest a finding maps to is a JavaScript
// workspace root. A monorepo's findings come from its one lockfile, at the
// root, but a dependency is declared by the member that uses it; the root
// package.json often declares nothing. The install still runs at the root,
// which is where npm, yarn, pnpm and bun re-resolve every member. Reports
// whether a member declares it.
func (e edits) addToMembers(path string, p FixCandidate) (bool, error) {
	if filepath.Base(path) != "package.json" {
		return false, nil
	}
	found := false
	for _, member := range scan.NpmWorkspaceMemberManifests(filepath.Dir(path)) {
		text, err := e.text(member)
		if err != nil {
			return false, err
		}
		if next, ok := manifest.EditManifestText("package.json", text, p.PackageName, p.TargetVer); ok {
			e[member] = next
			found = true
		}
	}
	return found, nil
}

// pin forces the safe version of a transitive package:
//
//	npm family  → package.json: "overrides" (npm, bun), "pnpm": { "overrides" }
//	              or "resolutions" (yarn)
//	go, cargo   → no manifest edit; the install command (`go get …@safe && go mod
//	              tidy`, `cargo update -p … --precise safe`) performs the pin
//	pypi        → pin/append the child in requirements.txt (or pyproject)
//	maven       → add a <dependencyManagement> pin in pom.xml
//	composer    → add the child to "require" in composer.json
//	rubygems    → pin/append a gem entry in the Gemfile
//
// Where no pin can be written, a command that updates the package by name will do
// (`poetry update <name>`).
func (e edits) pin(path string, p FixCandidate) error {
	eco := strings.ToLower(p.Ecosystem)
	if eco == "golang" || eco == "cargo" {
		return nil
	}
	if eco == "npm" {
		path = filepath.Join(filepath.Dir(path), "package.json")
	}
	text, err := e.text(path)
	if err != nil {
		return err
	}
	if eco == "npm" {
		next, err := npmOverrides(text, path, p.PackageManager, map[string]string{p.PackageName: p.TargetVer})
		if err == nil {
			e[path] = next
		}
		return err
	}
	next, pinned := pinTransitive(text, p)
	if pinned {
		e[path] = next
	} else if !p.commandNames(p.PackageName) {
		return fmt.Errorf("could not pin %s in %s for autofix edit", p.PackageName, p.SourceFile)
	}
	return nil
}

// commandNames reports whether the command itself updates the package, with or without an edit.
func (c FixCandidate) commandNames(name string) bool {
	return slices.ContainsFunc(strings.Fields(c.Command), func(arg string) bool {
		return arg == name || strings.HasPrefix(arg, name+"@")
	})
}

// editManifest applies a direct version bump to one manifest's text. The
// writers live in github.com/Vulnesis/vdb-manifest.
func editManifest(content string, p FixCandidate) (string, bool) {
	return manifest.EditManifestText(p.SourceFile, content, p.PackageName, p.TargetVer)
}

// ApplyOverride pins one transitive package, see edits.pin.
func ApplyOverride(root string, p FixCandidate) error {
	p.Method = MethodOverride
	return Apply(root, []FixCandidate{p})
}

// pinTransitive forces the resolver to select the safe child version by editing
// the manifest with the ecosystem's pin mechanism, through the shared writers in
// github.com/Vulnesis/vdb-manifest. Returns (content, false) when no edit
// applies (the install command remains the fallback).
func pinTransitive(content string, p FixCandidate) (string, bool) {
	file := p.SourceFile
	if file == "" {
		return content, false
	}
	out, skipped, err := manifest.Apply(map[string]string{file: content}, []manifest.Change{{
		Name:           p.PackageName,
		Ecosystem:      p.Ecosystem,
		From:           p.CurrentVer,
		To:             p.TargetVer,
		Method:         manifest.MethodOverride,
		File:           file,
		PackageManager: p.PackageManager,
	}})
	if err != nil || len(skipped) > 0 {
		return content, false
	}
	return out[file], true
}

// npmOverrides merges the given name→version pins into the text of the package.json at path,
// in the override style of the package manager. Shared by the planned override
// path and the npm peer-conflict install retry. The edit is made on the text, so
// the file's formatting is kept.
func npmOverrides(text, path, pm string, pins map[string]string) (string, error) {
	file := filepath.Base(path)
	names := make([]string, 0, len(pins))
	for name, ver := range pins {
		if name != "" && ver != "" {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	changes := make([]manifest.Change, 0, len(names))
	for _, name := range names {
		changes = append(changes, manifest.Change{
			Name: name, Ecosystem: "npm", To: pins[name],
			Method: manifest.MethodOverride, File: file, PackageManager: pm,
		})
	}
	out, skipped, err := manifest.Apply(map[string]string{file: text}, changes)
	if err != nil {
		return "", err
	}
	if len(skipped) > 0 {
		return "", fmt.Errorf("could not write override for %s in %s: %s", skipped[0].Change.Name, path, skipped[0].Reason)
	}
	return out[file], nil
}

// EditManifestText applies a version bump to manifest content and returns the
// rewritten text, reporting whether anything changed.
//
// The file-based Apply path exists for the CLI, which owns the working tree.
// The language server does not: it holds the editor's unsaved buffer and must
// hand back a text edit for the editor to apply, so that the change lands in
// the user's undo history and cannot race a concurrent edit. Both go through
// the same per-ecosystem rewriters, so a fix suggested in the editor is the one
// `vulnesis fix` would have written.
func EditManifestText(content string, p FixCandidate) (string, bool) {
	return editManifest(content, p)
}
