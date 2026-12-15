package scan

import (
	"bytes"
	"os"
	"strings"
	"unicode"

	"github.com/Vulnesis/vdb-sca-match/parse"
	"gopkg.in/yaml.v3"
)

// Workaround for vdb-sca-match v0.9.0 parse/local_extra.go: parseGithubActionsScoped
// (and the YAML half of parseCIFileScoped) passes a whole multi-line `run:` value
// to ParseInstallCommandPackages without splitting lines or stripping comments.
// Every token after an install command, through the end of the block, then
// becomes a package: `go install x\nrc=$?\nif [ $rc -ne 0 ]; then` yields
// pkg:golang/rc=$?, pkg:golang/if and pkg:golang/[, and `gem install brakeman\n
// brakeman -f sarif -o brakeman.sarif` yields pkg:gem/sarif and
// pkg:gem/brakeman.sarif. The same lines in a .sh file are parsed cleanly by
// ParseShellScriptPackages, which works line by line.
//
// The upstream fix is to run each `run:` value through ParseShellScriptPackages
// (line splitting, comment stripping, continuations) instead of
// ParseInstallCommandPackages. Until that ships, filterCommandPackages is the one
// place CI- and shell-derived packages enter the scan, cdx, license and analyze
// (they all read manifests through ParseManifestWithScope):
//
//   - In a YAML CI file, a command-derived package is kept only when the
//     line-oriented parser finds it too, in the raw file or in a decoded YAML
//     string (so a folded `run: >` block still counts).
//   - In every file, a command-derived package whose name no registry allows
//     (a shell keyword, punctuation, an assignment, a redirect, a comment, a
//     glob, a path or an unexpanded variable) is dropped.
func filterCommandPackages(filePath, manifestType string, pkgs []ScopedPackage) []ScopedPackage {
	hasCommand := false
	for _, p := range pkgs {
		if p.SourceType == SourceTypeCommand {
			hasCommand = true
			break
		}
	}
	if !hasCommand {
		return pkgs
	}
	var corroborated map[string]bool
	if manifestType == "github-actions.yml" || manifestType == "ci-pipeline" {
		if data, err := os.ReadFile(filePath); err == nil {
			corroborated = lineParsedCommandPackages(data, filePath)
		}
	}
	out := pkgs[:0:0]
	for _, p := range pkgs {
		if p.SourceType == SourceTypeCommand {
			if !plausibleCommandPackageName(p.Name) {
				continue
			}
			if corroborated != nil && !corroborated[commandPackageKey(p)] {
				continue
			}
		}
		out = append(out, p)
	}
	return out
}

func commandPackageKey(p ScopedPackage) string {
	return p.Ecosystem + "\x00" + p.Name + "\x00" + p.Version
}

// lineParsedCommandPackages is what the line-oriented shell parser finds in a
// CI file: over the raw text, and over every string value of every YAML
// document (a block scalar decodes to its real lines; a folded one to one line).
func lineParsedCommandPackages(data []byte, filePath string) map[string]bool {
	set := map[string]bool{}
	add := func(text []byte) {
		for _, p := range parse.ParseShellScriptPackages(text, filePath) {
			set[commandPackageKey(p)] = true
		}
	}
	add(data)
	dec := yaml.NewDecoder(bytes.NewReader(data))
	for {
		var doc yaml.Node
		if err := dec.Decode(&doc); err != nil {
			break // io.EOF, or a broken stream: Decode repeats the error forever
		}
		walkYAMLScalars(&doc, func(s string) { add([]byte(s)) })
	}
	return set
}

func walkYAMLScalars(n *yaml.Node, visit func(string)) {
	if n == nil {
		return
	}
	if n.Kind == yaml.ScalarNode {
		if n.Tag == "" || n.Tag == "!!str" {
			visit(n.Value)
		}
		return
	}
	for _, c := range n.Content {
		walkYAMLScalars(c, visit)
	}
}

var shellWords = map[string]bool{
	"if": true, "then": true, "else": true, "elif": true, "fi": true,
	"for": true, "while": true, "until": true, "do": true, "done": true,
	"case": true, "esac": true, "in": true, "function": true, "select": true,
	"[": true, "]": true, "[[": true, "]]": true, "!": true, "{": true, "}": true,
}

// plausibleCommandPackageName rejects tokens that no package registry accepts
// as a name, so they can only be shell syntax that the install-command parser
// read past.
func plausibleCommandPackageName(name string) bool {
	if name == "" || shellWords[name] {
		return false
	}
	if strings.ContainsAny(name, " \t=<>|;&`$*?{}(),\"'") {
		return false // assignment, redirect, pipe, glob, substitution, list, quote
	}
	switch name[0] {
	case '#', '-', '.', '/', '~', '!', '[', ']':
		return false // comment, flag, relative or absolute path, test bracket
	}
	if strings.HasSuffix(name, ":") {
		return false
	}
	for _, r := range name {
		if unicode.IsLetter(r) {
			return true
		}
	}
	return false // only digits and punctuation: "0", "./...", "#"
}
