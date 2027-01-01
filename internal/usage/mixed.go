package usage

import (
	"path/filepath"
	"regexp"
	"strings"

	"github.com/vulnesis/cli/internal/treesitter"
)

// scripts are the parts of a component file that are JavaScript or TypeScript.
var scripts = regexp.MustCompile(`(?is)<script\b([^>]*)>(.*?)</script\s*>`)

// frontmatter is the code at the start of an Astro file.
var frontmatter = regexp.MustCompile(`(?s)\A\s*---[ \t]*\r?\n(.*?)\n---`)

func isComponent(path string) bool {
	switch strings.ToLower(filepath.Ext(path)) {
	case ".vue", ".svelte", ".astro":
		return true
	}
	return false
}

// componentCode leaves only the code of a component file. The rest becomes spaces, so the lines keep their numbers.
func componentCode(path string, src []byte) (treesitter.LanguageID, []byte) {
	id, out := treesitter.LangTypeScript, make([]byte, len(src))
	for i, b := range src {
		if out[i] = ' '; b == '\n' {
			out[i] = b
		}
	}
	for _, m := range scripts.FindAllSubmatchIndex(src, -1) {
		copy(out[m[4]:m[5]], src[m[4]:m[5]])
		if attributes := strings.ToLower(string(src[m[2]:m[3]])); strings.Contains(attributes, "tsx") || strings.Contains(attributes, "jsx") {
			id = treesitter.LangTSX
		}
	}
	if strings.EqualFold(filepath.Ext(path), ".astro") {
		if m := frontmatter.FindSubmatchIndex(src); m != nil {
			copy(out[m[2]:m[3]], src[m[2]:m[3]])
		}
	}
	return id, out
}

// mention finds names that can be an import, in a file of a language that is not parsed.
type mention struct {
	family string
	names  *regexp.Regexp
}

var (
	quotedImport = regexp.MustCompile(`(?:\bfrom|\bimport|\brequire)\s*\(?\s*\\?["']([^"'\\\s]{1,200})`)
	quoted       = regexp.MustCompile(`"([^"\s]{1,200})"`)
	pythonImport = regexp.MustCompile(`\b(?:from|import|cimport)\s+([A-Za-z_][\w.]*(?:\s*,\s*[A-Za-z_][\w.]*)*)`)
	dotted       = regexp.MustCompile(`\b([A-Za-z_]\w*(?:\.\w+)+)`)
	rubyName     = regexp.MustCompile(`\b([A-Z]\w*(?:::[A-Z]\w*)*)|\brequire\s*\(?\s*["']([^"']{1,200})["']`)
	phpName      = regexp.MustCompile(`(\\?[A-Za-z_]\w*(?:\\[A-Za-z_]\w*)+)`)
)

// mentions are the files that are searched, not parsed. What they name is never shown: it only stops
// "no import seen", which would be wrong when the import stands in one of them.
var mentions = map[string]mention{
	".mdx": {familyJS, quotedImport}, ".coffee": {familyJS, quotedImport}, ".gjs": {familyJS, quotedImport}, ".gts": {familyJS, quotedImport},
	".html": {familyJS, quotedImport}, ".ejs": {familyJS, quotedImport}, ".marko": {familyJS, quotedImport},
	".ipynb": {familyPython, pythonImport}, ".pyx": {familyPython, pythonImport}, ".pxd": {familyPython, pythonImport},
	".templ": {familyGo, quoted},
	".kt":    {familyJava, dotted}, ".kts": {familyJava, dotted}, ".groovy": {familyJava, dotted}, ".scala": {familyJava, dotted},
	".clj": {familyJava, dotted}, ".jsp": {familyJava, dotted},
	".erb": {familyRuby, rubyName}, ".haml": {familyRuby, rubyName}, ".slim": {familyRuby, rubyName}, ".jbuilder": {familyRuby, rubyName},
	".rake": {familyRuby, rubyName}, ".ru": {familyRuby, rubyName},
	".phtml": {familyPHP, phpName}, ".inc": {familyPHP, phpName}, ".module": {familyPHP, phpName},
}

func mentionOf(path string) (mention, bool) {
	m, ok := mentions[strings.ToLower(filepath.Ext(path))]
	return m, ok
}

func readMentions(m mention, src []byte) *fileFacts {
	f, seen := &fileFacts{family: m.family, unparsed: true}, map[string]bool{}
	for _, found := range m.names.FindAllSubmatch(src, -1) {
		for _, group := range found[1:] {
			for _, name := range strings.Split(string(group), ",") {
				if name = strings.TrimSpace(name); name != "" && !seen[name] {
					seen[name] = true
					f.imports = append(f.imports, imported{spec: name})
				}
			}
		}
	}
	return f
}
