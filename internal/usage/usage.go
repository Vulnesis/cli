// Package usage says how far a project's own code goes towards the vulnerable part of a package:
// whether a source file imports the package, and whether such a file calls the vulnerable function.
//
// It does not follow a path from an entry point, so it never says that code can be reached. And it
// never says that a finding does not matter: a package can be loaded by a framework, by
// configuration or by another package, and none of those are imports in this project.
package usage

import (
	"context"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strings"
	"sync"
	"unicode"

	"github.com/vulnesis/cli/internal/reachability"
	"github.com/vulnesis/cli/internal/treesitter"
)

// Level is how far the project's own code goes. A higher one is stronger.
type Level int

const (
	// NotChecked: imports of this ecosystem cannot be tied to packages, or no source file of it was read.
	NotChecked Level = iota
	// NoImport: source files were read, and none imports the package.
	NoImport
	// Imported: a source file imports the package.
	Imported
	// MethodNamed: a file that imports the package calls a method with the name of the vulnerable
	// one, on a value whose type is not known.
	MethodNamed
	// FunctionCalled: the vulnerable function is called on the package itself, or imported from it by name.
	FunctionCalled
)

func (l Level) String() string {
	return [...]string{"not-checked", "no-import", "imported", "method-named", "function-called"}[l]
}

// Site is a place in the project's code.
type Site struct {
	File string `json:"file"`
	Line int    `json:"line"`
	Name string `json:"name"`
}

// Target is one package with the functions that a record names as vulnerable.
type Target struct {
	ID        string
	Ecosystem string
	Package   string
	Functions []string
}

// Result is what was found for one target.
type Result struct {
	Level Level  `json:"-"`
	Sites []Site `json:"sites,omitempty"`
}

// maxSites bounds the places that one result names.
const maxSites = 5

// maxFileSize leaves out generated and bundled files.
const maxFileSize = 1 << 20

// maxSearchedSize is for files that are only searched: a notebook also holds its pictures.
const maxSearchedSize = 16 << 20

// skipped are folders that hold other people's code or build output.
var skipped = map[string]bool{
	".git": true, "node_modules": true, "vendor": true, ".venv": true, "venv": true, "env": true, "__pycache__": true,
	".tox": true, ".gradle": true, ".idea": true, ".vscode": true,
	".next": true, ".nuxt": true, "coverage": true, ".cache": true, "bower_components": true, "site-packages": true,
}

// Analyze reads the source files under root once and answers every target, by its ID.
func Analyze(ctx context.Context, root string, targets []Target) (map[string]Result, error) {
	files, err := sourceFiles(ctx, root)
	if err != nil {
		return nil, err
	}
	facts, namespaces := readAll(ctx, root, files), composerNamespaces(root)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	read := map[string]bool{}
	for _, f := range facts {
		if f != nil && !f.unparsed {
			read[f.family] = true
		}
	}
	out := make(map[string]Result, len(targets))
	for _, t := range targets {
		out[t.ID] = judge(t, facts, read, namespaces)
	}
	return out, nil
}

// isBuildOutput: target, build and dist are ordinary names of source folders too, unless a build file stands beside them.
func isBuildOutput(dir string) bool {
	var by []string
	switch filepath.Base(dir) {
	case "target":
		by = []string{"Cargo.toml", "pom.xml", "build.sbt"}
	case "build", "dist":
		by = []string{"package.json", "build.gradle", "build.gradle.kts", "pyproject.toml", "setup.py", "composer.json"}
	}
	for _, name := range by {
		if _, err := os.Stat(filepath.Join(filepath.Dir(dir), name)); err == nil {
			return true
		}
	}
	return false
}

func sourceFiles(ctx context.Context, root string) ([]string, error) {
	var files []string
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err != nil {
			return nil // what cannot be read is left out
		}
		if d.IsDir() {
			if p != root && (skipped[d.Name()] || isBuildOutput(p)) {
				return filepath.SkipDir
			}
			return nil
		}
		limit := int64(maxFileSize)
		if languages[treesitter.LanguageForPath(p)] == nil && !isComponent(p) {
			if _, ok := mentionOf(p); !ok {
				return nil
			}
			limit = maxSearchedSize
		}
		if !d.Type().IsRegular() || strings.HasSuffix(p, ".min.js") {
			return nil
		}
		if info, err := d.Info(); err != nil || info.Size() == 0 || info.Size() > limit {
			return nil
		}
		files = append(files, p)
		return nil
	})
	sort.Strings(files)
	return files, err
}

func readAny(ctx context.Context, engine *reachability.Engine, path string, src []byte) *fileFacts {
	id := treesitter.LanguageForPath(path)
	if isComponent(path) {
		id, src = componentCode(path, src)
	} else if m, ok := mentionOf(path); ok && languages[id] == nil {
		return readMentions(m, src)
	}
	return readFile(ctx, engine, id, src)
}

func readAll(ctx context.Context, root string, files []string) []*fileFacts {
	engine, facts := reachability.NewEngine(), make([]*fileFacts, len(files))
	next := make(chan int)
	var wg sync.WaitGroup
	for range max(1, min(runtime.GOMAXPROCS(0), 8)) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range next {
				src, err := os.ReadFile(files[i]) // #nosec G304 -- a file of the project that is scanned
				if err != nil {
					continue
				}
				f := readAny(ctx, engine, files[i], src)
				if rel, err := filepath.Rel(root, files[i]); err == nil && f != nil {
					f.path = filepath.ToSlash(rel)
				}
				facts[i] = f
			}
		}()
	}
	for i := range files {
		if ctx.Err() != nil {
			break
		}
		next <- i
	}
	close(next)
	wg.Wait()
	return facts
}

func judge(t Target, facts []*fileFacts, read map[string]bool, namespaces map[string][]string) Result {
	family, match, known := matcher(t.Ecosystem, t.Package, namespaces)
	if match == nil || !read[family] {
		return Result{Level: NotChecked}
	}
	functions := parseFunctions(t.Functions)
	answers := map[string]bool{} // the same few imports stand in thousands of files
	matches := func(spec string) bool {
		yes, asked := answers[spec]
		if !asked {
			yes = match(spec)
			answers[spec] = yes
		}
		return yes
	}
	best := Result{Level: NoImport}
	if !known {
		best.Level = NotChecked
	}
	add := func(l Level, s Site) {
		if l > best.Level {
			best = Result{Level: l}
		}
		if l == best.Level && len(best.Sites) < maxSites {
			best.Sites = append(best.Sites, s)
		}
	}
	mentioned := false
	for _, f := range facts {
		if f == nil || f.family != family {
			continue
		}
		if f.unparsed {
			mentioned = mentioned || slices.ContainsFunc(f.imports, func(im imported) bool { return matches(im.spec) })
			continue
		}
		modules, names, values := map[string]bool{}, map[string]string{}, map[string]string{}
		first := 0
		for _, im := range f.imports {
			if !matches(im.spec) {
				continue
			}
			if first == 0 {
				first = im.line
			}
			switch {
			case im.name != "": // `import {name as local}`: the function itself, or a class of the package
				names[im.local] = im.name
			case im.local != "":
				modules[im.local] = true
			}
		}
		if first == 0 {
			continue
		}
		add(Imported, Site{File: f.path, Line: first, Name: t.Package})
		for _, v := range f.values {
			switch from, named := names[v.class]; {
			case v.module != "" && modules[v.module]:
				values[v.name] = v.class
			case v.module == "" && named:
				values[v.name] = from
			case family == familyDotNet:
				values[v.name] = v.class
			case v.module == "" && modules[v.class]:
				values[v.name] = "" // the package is the class: new AdmZip()
			}
		}
		for _, c := range f.calls {
			for _, fn := range functions {
				if l := called(c, fn, modules, names, values, family == familyDotNet); l > Imported {
					add(l, Site{File: f.path, Line: c.line, Name: fn.full})
					break
				}
			}
		}
	}
	if mentioned && best.Level == NoImport {
		best.Level = NotChecked
	}
	return best
}

// otherClass says that a.B is called on, and that B is a class but not the owner.
func otherClass(receiver, owner string) bool {
	at := strings.LastIndexAny(receiver, ".:")
	if owner == "" || at < 0 {
		return false
	}
	last := receiver[at+1:]
	return last != "" && last != owner && unicode.IsUpper([]rune(last)[0]) && !strings.ContainsAny(last, "([")
}

// called says how sure it is that a call in a file that imports the package is one of fn.
func called(c call, fn function, modules map[string]bool, names, values map[string]string, namespaced bool) Level {
	root := c.receiver
	if i := strings.IndexAny(root, ".:([-"); i >= 0 {
		root = root[:i]
	}
	if root == "" {
		// foo() where foo, or a class that is made with it, was imported by that name.
		if from, ok := names[c.name]; ok && (from == fn.last && fn.owner == "" || from == fn.owner && fn.isConstructor()) {
			return FunctionCalled
		}
		// lodash() itself, when the record names the package as the function.
		if modules[c.name] && fn.owner == "" && fn.last == c.name {
			return FunctionCalled
		}
		return NotChecked
	}
	if c.name != fn.last {
		// new pkg.Class()
		if modules[root] && fn.isConstructor() && c.name == fn.owner {
			return FunctionCalled
		}
		return NotChecked
	}
	if modules[root] && !c.method && !otherClass(c.receiver, fn.owner) {
		return FunctionCalled
	}
	if from, ok := names[root]; ok && (fn.owner == from || fn.owner == "" && !common[fn.last] && !fn.isConstructor()) {
		return FunctionCalled // Class.method() of an imported class
	}
	// Class.Method() in .NET: a using brings in all classes of the package without naming them.
	if namespaced && root == c.receiver && fn.owner != "" && (root == fn.owner || values[root] == fn.owner) {
		return FunctionCalled
	}
	// zip.extractAllTo() where zip was made with the package
	if class, ok := values[root]; ok && root == c.receiver && (class == "" || fn.owner == "" || class == fn.owner) && (fn.owner != "" || !common[fn.last]) {
		return FunctionCalled
	}
	// value.method(): not for names that everything has, or short ones, or a constructor: every super() calls one.
	if !common[fn.last] && !fn.isConstructor() && (fn.owner != "" || len(fn.last) >= 6) {
		return MethodNamed
	}
	return NotChecked
}
