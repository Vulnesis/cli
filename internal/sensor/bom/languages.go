package bom

import (
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	cyclonedx "github.com/Vulnetix/vdb-cyclonedx"

	"github.com/vulnesis/cli/internal/binpkg"
)

// languagePackage is a package of a language's own package manager. file is its
// record on disk, which tells whether an OS package installed it: those are in
// the list already.
type languagePackage struct {
	cyclonedx.SBOMPackage

	file string
}

// languagePackages reads what pip, npm, gem, Composer and .NET installed for the
// whole system, and with homes what people installed for themselves. Packages in
// project folders are not read: a repository scan covers those.
func languagePackages(root string, homes []string) []languagePackage {
	var out []languagePackage
	add := func(eco, name, version, file, license, homepage string) {
		if name == "" || version == "" {
			return
		}
		p := languagePackage{file: file, SBOMPackage: cyclonedx.SBOMPackage{
			Type: "library", Name: name, Version: version, Ecosystem: eco, Scope: "production",
			Purl: partPurl(binpkg.Package{Name: name, Version: version, Ecosystem: eco}), SourceType: "installed", InstalledPath: filepath.ToSlash(filepath.Dir(file)),
			Evidence: []cyclonedx.SBOMEvidence{{Method: "installed-package", Locator: file, Confidence: "high"}},
		}}
		if license != "" && len(license) < 100 {
			p.Licenses = []string{license}
		}
		addRef(&p.SBOMPackage, "website", homepage)
		if src := repositoryOf(homepage); src != "" {
			addRef(&p.SBOMPackage, "vcs", src)
		}
		out = append(out, p)
	}
	dirs := func(patterns ...string) []string {
		var found []string
		for _, p := range patterns {
			m, _ := filepath.Glob(under(root, p))
			found = append(found, m...)
		}

		return found
	}

	py := []string{"usr/lib/python3*/site-packages", "usr/lib/python3*/dist-packages", "usr/lib/python3/dist-packages", "usr/lib64/python3*/site-packages", "usr/local/lib/python3*/site-packages", "usr/local/lib/python3*/dist-packages", "usr/local/lib64/python3*/site-packages"}
	npm := []string{"usr/lib/node_modules", "usr/local/lib/node_modules"}
	gems := []string{"usr/lib/ruby/gems/*/specifications", "usr/local/lib/ruby/gems/*/specifications", "usr/share/gems/specifications", "var/lib/gems/*/specifications"}
	composer := []string{"usr/local/share/composer/vendor/composer/installed.json"}
	dotnet := []string{"usr/share/dotnet/shared", "usr/lib/dotnet/shared", "usr/local/share/dotnet/shared", "opt/dotnet/shared"}
	for _, h := range homes {
		h = strings.TrimPrefix(h, "/")
		py = append(py, h+"/.local/lib/python3*/site-packages")
		npm = append(npm, h+"/.npm-global/lib/node_modules", h+"/.local/lib/node_modules")
		gems = append(gems, h+"/.local/share/gem/ruby/*/specifications", h+"/.gem/ruby/*/specifications")
		composer = append(composer, h+"/.config/composer/vendor/composer/installed.json", h+"/.composer/vendor/composer/installed.json")
	}

	for _, dir := range dirs(py...) {
		for _, pattern := range []string{"*.dist-info/METADATA", "*.egg-info/PKG-INFO", "*.egg-info"} {
			files, _ := filepath.Glob(filepath.Join(dir, pattern))
			for _, f := range files {
				if info, err := os.Stat(f); err != nil || !info.Mode().IsRegular() {
					continue
				}
				var name, version, license, home string
				inHeader := true
				eachLine(f, func(line string) {
					if line == "" {
						inHeader = false
					}
					k, v, ok := strings.Cut(line, ": ")
					if !inHeader || !ok {
						return
					}
					switch k {
					case "Name":
						name = strings.ToLower(strings.ReplaceAll(v, "_", "-"))
					case "Version":
						version = v
					case "License", "License-Expression":
						license = v
					case "Home-page":
						home = v
					}
				})
				add("pypi", name, version, "/"+binpkg.RelativePath(root, f), license, home)
			}
		}
	}
	for _, dir := range dirs(npm...) {
		_ = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || d.Name() != "package.json" {
				return nil
			}
			// A package is node_modules/<name> or node_modules/@scope/<name>; deeper
			// package.json files mark a module's folders and test data.
			parent := filepath.Base(filepath.Dir(filepath.Dir(p)))
			if parent != "node_modules" && !strings.HasPrefix(parent, "@") {
				return nil
			}
			var doc struct {
				Name, Version, Homepage string
				License                 any
			}
			if json.Unmarshal([]byte(readSmall(p)), &doc) == nil {
				license, _ := doc.License.(string)
				add("npm", doc.Name, doc.Version, "/"+binpkg.RelativePath(root, p), license, doc.Homepage)
			}

			return nil
		})
	}
	for _, dir := range dirs(gems...) {
		specs, _ := filepath.Glob(filepath.Join(dir, "*.gemspec"))
		for _, f := range specs {
			name, version := splitGem(strings.TrimSuffix(filepath.Base(f), ".gemspec"))
			add("gem", name, version, "/"+binpkg.RelativePath(root, f), "", "")
		}
	}
	for _, f := range dirs(composer...) {
		var doc struct {
			Packages []struct {
				Name, Version string
				License       []string
				Source        struct{ URL string }
			}
		}
		if json.Unmarshal([]byte(readSmall(f)), &doc) == nil {
			for _, p := range doc.Packages {
				add("composer", p.Name, strings.TrimPrefix(p.Version, "v"), "/"+binpkg.RelativePath(root, f), first(p.License), strings.TrimSuffix(p.Source.URL, ".git"))
			}
		}
	}
	for _, dir := range dirs(dotnet...) {
		versions, _ := filepath.Glob(filepath.Join(dir, "*", "*"))
		for _, v := range versions {
			add("nuget", filepath.Base(filepath.Dir(v)), filepath.Base(v), "/"+binpkg.RelativePath(root, v)+"/.version", "", "")
		}
	}

	return out
}

// splitGem reads "nokogiri-1.16.2-x86_64-linux": the version starts at the first
// part after the name that begins with a digit.
func splitGem(s string) (string, string) {
	parts := strings.Split(s, "-")
	for i := 1; i < len(parts); i++ {
		if parts[i] != "" && parts[i][0] >= '0' && parts[i][0] <= '9' {
			return strings.Join(parts[:i], "-"), parts[i]
		}
	}

	return "", ""
}
