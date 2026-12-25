package purl

import (
	"regexp"
	"strings"
)

// Identity is the package a purl names, spelled one way: its type, its whole name
// (scope, group or namespace included) and its version. Two purls of one package
// have the same Identity, also when one of them writes the slashes of the name as
// %2F, as this CLI's own documents do. Qualifiers and the subpath are left out.
type Identity struct{ Type, Name, Version string }

// typeAliases maps the names this CLI has for an ecosystem to the purl type that
// other tools write, where the two differ.
var typeAliases = map[string]string{
	"github-actions": "github",
	"arch":           "alpm",
	"cabal":          "hackage",
	"stack":          "hackage",
}

var pypiSeparators = regexp.MustCompile(`[-_.]+`)

// IdentityOf reads the Identity of a purl, or reports that it names no package.
func IdentityOf(raw string) (Identity, bool) {
	p, err := Parse(raw)
	if err != nil {
		return Identity{}, false
	}
	id := Identity{Type: p.Type, Name: p.Name, Version: p.Version}
	if alias, ok := typeAliases[id.Type]; ok {
		id.Type = alias
	}
	if p.Namespace != "" {
		id.Name = p.Namespace + "/" + p.Name
	}
	switch id.Type {
	case "npm":
		// Case counts in npm. An older CLI wrote the scope without its "@".
		if strings.Contains(id.Name, "/") && !strings.HasPrefix(id.Name, "@") {
			id.Name = "@" + id.Name
		}
	case "maven":
		id.Name = strings.ReplaceAll(id.Name, ":", "/")
	case "pypi":
		id.Name = pypiSeparators.ReplaceAllString(strings.ToLower(id.Name), "-")
	case "golang":
		// Case counts in a module path too.
		id.Version = strings.TrimPrefix(id.Version, "v")
	default:
		id.Name = strings.ToLower(id.Name)
	}
	return id, true
}

// Unversioned is the same package without its version.
func (i Identity) Unversioned() Identity {
	i.Version = ""
	return i
}

// SystemPackage reports whether the package is one of an operating system, whose
// name starts with its distribution when that is known.
func (i Identity) SystemPackage() bool {
	switch i.Type {
	case "deb", "rpm", "apk", "alpm":
		return true
	}
	return false
}
