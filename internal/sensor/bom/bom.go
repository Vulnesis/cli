// Package bom lists the software of a host with where it came from, and writes
// it as a CycloneDX bill of materials (SBOM).
//
// Only software that is installed or running is listed. A package manager's
// cache and its repository lists are evidence about a component (its registry,
// the hash and signature of its archive, its source repository), never a
// component of their own.
//
// Every path is read under a root, "/" on a host and a directory in tests.
// Nothing is started, and nothing is fetched: what the host's own files do not
// say is left out, not guessed.
package bom

import (
	"fmt"
	"maps"
	"path/filepath"
	"slices"
	"strings"

	cyclonedx "github.com/Vulnetix/vdb-cyclonedx"

	"github.com/vulnesis/cli/internal/binpkg"
	"github.com/vulnesis/cli/internal/sysinv"
)

// Properties of a component that CycloneDX has no field for.
const (
	// PropRegistry names the repository the package came from ("extra",
	// "bookworm/main", "aur").
	PropRegistry = "vulnesis:host/registry"
	// PropPackager is who built the package.
	PropPackager = "vulnesis:host/packager"
	// PropSignature says what is known about the signature: see the Signature
	// constants.
	PropSignature = "vulnesis:host/signature"
	// PropHashOf says what the component's hash is taken of: "archive", "file", or
	// "package-header" (rpm), which names the digest of the package's content.
	PropHashOf = "vulnesis:host/hash-of"
	// PropCommit is the source commit the software was built from.
	PropCommit = "vulnesis:host/commit"
	// PropRuns is where a program was seen that is not a file of the host:
	// "memory", "deleted-file", "temporary-file", "unreadable-file" or "container".
	PropRuns = "vulnesis:host/runs-from"
	// PropTEI is the Transparency Exchange identifier of the package.
	PropTEI = "vulnesis:tea/tei"
)

// What is known about a signature.
const (
	// SignatureChecked: the package manager checked it when it installed the
	// package, or checked the signed list that holds the archive's hash.
	SignatureChecked = "checked-by-package-manager"
	// SignaturePresent: there is a signature, and nothing says it was checked.
	SignaturePresent = "present-not-checked"
	SignatureNone    = "none"
)

// teiDomain and swidDomain name who issues the identifiers.
const issuerDomain = "vulnes.is"

// Options is how a host is read.
type Options struct {
	// Root is the host's filesystem, "/" when empty.
	Root string
	// UserPrograms reads the program folders and package build folders of the
	// people on the host (~/.local/bin, ~/go/bin, ~/.cache/yay). Documents and
	// projects are never read.
	UserPrograms bool
	// Hashes keeps file hashes between two reads. Nil reads every file again.
	Hashes *HashCache
	// Checks are the results of comparing running files in earlier reads.
	Checks map[string]string
	// Programs are programs seen running that no folder read here holds.
	Programs []Program
}

// Result is one read of a host.
type Result struct {
	Inventory cyclonedx.SBOMInventory
	Distro    sysinv.Distro
	// Warnings name what could not be read. Complete is false when a package
	// database is among it: the list then says nothing about what is gone.
	Warnings []string
	Complete bool
	// Checks is to be given to the next read.
	Checks map[string]string
}

// maxComponents bounds a document. A host above it gets a warning, and its list
// is not complete.
const maxComponents = 40000

// Collect reads the host.
func Collect(o Options) Result {
	if o.Root == "" {
		o.Root = "/"
	}
	if o.Hashes == nil {
		o.Hashes = NewHashCache(nil)
	}
	sys := sysinv.Collect(o.Root)
	res := Result{Distro: sys.Distro, Warnings: slices.Clone(sys.Warnings), Complete: len(sys.Warnings) == 0}
	homes := []string(nil)
	if o.UserPrograms {
		homes = homeDirs(o.Root)
	}

	pkgs := osPackages(o.Root, sys, homes)
	res.Checks = verifyRunning(o.Root, pkgs, o.Hashes, o.Checks)
	programs := slices.Concat(folderPrograms(o.Root, homes), o.Programs)
	langs := languagePackages(o.Root, homes)

	// Which of the files a package installed. Asked once for all of them,
	// because every answer reads the file lists of the whole host.
	want := map[string]bool{}
	for _, p := range programs {
		addTwins(want, p.File)
	}
	for _, l := range langs {
		addTwins(want, l.file)
	}
	owned := binpkg.BuildOwnerIndexFor(o.Root, want)

	pkgs = append(pkgs, otherManagers(o.Root, homes)...)
	for _, l := range langs {
		if _, ok := owned[l.file]; !ok {
			pkgs = append(pkgs, l.SBOMPackage)
		}
	}
	attachSWID(o.Root, pkgs)

	var deps []cyclonedx.SBOMDependency
	parts := map[string]cyclonedx.SBOMPackage{}
	seen := map[string]bool{}
	for _, p := range programs {
		// A program that runs can be one that a folder links to.
		if isOwned(owned, p.File) || seen[p.Path] || (p.File != "" && seen["file:"+p.File]) {
			continue
		}
		c, in, ok := p.component(o.Root, o.Hashes)
		if !ok {
			continue
		}
		seen[p.Path] = true
		seen["file:"+p.File] = true
		pkgs = append(pkgs, c)
		dep := cyclonedx.SBOMDependency{Ref: c.BOMRef}
		for _, q := range in {
			if _, known := parts[q.BOMRef]; !known {
				parts[q.BOMRef] = q
			}
			dep.DependsOn = append(dep.DependsOn, q.BOMRef)
		}
		if len(dep.DependsOn) > 0 {
			deps = append(deps, dep)
		}
	}
	for _, ref := range slices.Sorted(maps.Keys(parts)) {
		pkgs = append(pkgs, parts[ref])
	}
	for i := range pkgs {
		identify(&pkgs[i])
	}
	slices.SortStableFunc(pkgs, func(a, b cyclonedx.SBOMPackage) int { return strings.Compare(a.BOMRef, b.BOMRef) })
	if len(pkgs) > maxComponents {
		res.Warnings = append(res.Warnings, fmt.Sprintf("the host has %d pieces of software, and the list holds the first %d", len(pkgs), maxComponents))
		res.Complete = false
		pkgs = pkgs[:maxComponents]
	}
	res.Inventory = cyclonedx.SBOMInventory{Packages: pkgs, Dependencies: deps}

	return res
}

// Render writes the list as a validated CycloneDX document.
func Render(r Result, hostname, version, now string) ([]byte, error) {
	return cyclonedx.BuildSBOM(r.Inventory, cyclonedx.SBOMOptions{
		ToolName: "vulnesis-sensor", ToolVersion: version, GeneratedAt: now,
		Project: &cyclonedx.AIBOMProject{Name: hostname, Version: r.Distro.PrettyName, Description: "Monitored host"},
	})
}

// identify gives a component its reference, and the identifiers that follow from
// its package URL.
func identify(p *cyclonedx.SBOMPackage) {
	if p.BOMRef == "" {
		p.BOMRef = p.Purl
	}
	if p.Purl == "" {
		return
	}
	if p.SWID == nil {
		if p.SWID = cyclonedx.GeneratedSWID(issuerDomain, p.Name, p.Version, p.Purl); p.SWID != nil {
			p.SWIDOrigin = cyclonedx.SWIDGenerated
		}
	}
	setProp(p, PropTEI, "urn:tei:purl:"+issuerDomain+":"+p.Purl)
}

func setProp(p *cyclonedx.SBOMPackage, name, value string) {
	if value == "" {
		return
	}
	if p.Properties == nil {
		p.Properties = map[string]string{}
	}
	p.Properties[name] = value
}

func addRef(p *cyclonedx.SBOMPackage, kind, url string) {
	if url = cleanURL(url); url == "" {
		return
	}
	r := cyclonedx.ExternalReference{Type: kind, URL: url}
	if !slices.Contains(p.ExternalReferences, r) {
		p.ExternalReferences = append(p.ExternalReferences, r)
	}
}

// osPackages is what the package databases say is installed, with what the
// package manager's repository lists and caches add.
func osPackages(root string, sys sysinv.Result, homes []string) []cyclonedx.SBOMPackage {
	origins := readOrigins(root, sys, homes)
	out := make([]cyclonedx.SBOMPackage, 0, len(sys.Packages))
	for _, p := range sys.Packages {
		c := cyclonedx.SBOMPackage{
			Type: "library", Name: p.Name, Version: p.Version, Ecosystem: p.Ecosystem, Scope: "production",
			Purl: p.Purl(sys.Distro), SourceFile: p.DB, SourceType: "package-database",
			Evidence: []cyclonedx.SBOMEvidence{{Method: "package-database", Locator: p.DB, Confidence: "high"}},
		}
		if p.License != "" {
			c.Licenses = []string{p.License}
		}
		o := origins[originKey(p)]
		if p.Dependency || o.dependency {
			setProp(&c, cyclonedx.PropHostRole, cyclonedx.HostRoleDependency)
		}
		addRef(&c, "website", p.Homepage)
		setProp(&c, PropPackager, p.Packager)
		setProp(&c, PropCommit, firstOf(o.commit, p.Commit))
		setProp(&c, PropRegistry, firstOf(o.registry, p.Repository))
		addRef(&c, "distribution", o.url)
		addRef(&c, "vcs", o.source)
		if src := repositoryOf(p.Homepage); src != "" && o.source == "" {
			addRef(&c, "vcs", src)
		}
		if o.sha256 != "" {
			c.Hashes = append(c.Hashes, cyclonedx.SBOMHash{Alg: "SHA-256", Content: o.sha256})
			setProp(&c, PropHashOf, "archive")
		} else if alg, sum, ok := strings.Cut(p.Checksum, ":"); ok {
			c.Hashes = append(c.Hashes, cyclonedx.SBOMHash{Alg: alg, Content: sum})
			setProp(&c, PropHashOf, "archive")
		} else if p.HeaderSHA256 != "" {
			c.Hashes = append(c.Hashes, cyclonedx.SBOMHash{Alg: "SHA-256", Content: p.HeaderSHA256})
			setProp(&c, PropHashOf, "package-header")
		}
		signed := o.signed
		if signed == "" {
			signed = signatureOf(p)
		}
		setProp(&c, PropSignature, signed)
		switch {
		case o.signature != "":
			c.Signatures = []cyclonedx.SBOMSignature{{Algorithm: "pgp", Value: o.signature, SourceFile: o.list}}
		case p.Ecosystem == "rpm" && p.Validation != "" && p.Validation != "none":
			c.Signatures = []cyclonedx.SBOMSignature{{Algorithm: p.Validation, SourceFile: p.DB}}
		}
		if o.list != "" {
			c.Evidence = append(c.Evidence, cyclonedx.SBOMEvidence{Method: o.method, Locator: o.list, Confidence: "high"})
		}
		out = append(out, c)
	}

	return out
}

// signatureOf is what the package database says about the package's signature.
func signatureOf(p sysinv.Package) string {
	switch p.Ecosystem {
	case "arch":
		switch {
		case strings.Contains(p.Validation, "pgp"):
			return SignatureChecked
		case p.Validation != "":
			return SignatureNone
		}
	case "rpm":
		switch p.Validation {
		case "":
		case "none":
			return SignatureNone
		default:
			return SignaturePresent
		}
	}

	return ""
}

// repositoryOf is the address when it is a source repository on a known host.
func repositoryOf(homepage string) string {
	for _, h := range []string{"https://github.com/", "https://gitlab.com/", "https://codeberg.org/", "https://git.sr.ht/", "https://bitbucket.org/"} {
		if rest, ok := strings.CutPrefix(homepage, h); ok {
			if parts := strings.Split(strings.Trim(rest, "/"), "/"); len(parts) >= 2 && parts[0] != "" {
				return h + parts[0] + "/" + strings.TrimSuffix(parts[1], ".git")
			}
		}
	}

	return ""
}

func isOwned(idx binpkg.OwnerIndex, path string) bool {
	if path == "" {
		return false
	}
	for _, p := range twins(path) {
		if _, ok := idx[p]; ok {
			return true
		}
	}

	return false
}

// twins are the names one file has on a system with a merged /usr.
func twins(path string) []string {
	out := []string{path}
	for _, top := range []string{"/lib", "/lib64", "/bin", "/sbin"} {
		if strings.HasPrefix(path, "/usr"+top+"/") {
			out = append(out, strings.TrimPrefix(path, "/usr"))
		}
		if strings.HasPrefix(path, top+"/") {
			out = append(out, "/usr"+path)
		}
	}
	// Arch and Fedora 42 join sbin and bin as well.
	for _, p := range slices.Clone(out) {
		if rest, ok := strings.CutPrefix(p, "/usr/sbin/"); ok {
			out = append(out, "/usr/bin/"+rest)
		}
		if rest, ok := strings.CutPrefix(p, "/usr/bin/"); ok {
			out = append(out, "/usr/sbin/"+rest)
		}
	}

	return out
}

func addTwins(want map[string]bool, path string) {
	if path == "" {
		return
	}
	for _, p := range twins(path) {
		want[p] = true
	}
}

// under is where a path of the host is for this process.
func under(root, path string) string { return filepath.Join(root, filepath.FromSlash(path)) }

func firstOf(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}

	return ""
}

func isPart(p cyclonedx.SBOMPackage) bool {
	return p.Properties[cyclonedx.PropHostRole] == cyclonedx.HostRolePart
}

// ShortenParts leaves only the name, version, package URL and hash of the
// libraries inside programs. It makes the list of a very full host smaller without
// losing anything that a vulnerability check needs.
func ShortenParts(r *Result) {
	for i, p := range r.Inventory.Packages {
		if isPart(p) {
			r.Inventory.Packages[i] = cyclonedx.SBOMPackage{
				Type: p.Type, Name: p.Name, Version: p.Version, Ecosystem: p.Ecosystem, Purl: p.Purl, BOMRef: p.BOMRef, Hashes: p.Hashes,
				Properties: map[string]string{cyclonedx.PropHostRole: cyclonedx.HostRolePart},
			}
		}
	}
}

// DropParts leaves the libraries inside programs out, and says so. The list is
// then not complete.
func DropParts(r *Result) {
	before := len(r.Inventory.Packages)
	r.Inventory.Packages = slices.DeleteFunc(r.Inventory.Packages, isPart)
	r.Inventory.Dependencies = nil
	r.Warnings = append(r.Warnings, fmt.Sprintf("the list is too large, so %d libraries inside programs are left out", before-len(r.Inventory.Packages)))
	r.Complete = false
}
