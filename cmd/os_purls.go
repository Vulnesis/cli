package cmd

import (
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/vulnesis/cli/internal/cdx"
	"github.com/vulnesis/cli/internal/dockerfrom"
	"github.com/vulnesis/cli/internal/report"
	"github.com/vulnesis/cli/internal/scan"
	"github.com/vulnesis/cli/internal/sysinv"
	"github.com/vulnesis/cli/pkg/vdb"
)

// lookupPurls are the addresses a scan asks the advisory service about, one for
// each package ("" when its ecosystem is not known). They are the addresses the
// CLI writes in its documents, except for a package of a Linux distribution: that
// one also names the distribution and release, because the distribution's own
// advisories decide whether its build is affected. They come from the SBOM that
// lists the package, or from the image of the Dockerfile stage that installs it.
func lookupPurls(pkgs []scan.ScopedPackage, scanPath string) []string {
	files := map[string]map[string]string{}
	out := make([]string, len(pkgs))
	for i, p := range pkgs {
		out[i] = cdx.BuildLocalPurl(p.Name, p.Version, p.Ecosystem)
		if !osEcosystem(p.Ecosystem) || p.SourceFile == "" {
			continue
		}
		purls, ok := files[p.SourceFile]
		if !ok {
			file := p.SourceFile
			if !filepath.IsAbs(file) {
				file = filepath.Join(scanPath, file)
			}
			if strings.HasSuffix(strings.ToLower(file), ".json") {
				purls = sbomOSPurls(file)
			} else {
				purls = dockerfileOSPurls(file)
			}
			files[p.SourceFile] = purls
		}
		if purl := purls[osKey(p.Ecosystem, p.Name, p.Version)]; purl != "" {
			out[i] = purl
		}
	}
	return out
}

func osKey(eco, name, version string) string { return eco + " " + name + "@" + version }

func osEcosystem(eco string) bool { return eco == "deb" || eco == "rpm" || eco == "apk" }

// packagedBy says whether a distribution ships packages of this format.
func packagedBy(namespace, eco string) bool {
	switch namespace {
	case "":
		return false
	case "debian", "ubuntu":
		return eco == "deb"
	case "alpine":
		return eco == "apk"
	}
	return eco == "rpm"
}

// sbomOSPurls are the addresses a CycloneDX or SPDX document gives its OS packages.
func sbomOSPurls(file string) map[string]string {
	var components []cdx.Component
	if bom, err := parseCDXForScan(file); err == nil {
		components = bom.Components
	}
	if len(components) == 0 {
		components, _ = parseSPDXForScan(file)
	}
	out := map[string]string{}
	for _, c := range components {
		p := buildPkgFromComponent(c)
		key := osKey(p.Ecosystem, p.Name, p.Version)
		if osEcosystem(p.Ecosystem) && out[key] == "" {
			out[key] = c.Purl
		}
	}
	return out
}

// dockerfileOSPurls are the addresses of the OS packages a Dockerfile installs. A
// package that two stages install on different distributions is left out, because
// the scan does not tell the two apart.
func dockerfileOSPurls(file string) map[string]string {
	f, err := os.Open(file)
	if err != nil {
		return nil
	}
	defer f.Close()

	out := map[string]string{}
	byStage := map[string]sysinv.Distro{}
	for _, s := range dockerfrom.Parse(f) {
		d := sysinv.FromImage(s.ResolvedRef)
		if s.FromStage != "" {
			d = byStage[s.FromStage]
		}
		if s.Name != "" {
			byStage[s.Name] = d
		}
		for _, in := range s.Installs {
			eco := map[string]string{"apk": "apk", "apt": "deb", "dnf": "rpm", "microdnf": "rpm", "yum": "rpm", "zypper": "rpm"}[in.Manager]
			for _, p := range in.Packages {
				version := strings.TrimLeft(strings.TrimPrefix(p.Spec, p.Name), "=")
				key, purl := osKey(eco, p.Name, version), ""
				if packagedBy(d.Namespace(), eco) {
					purl = sysinv.Package{Name: p.Name, Version: version, Ecosystem: eco}.Purl(d)
				}
				if have, ok := out[key]; ok && have != purl {
					purl = ""
				}
				out[key] = purl
			}
		}
	}
	return out
}

// lookupToLocal maps the addresses lookupPurls sent back to the ones the rest of
// the scan knows a package by, for those that differ.
func lookupToLocal(pkgs []scan.ScopedPackage, sent []string) map[string]string {
	out := map[string]string{}
	for i, p := range pkgs {
		if local := cdx.BuildLocalPurl(p.Name, p.Version, p.Ecosystem); sent[i] != "" && sent[i] != local {
			out[sent[i]] = local
		}
	}
	return out
}

// oldServer is the reason for a package whose address names its distribution, asked of a server
// that does not know such addresses. That server finds nothing for it and does not say so.
const oldServer = "old_server"

// notMatchedIn is what one answer did not compare. A server that knows the distributions always sends
// its list, also an empty one; without the list (nil) it is an older one.
func notMatchedIn(asked []string, list []vdb.CliNotMatched) []vdb.CliNotMatched {
	if list != nil {
		return list
	}
	for _, purl := range asked {
		typeName, rest, _ := strings.Cut(strings.TrimPrefix(purl, "pkg:"), "/")
		name, _, _ := strings.Cut(rest, "@")
		if osEcosystem(typeName) && strings.Contains(name, "/") {
			list = append(list, vdb.CliNotMatched{Purl: purl, Reason: oldServer})
		}
	}
	return list
}

// lastSCANotCompared are the packages the last SCA round-trip could not compare
// with any advisory, and why.
var lastSCANotCompared []report.NotCompared

// lastSCALeftOut has the packages of the last SCA round-trip with more advisories than one lookup
// compares, by purl, and how many were left out.
var lastSCALeftOut map[string]int

// notComparedFrom is the server's list with one entry for each package.
func notComparedFrom(in []vdb.CliNotMatched) []report.NotCompared {
	seen := map[string]bool{}
	var out []report.NotCompared
	for _, n := range in {
		if n.Purl == "" || seen[n.Purl] {
			continue
		}
		seen[n.Purl] = true
		out = append(out, report.NotCompared{Purl: n.Purl, Reason: n.Reason})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Purl < out[j].Purl })
	return out
}
