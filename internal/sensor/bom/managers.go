package bom

import (
	"database/sql"
	"encoding/json"
	"encoding/xml"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"

	cyclonedx "github.com/Vulnetix/vdb-cyclonedx"

	"github.com/vulnesis/cli/internal/binpkg"
)

// otherManagers reads the package managers that are not the distribution's own.
func otherManagers(root string, homes []string) []cyclonedx.SBOMPackage {
	out := flatpaks(root, homes)
	out = append(out, snaps(root)...)
	out = append(out, brews(root)...)
	out = append(out, nixPackages(root, homes)...)

	return append(out, portage(root)...)
}

func managedPackage(kind, namespace, name, version, file string) cyclonedx.SBOMPackage {
	purl := "pkg:" + kind + "/"
	if namespace != "" {
		purl += url.PathEscape(namespace) + "/"
	}
	purl += url.PathEscape(name)
	if version != "" {
		purl += "@" + url.PathEscape(version)
	}

	return cyclonedx.SBOMPackage{
		Type: "application", Name: name, Version: version, Ecosystem: kind, Scope: "production", Purl: purl, SourceType: "package-database",
		InstalledPath: file, Evidence: []cyclonedx.SBOMEvidence{{Method: "package-database", Locator: file, Confidence: "high"}},
	}
}

var releaseVersion = regexp.MustCompile(`<release\b[^>]*\bversion="([^"]+)"`)

// flatpaks are the installed applications and runtimes. The version is in the
// application's own metadata; the commit is the exact content.
func flatpaks(root string, homes []string) []cyclonedx.SBOMPackage {
	bases := []string{"/var/lib/flatpak"}
	for _, h := range homes {
		bases = append(bases, h+"/.local/share/flatpak")
	}
	var out []cyclonedx.SBOMPackage
	for _, base := range bases {
		remotes := map[string]string{}
		section := ""
		eachLine(under(root, base+"/repo/config"), func(line string) {
			if strings.HasPrefix(line, "[") {
				section = strings.TrimSuffix(strings.TrimPrefix(line, `[remote "`), `"]`)
			} else if k, v, ok := strings.Cut(line, "="); ok && k == "url" {
				remotes[section] = v
			}
		})
		for _, kind := range []string{"app", "runtime"} {
			active, _ := filepath.Glob(under(root, base+"/"+kind+"/*/*/*/active"))
			for _, a := range active {
				commit, err := os.Readlink(a)
				if err != nil {
					continue
				}
				branch := filepath.Base(filepath.Dir(a))
				id := filepath.Base(filepath.Dir(filepath.Dir(filepath.Dir(a))))
				version := ""
				for _, pattern := range []string{"files/share/metainfo/" + id + "*.xml", "files/share/appdata/" + id + "*.xml", "export/share/metainfo/" + id + "*.xml"} {
					files, _ := filepath.Glob(filepath.Join(a, filepath.FromSlash(pattern)))
					for _, f := range files {
						if m := releaseVersion.FindStringSubmatch(readSmall(f)); m != nil && version == "" {
							version = m[1]
						}
					}
				}
				file := base + "/" + kind + "/" + id
				p := managedPackage("flatpak", "", id, firstOf(version, branch), file)
				setProp(&p, PropCommit, filepath.Base(commit))
				if kind == "runtime" {
					setProp(&p, cyclonedx.PropHostRole, cyclonedx.HostRoleDependency)
				}
				if len(remotes) == 1 {
					for name, u := range remotes {
						setProp(&p, PropRegistry, name)
						addRef(&p, "distribution", u)
					}
				}
				out = append(out, p)
			}
		}
	}

	return out
}

func snaps(root string) []cyclonedx.SBOMPackage {
	files, _ := filepath.Glob(under(root, "snap/*/current/meta/snap.yaml"))
	out := make([]cyclonedx.SBOMPackage, 0, len(files))
	for _, f := range files {
		field := map[string]string{}
		eachLine(f, func(line string) {
			if k, v, ok := strings.Cut(line, ":"); ok && !strings.HasPrefix(line, " ") {
				field[k] = strings.Trim(strings.TrimSpace(v), `"'`)
			}
		})
		if field["name"] == "" {
			continue
		}
		p := managedPackage("snap", "", field["name"], field["version"], "/"+binpkg.RelativePath(root, f))
		if t := field["type"]; t == "base" || t == "snapd" {
			setProp(&p, cyclonedx.PropHostRole, cyclonedx.HostRoleDependency)
		}
		setProp(&p, PropRegistry, "snapcraft.io")
		out = append(out, p)
	}

	return out
}

// brews reads each installed version's receipt.
func brews(root string) []cyclonedx.SBOMPackage {
	var out []cyclonedx.SBOMPackage
	for _, base := range []string{"/home/linuxbrew/.linuxbrew", "/opt/homebrew", "/usr/local"} {
		receipts, _ := filepath.Glob(under(root, base+"/Cellar/*/*/INSTALL_RECEIPT.json"))
		for _, f := range receipts {
			dir := filepath.Dir(f)
			name, version := filepath.Base(filepath.Dir(dir)), filepath.Base(dir)
			var r struct {
				InstalledAsDependency bool `json:"installed_as_dependency"`
				InstalledOnRequest    bool `json:"installed_on_request"`
				Source                struct {
					Tap  string `json:"tap"`
					Path string `json:"path"`
				} `json:"source"`
			}
			if json.Unmarshal([]byte(readSmall(f)), &r) != nil {
				continue
			}
			p := managedPackage("brew", "", name, version, base+"/Cellar/"+name+"/"+version)
			if r.InstalledAsDependency && !r.InstalledOnRequest {
				setProp(&p, cyclonedx.PropHostRole, cyclonedx.HostRoleDependency)
			}
			setProp(&p, PropRegistry, r.Source.Tap)
			if user, repo, ok := strings.Cut(r.Source.Tap, "/"); ok {
				addRef(&p, "distribution", "https://github.com/"+user+"/homebrew-"+repo)
			}
			brewSBOM(filepath.Join(dir, "sbom.spdx.json"), name, &p)
			out = append(out, p)
		}
	}

	return out
}

// brewSBOM adds the source archive and its hash from the SBOM Homebrew writes.
func brewSBOM(file, name string, p *cyclonedx.SBOMPackage) {
	var doc struct {
		Packages []struct {
			Name             string `json:"name"`
			DownloadLocation string `json:"downloadLocation"`
			LicenseDeclared  string `json:"licenseDeclared"`
			Checksums        []struct {
				Algorithm     string `json:"algorithm"`
				ChecksumValue string `json:"checksumValue"`
			} `json:"checksums"`
		} `json:"packages"`
	}
	if json.Unmarshal([]byte(readSmall(file)), &doc) != nil {
		return
	}
	for _, d := range doc.Packages {
		if d.Name != name {
			continue
		}
		if src := repositoryOf(d.DownloadLocation); src != "" {
			addRef(p, "vcs", src)
		}
		if len(p.Hashes) > 0 || !strings.Contains(d.DownloadLocation, "ghcr.io") {
			continue
		}
		for _, c := range d.Checksums {
			if c.Algorithm == "SHA256" {
				p.Hashes = []cyclonedx.SBOMHash{{Alg: "SHA-256", Content: c.ChecksumValue}}
				setProp(p, PropHashOf, "archive")
			}
		}
	}
}

// nixStoreName reads "<32 characters>-<name>-<version>".
var nixStoreName = regexp.MustCompile(`^[0-9a-z]{32}-(.+?)-(\d[^/]*)$`)

// nixPackages are the store paths that the system and each profile install. The
// store keeps old and unused ones as well, and those are not listed.
func nixPackages(root string, homes []string) []cyclonedx.SBOMPackage {
	paths := map[string]bool{}
	profiles := []string{"/nix/var/nix/profiles/default"}
	for _, h := range homes {
		profiles = append(profiles, h+"/.nix-profile", h+"/.local/state/nix/profile")
	}
	for _, p := range profiles {
		var m struct {
			Elements json.RawMessage `json:"elements"`
		}
		if json.Unmarshal([]byte(readSmall(under(root, p+"/manifest.json"))), &m) != nil {
			continue
		}
		type element struct {
			StorePaths []string `json:"storePaths"`
		}
		var list []element
		named := map[string]element{}
		if json.Unmarshal(m.Elements, &list) != nil && json.Unmarshal(m.Elements, &named) == nil {
			for _, e := range named {
				list = append(list, e)
			}
		}
		for _, e := range list {
			for _, s := range e.StorePaths {
				paths[s] = true
			}
		}
	}
	if sw, err := os.Readlink(under(root, "/run/current-system/sw")); err == nil {
		if db, err := sql.Open("sqlite", "file:"+(&url.URL{Path: under(root, "nix/var/nix/db/db.sqlite")}).EscapedPath()+"?immutable=1&mode=ro"); err == nil {
			defer func() { _ = db.Close() }()
			rows, err := db.Query(`SELECT r.path FROM ValidPaths s JOIN Refs f ON f.referrer = s.id JOIN ValidPaths r ON r.id = f.reference WHERE s.path = ? AND r.path <> s.path`, sw)
			if err == nil {
				defer func() { _ = rows.Close() }()
				for rows.Next() {
					var p string
					if rows.Scan(&p) == nil {
						paths[p] = true
					}
				}
				_ = rows.Err()
			}
		}
	}
	var out []cyclonedx.SBOMPackage
	for p := range paths {
		if m := nixStoreName.FindStringSubmatch(path.Base(p)); m != nil {
			c := managedPackage("nix", "", m[1], m[2], p)
			out = append(out, c)
		}
	}

	return out
}

var portageVersion = regexp.MustCompile(`^(.+)-(\d+(?:\.\d+)*[a-z]?(?:_(?:alpha|beta|pre|rc|p)\d*)*(?:-r\d+)?)$`)

// portage reads Gentoo's package database, one folder per package.
func portage(root string) []cyclonedx.SBOMPackage {
	dirs, _ := filepath.Glob(under(root, "var/db/pkg/*/*"))
	world := map[string]bool{}
	eachLine(under(root, "var/lib/portage/world"), func(line string) { world[strings.TrimSpace(line)] = true })
	var out []cyclonedx.SBOMPackage
	for _, d := range dirs {
		m := portageVersion.FindStringSubmatch(filepath.Base(d))
		if m == nil {
			continue
		}
		read := func(name string) string { return strings.TrimSpace(readSmall(filepath.Join(d, name))) }
		category := filepath.Base(filepath.Dir(d))
		p := managedPackage("ebuild", category, m[1], m[2], "/"+binpkg.RelativePath(root, d))
		if len(world) > 0 && !world[category+"/"+m[1]] {
			setProp(&p, cyclonedx.PropHostRole, cyclonedx.HostRoleDependency)
		}
		setProp(&p, PropRegistry, read("repository"))
		home := first(strings.Fields(read("HOMEPAGE")))
		addRef(&p, "website", home)
		addRef(&p, "vcs", repositoryOf(home))
		if l := read("LICENSE"); l != "" && len(l) < 100 {
			p.Licenses = []string{l}
		}
		out = append(out, p)
	}

	return out
}

// attachSWID gives a component the software identification tag its vendor put on
// disk. It is matched by name and version, so a tag for another version is not
// used.
func attachSWID(root string, pkgs []cyclonedx.SBOMPackage) {
	type key struct{ name, version string }
	tags := map[key]*cyclonedx.SWID{}
	for _, pattern := range []string{"usr/lib/swidtag/*/*.swidtag", "usr/share/swidtag/*/*.swidtag", "usr/local/share/swidtag/*/*.swidtag", "opt/*/swidtag/*.swidtag", "var/lib/swidtag/*/*.swidtag"} {
		files, _ := filepath.Glob(under(root, pattern))
		for _, f := range files {
			var t struct {
				XMLName    xml.Name `xml:"SoftwareIdentity"`
				Name       string   `xml:"name,attr"`
				TagID      string   `xml:"tagId,attr"`
				TagVersion int      `xml:"tagVersion,attr"`
				Version    string   `xml:"version,attr"`
				Patch      bool     `xml:"patch,attr"`
			}
			if xml.Unmarshal([]byte(readSmall(f)), &t) == nil && t.TagID != "" && t.Name != "" {
				tags[key{strings.ToLower(t.Name), t.Version}] = &cyclonedx.SWID{TagID: t.TagID, Name: t.Name, Version: t.Version, TagVersion: t.TagVersion, Patch: t.Patch}
			}
		}
	}
	if len(tags) == 0 {
		return
	}
	for i := range pkgs {
		upstream, _, _ := strings.Cut(pkgs[i].Version, "-")
		for _, v := range []string{pkgs[i].Version, upstream} {
			if t := tags[key{strings.ToLower(pkgs[i].Name), v}]; t != nil {
				pkgs[i].SWID, pkgs[i].SWIDOrigin = t, cyclonedx.SWIDFromVendor

				break
			}
		}
	}
}
