package bom

import (
	"bufio"
	"compress/gzip"
	"encoding/base64"
	"encoding/hex"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	cyclonedx "github.com/Vulnetix/vdb-cyclonedx"

	"github.com/vulnesis/cli/internal/binpkg"
	"github.com/vulnesis/cli/internal/sysinv"
)

// PropFiles is the result of comparing a package's running programs with the
// hashes the package itself recorded: FilesMatch or FilesDiffer. It is absent for
// a package none of whose programs was seen running.
const PropFiles = "vulnesis:host/running-files"

// Results of that comparison.
const (
	FilesMatch  = "match-the-package"
	FilesDiffer = "differ-from-the-package"
)

// verifyRunning compares the program files that processes run now with what their
// packages recorded at installation. Results of earlier reads stay for as long as
// the same version is installed, so that the list does not change whenever a
// program stops. A difference always wins.
func verifyRunning(root string, pkgs []cyclonedx.SBOMPackage, hashes *HashCache, was map[string]string) map[string]string {
	want := map[string]bool{}
	entries, _ := os.ReadDir(under(root, "proc"))
	for _, e := range entries {
		if _, err := strconv.Atoi(e.Name()); err != nil {
			continue
		}
		proc := under(root, "proc/"+e.Name())
		exe, err := os.Readlink(proc + "/exe")
		if err != nil || strings.HasSuffix(exe, " (deleted)") || !strings.HasPrefix(exe, "/") || want[exe] {
			continue
		}
		// Only a file of the host: a container's file has the same name.
		if id := identity(proc + "/exe"); id != "" && id == identity(under(root, exe)) {
			want[exe] = true
		}
	}
	recorded := recordedDigests(root, want)
	now := map[string]string{}
	for file, rec := range recorded {
		k := rec.ecosystem + "|" + rec.name + "|" + rec.version
		sum, err := hashes.Digest(under(root, file), rec.alg)
		if err != nil || sum == "" {
			continue
		}
		if sum != rec.sum {
			now[k] = FilesDiffer
		} else if now[k] == "" {
			now[k] = FilesMatch
		}
	}
	out := map[string]string{}
	for i := range pkgs {
		p := &pkgs[i]
		k := p.Ecosystem + "|" + p.Name + "|" + p.Version
		v := firstOf(now[k], was[k])
		if v != "" {
			out[k] = v
			setProp(p, PropFiles, v)
		}
	}

	return out
}

type digest struct{ ecosystem, name, version, alg, sum string }

// recordedDigests is what the package databases recorded for the wanted files.
func recordedDigests(root string, want map[string]bool) map[string]digest {
	twin := map[string]string{}
	all := map[string]bool{}
	for p := range want {
		for _, t := range twins(p) {
			twin[t], all[t] = p, true
		}
	}
	owners := binpkg.BuildOwnerIndexFor(root, all)
	out := map[string]digest{}
	byPackage := map[string]map[string]string{} // the record's file -> its path there -> the wanted path
	for p, o := range owners {
		switch o.Ecosystem {
		case "arch", "deb", "apk", "rpm":
			if byPackage[o.Source] == nil {
				byPackage[o.Source] = map[string]string{}
			}
			byPackage[o.Source][p] = twin[p]
		}
	}
	add := func(p, file, alg, sum string) {
		o := owners[p]
		if sum != "" {
			out[file] = digest{ecosystem: o.Ecosystem, name: o.Name, version: o.Version, alg: alg, sum: strings.ToLower(sum)}
		}
	}
	rpms := false
	for source, files := range byPackage {
		switch {
		case strings.HasSuffix(source, ".list"): // dpkg
			eachLine(under(root, strings.TrimSuffix(source, ".list")+".md5sums"), func(line string) {
				sum, name, ok := strings.Cut(line, "  ")
				if file := files["/"+name]; ok && file != "" {
					add("/"+name, file, "MD5", sum)
				}
			})
		case strings.HasSuffix(source, "/files"): // pacman
			eachMtree(under(root, strings.TrimSuffix(source, "files")+"mtree"), func(name, sum string) {
				if file := files[name]; file != "" {
					add(name, file, "SHA-256", sum)
				}
			})
		case strings.HasSuffix(source, "apk/db/installed"):
			dir, name := "", ""
			eachLine(under(root, source), func(line string) {
				switch {
				case strings.HasPrefix(line, "F:"):
					dir = "/" + line[2:]
				case strings.HasPrefix(line, "R:"):
					name = strings.TrimSuffix(dir, "/") + "/" + line[2:]
				case strings.HasPrefix(line, "Z:Q1") && files[name] != "":
					if raw, err := base64.StdEncoding.DecodeString(line[4:]); err == nil {
						add(name, files[name], "SHA-1", hex.EncodeToString(raw))
					}
				}
			})
		default:
			rpms = true
		}
	}
	if rpms {
		for p, sum := range sysinv.RPMDigests(root, all) {
			alg := map[int]string{32: "MD5", 40: "SHA-1", 64: "SHA-256"}[len(sum)]
			if o := owners[p]; alg != "" && o.Ecosystem == "rpm" {
				add(p, twin[p], alg, sum)
			}
		}
	}

	return out
}

// eachMtree reads a pacman mtree: "./usr/bin/curl time=... sha256digest=...".
func eachMtree(file string, visit func(name, sum string)) {
	f, err := os.Open(filepath.Clean(file))
	if err != nil {
		return
	}
	defer func() { _ = f.Close() }()
	z, err := gzip.NewReader(f)
	if err != nil {
		return
	}
	defer func() { _ = z.Close() }()
	sc := bufio.NewScanner(z)
	sc.Buffer(make([]byte, 0, 64*1024), 1<<20)
	for sc.Scan() {
		name, rest, ok := strings.Cut(sc.Text(), " ")
		if !ok || !strings.HasPrefix(name, "./") {
			continue
		}
		if _, sum, ok := strings.Cut(rest, "sha256digest="); ok {
			sum, _, _ = strings.Cut(sum, " ")
			visit(name[1:], sum)
		}
	}
}
