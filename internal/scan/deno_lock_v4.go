package scan

import (
	"encoding/json"
	"os"
	"sort"
	"strings"
)

// parseDenoLockV4 reads a deno.lock written by Deno 2 (lock "version": "4" and
// later), which the shared parser does not know. vdb-sca-match v0.9.0
// (parse/local_extra.go, parseDenoLockScoped) reads only the v2/v3 layout, where
// specifiers sit under "packages". In v4 they are top level and the installed
// packages are keyed under "jsr" and "npm", so every v4 lock parsed to nothing
// and the scan fell back to deno.json's ranges, which can never be checked.
//
// Every installed jsr and npm package is returned once per name@version (peer
// variants such as "accepts@1.3.8_peer@1.0.0" fold into one) with its exact
// version. Direct-ness comes from what the project declares: the lock's
// "workspace" section (its "dependencies" and every member's "dependencies")
// when present. Only a lock without one falls back to "specifiers", which also
// lists transitive jsr ranges (jsr:@std/internal@^1.0.5) and so over-marks.
// jsr packages keep the ecosystem "deno", as the shared parser uses; packages
// from the "npm" section are npm packages and get "npm". The manifest group is
// still the file's ecosystem ("deno"), so ReconcileWithSiblingLocks settles
// deno.json against this lock by name.
//
// Remove once vdb-sca-match reads lock v4 itself.
func parseDenoLockV4(path string) []ScopedPackage {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	type depList struct {
		Dependencies    []string `json:"dependencies"`
		PackageJSONDeps struct {
			Dependencies []string `json:"dependencies"`
		} `json:"packageJson"`
	}
	var lock struct {
		Version    string                    `json:"version"`
		Specifiers map[string]string         `json:"specifiers"`
		JSR        map[string]map[string]any `json:"jsr"`
		NPM        map[string]map[string]any `json:"npm"`
		Workspace  *struct {
			depList
			Members map[string]depList `json:"members"`
		} `json:"workspace"`
	}
	if json.Unmarshal(data, &lock) != nil || (len(lock.JSR) == 0 && len(lock.NPM) == 0) {
		return nil
	}
	// A specifier "jsr:@std/http@^1.0.0" resolves through "specifiers" to
	// "1.0.0", naming @std/http@1.0.0; npm specifiers resolve the same way,
	// with any "_peer" suffix dropped.
	direct := map[string]bool{}
	mark := func(spec string) {
		resolved, ok := lock.Specifiers[spec]
		if !ok {
			return
		}
		var name string
		switch {
		case strings.HasPrefix(spec, "jsr:"):
			name, _ = splitDenoNameVersion(strings.TrimPrefix(spec, "jsr:"))
		case strings.HasPrefix(spec, "npm:"):
			name, _ = splitDenoNameVersion(strings.TrimPrefix(spec, "npm:"))
		}
		if name != "" {
			direct[name+"@"+denoBareVersion(resolved)] = true
		}
	}
	if ws := lock.Workspace; ws != nil {
		lists := []depList{ws.depList}
		for _, m := range ws.Members {
			lists = append(lists, m)
		}
		for _, l := range lists {
			for _, s := range l.Dependencies {
				mark(s)
			}
			for _, s := range l.PackageJSONDeps.Dependencies {
				mark(s)
			}
		}
	} else {
		for spec := range lock.Specifiers {
			mark(spec)
		}
	}
	var out []ScopedPackage
	seen := map[string]bool{}
	add := func(key, eco string, entry map[string]any) {
		name, ver := splitDenoNameVersion(key)
		ver = denoBareVersion(ver)
		if name == "" || ver == "" || seen[eco+"|"+name+"@"+ver] {
			return
		}
		seen[eco+"|"+name+"@"+ver] = true
		p := ScopedPackage{
			Name: name, Version: ver, Ecosystem: eco, Scope: ScopeProduction,
			IsDirect: direct[name+"@"+ver],
		}
		if s, _ := entry["integrity"].(string); s != "" {
			if c := denoChecksum(s); c.Alg != "" {
				p.Checksums = []PackageChecksum{c}
			}
		}
		out = append(out, p)
	}
	// Peer variants of one name@version are visited in key order so the
	// integrity kept is the same on every run.
	for _, sec := range []struct {
		eco string
		m   map[string]map[string]any
	}{{"deno", lock.JSR}, {"npm", lock.NPM}} {
		keys := make([]string, 0, len(sec.m))
		for k := range sec.m {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			add(k, sec.eco, sec.m[k])
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Name != out[j].Name {
			return out[i].Name < out[j].Name
		}
		return out[i].Version < out[j].Version
	})
	return out
}

// markDenoNPMImports gives the deno.json imports written "npm:<name>@<range>"
// the ecosystem "npm", as parseDenoLockV4 does for the lock's npm section. The
// shared parser labels every import "deno", which queried an npm package under
// the wrong ecosystem.
func markDenoNPMImports(path string, pkgs []ScopedPackage) {
	data, err := os.ReadFile(path)
	if err != nil {
		return
	}
	var manifest struct {
		Imports map[string]string `json:"imports"`
	}
	if json.Unmarshal(data, &manifest) != nil {
		return
	}
	npm := map[string]bool{}
	for spec, resolved := range manifest.Imports {
		for _, s := range []string{spec, resolved} {
			if strings.HasPrefix(s, "npm:") {
				if name, _ := splitDenoNameVersion(strings.TrimPrefix(s, "npm:")); name != "" {
					npm[name] = true
				}
				break
			}
			if strings.HasPrefix(s, "jsr:") || strings.Contains(s, "deno.land/x/") {
				break
			}
		}
	}
	for i := range pkgs {
		if npm[pkgs[i].Name] {
			pkgs[i].Ecosystem = "npm"
		}
	}
}

// splitDenoNameVersion splits "@scope/name@1.2.3" or "name@1.2.3" at the
// first "@" after the name (a scope's leading "@" is part of the name), so a
// peer suffix such as "accepts@1.3.8_peer@1.0.0" stays in the version.
func splitDenoNameVersion(s string) (name, version string) {
	start := 0
	if strings.HasPrefix(s, "@") {
		start = 1
	}
	i := strings.Index(s[start:], "@")
	if i < 0 {
		return s, ""
	}
	i += start
	return s[:i], s[i+1:]
}

// denoBareVersion drops the peer-dependency suffix Deno appends to npm versions
// ("4.18.2_peer@1.0.0").
func denoBareVersion(v string) string {
	if i := strings.Index(v, "_"); i > 0 {
		return v[:i]
	}
	return v
}

// denoChecksum reads a v4 integrity value: a bare sha256 hex digest for jsr
// packages, an SRI string ("sha512-...") for npm packages.
func denoChecksum(s string) PackageChecksum {
	if alg, val, ok := strings.Cut(s, "-"); ok && (alg == "sha512" || alg == "sha384" || alg == "sha256" || alg == "sha1") {
		return PackageChecksum{Alg: strings.ToUpper(alg[:3]) + "-" + alg[3:], Value: val}
	}
	if len(s) == 64 && strings.Trim(strings.ToLower(s), "0123456789abcdef") == "" {
		return PackageChecksum{Alg: "SHA-256", Value: strings.ToLower(s)}
	}
	return PackageChecksum{}
}
