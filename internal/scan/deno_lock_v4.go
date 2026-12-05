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
// Every installed jsr and npm package is returned with its exact version; the
// ones a specifier names (what deno.json imports) are marked direct. The
// ecosystem is "deno", as the shared parser uses for both deno.json and older
// locks, so ReconcileWithSiblingLocks settles deno.json against this lock.
//
// Remove once vdb-sca-match reads lock v4 itself.
func parseDenoLockV4(path string) []ScopedPackage {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var lock struct {
		Version    string                    `json:"version"`
		Specifiers map[string]string         `json:"specifiers"`
		JSR        map[string]map[string]any `json:"jsr"`
		NPM        map[string]map[string]any `json:"npm"`
	}
	if json.Unmarshal(data, &lock) != nil || (len(lock.JSR) == 0 && len(lock.NPM) == 0) {
		return nil
	}
	// A specifier "jsr:@std/http@^1.0.0" → "1.0.0" names @std/http@1.0.0 as
	// direct; npm specifiers resolve the same way, with any "_peer" suffix.
	direct := map[string]bool{}
	for spec, resolved := range lock.Specifiers {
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
	var out []ScopedPackage
	add := func(key string, entry map[string]any) {
		name, ver := splitDenoNameVersion(key)
		ver = denoBareVersion(ver)
		if name == "" || ver == "" {
			return
		}
		p := ScopedPackage{
			Name: name, Version: ver, Ecosystem: "deno", Scope: ScopeProduction,
			IsDirect: direct[name+"@"+ver],
		}
		if s, _ := entry["integrity"].(string); s != "" {
			if c := denoChecksum(s); c.Alg != "" {
				p.Checksums = []PackageChecksum{c}
			}
		}
		out = append(out, p)
	}
	for k, v := range lock.JSR {
		add(k, v)
	}
	for k, v := range lock.NPM {
		add(k, v)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Name != out[j].Name {
			return out[i].Name < out[j].Name
		}
		return out[i].Version < out[j].Version
	})
	return out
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
