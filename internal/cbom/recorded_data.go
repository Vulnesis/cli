package cbom

import (
	"path/filepath"
	"strings"

	"github.com/vulnesis/cli/internal/sast"
)

// A hash written in a lockfile or an SBOM is a record of an artefact's digest,
// not cryptography the project uses: package-lock.json's "integrity":
// "sha512-..." and an SBOM's {"alg": "SHA-256"} hashes would otherwise surface
// as SHA-512 / SHA-256 crypto assets (UAT sbom F4, F9), and running cdx twice
// grew the CBOM by reading the first run's output.

// lockfileNames are lockfiles whose hashes are dependency checksums. They are
// skipped by the source and config passes; the deps pass still reads the ones
// it lists in manifestNames, because a lockfile does declare crypto libraries.
var lockfileNames = map[string]bool{
	"package-lock.json": true, "npm-shrinkwrap.json": true, "pnpm-lock.yaml": true,
	"yarn.lock": true, "bun.lock": true, "deno.lock": true, "composer.lock": true,
	"pipfile.lock": true, "poetry.lock": true, "uv.lock": true, "pdm.lock": true,
	"cargo.lock": true, "go.sum": true, "gemfile.lock": true, "packages.lock.json": true,
	"project.assets.json": true, "paket.lock": true, "pubspec.lock": true,
	"mix.lock": true, "flake.lock": true, "gradle.lockfile": true, "package.resolved": true,
	"podfile.lock": true, "conan.lock": true, "vcpkg-lock.json": true, "renv.lock": true,
	"manifest.toml": true, "shard.lock": true, "rebar.lock": true, ".terraform.lock.hcl": true,
}

// sbomSuffixes name SBOM, VEX, attestation and SARIF documents by their
// conventional extensions.
var sbomSuffixes = []string{
	".cdx.json", ".cdx.xml", ".cdx.yaml", ".cdx.yml", ".spdx.json", ".spdx.yaml", ".spdx.yml",
	".spdx", ".spdx.xml", ".sarif", ".sarif.json", ".intoto.jsonl", ".openvex.json", ".vex.json",
	"bom.json", "bom.xml",
}

// documentMarkers identify an SBOM or attestation by content when its name is
// not conventional (cdx --output-file a.json). Only the head is read.
var documentMarkers = []string{
	`"bomFormat"`, `"specFormat"`, `"spdxVersion"`, `"SPDXID"`,
	`"_type": "https://in-toto.io`, `"_type":"https://in-toto.io`, `"payloadType"`,
	`xmlns="http://cyclonedx.org/schema/bom`, `"$schema": "https://json.schemastore.org/sarif`,
}

// dataFileExts are the extensions a BOM, VEX, SARIF or attestation document is
// written with. Only such a file (or one no language claims) is tested for
// documentMarkers: a Python module that mentions "bomFormat" in a string is
// still source code, and its hashlib.md5( call is still crypto use.
var dataFileExts = map[string]bool{
	".json": true, ".jsonl": true, ".xml": true, ".yaml": true, ".yml": true, ".spdx": true,
}

// isDataFile reports whether path may hold a document identified by content.
func isDataFile(path string) bool {
	if dataFileExts[strings.ToLower(filepath.Ext(path))] {
		return true
	}
	return len(sast.LanguagesForPath(path)) == 0
}

// isLockfile reports whether path is a dependency lockfile.
func isLockfile(path string) bool {
	return lockfileNames[strings.ToLower(filepath.Base(path))]
}

// isBOMDocument reports whether a file is an SBOM, VEX, SARIF or attestation
// document: a record about artefacts, never the project's own crypto use.
func isBOMDocument(path, content string) bool {
	lower := strings.ToLower(filepath.ToSlash(path))
	for _, s := range sbomSuffixes {
		if strings.HasSuffix(lower, s) {
			return true
		}
	}
	if !isDataFile(path) {
		return false
	}
	head := content
	if len(head) > 4096 {
		head = head[:4096]
	}
	for _, m := range documentMarkers {
		if strings.Contains(head, m) {
			return true
		}
	}
	return false
}

// recordedData reports whether a file only records digests (a lockfile or a
// BOM document), so its hashes must not count as crypto usage.
func recordedData(path, content string) bool {
	return isLockfile(path) || isBOMDocument(path, content)
}
