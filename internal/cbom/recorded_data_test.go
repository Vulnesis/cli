package cbom

import "testing"

// TestRecordedDigestsAreNotCryptoUse is the UAT repro (sbom F4, F9): lockfile
// integrity hashes and an SBOM's hash algorithms were reported as SHA-512 /
// SHA-256 crypto use, and a second cdx run read the first run's output.
func TestRecordedDigestsAreNotCryptoUse(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "package-lock.json", `{
  "lockfileVersion": 3,
  "packages": {
    "node_modules/lodash": {
      "version": "4.17.21",
      "integrity": "sha512-v2kDEe57lecTulaDIuNTPy3Ry4gLGJ6Z1O3vE1krgXZNrsQ+LFTGHVxVjcXPs17LhbZVGedAJv8XZ1tvj5FvSg=="
    }
  }
}`)
	write(t, dir, "pnpm-lock.yaml", "packages:\n  /lodash@4.17.21:\n    resolution: {integrity: sha512-v2kDEe57lecTulaDIuNTPy3Ry4gLGJ6Z1O3vE1krgXZNrsQ==}\n")
	write(t, dir, "a.cdx.json", `{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"name":"x","hashes":[{"alg":"SHA-256","content":"ab"},{"alg":"SHA-512","content":"cd"}]}]}`)
	write(t, dir, "out.json", `{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"name":"x","hashes":[{"alg":"SHA-384","content":"ab"}]}]}`)
	write(t, dir, "sbom.spdx.json", `{"spdxVersion":"SPDX-2.3","packages":[{"checksums":[{"algorithm":"SHA1","checksumValue":"aa"}]}]}`)
	assets := detect(t, dir, Options{ScanSource: true, ScanConfig: true, ScanDeps: true})
	if len(assets) != 0 {
		t.Errorf("recorded digests reported as crypto use: %v", keys(assets))
	}

	// A real config beside them still counts.
	write(t, dir, "app.yaml", "jwt:\n  alg: RS256\ntls:\n  ciphers: ECDHE-RSA-AES128-GCM-SHA256\n")
	assets = detect(t, dir, Options{ScanSource: true, ScanConfig: true, ScanDeps: true})
	if _, ok := assets["sha-256"]; !ok {
		t.Errorf("real config lost: %v", keys(assets))
	}
}

// TestDocumentMarkersOnlyScopeDataFiles: the content markers that recognise an
// SBOM written under an unconventional name must not hide a source file that
// merely mentions one. A Python module building a CycloneDX document still
// uses MD5 when it calls hashlib.md5(.
func TestDocumentMarkersOnlyScopeDataFiles(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "gen.py", "import hashlib\n\ndoc = {\"bomFormat\": \"CycloneDX\"}\ndigest = hashlib.md5(data).hexdigest()\n")
	assets := detect(t, dir, Options{ScanSource: true})
	if _, ok := assets["md5"]; !ok {
		t.Errorf("MD5 in a .py file mentioning bomFormat was hidden: %v", keys(assets))
	}
	if isBOMDocument("gen.py", `{"bomFormat":"CycloneDX"}`) {
		t.Error("a .py file was classed as a BOM document by content")
	}
	if !isBOMDocument("out.json", `{"bomFormat":"CycloneDX"}`) {
		t.Error("an unconventionally named JSON SBOM is no longer recognised")
	}
	if !isBOMDocument("out", `{"bomFormat":"CycloneDX"}`) {
		t.Error("an extensionless SBOM is no longer recognised")
	}
}
