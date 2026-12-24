package vex

import "testing"

// In doubt the finding stays open: every "false" here is a version the statement does
// not name, or one whose place in the order this CLI does not know.
func TestVersionsAStatementReaches(t *testing.T) {
	for _, c := range []struct {
		kind, entry, found string
		want               bool
	}{
		// A finding that names no release.
		{"npm", "=1.2.0", "1.x", false},
		{"npm", "=1.2.0", "*", false},
		{"npm", "<1.5.0", "1.x", false},
		{"npm", "<1.5.0", "1", false},
		{"npm", "<1.5.0", "^1.0.0", false},
		{"npm", "<1.5.0", "latest", false},
		{"npm", "*", "1.x", true},
		{"npm", "<1.5.0", "1.4.9", true},
		{"npm", "<1.5.0", "1.5.0", false},
		{"npm", "1.2.x", "1.2.7", true},
		{"npm", "1.2.x", "1.3.0", false},
		{"npm", "1.2.x", "1.2.0-beta.1", false},
		{"npm", ">=1.0.0 !=1.2.x", "1.2.7", false},
		{"npm", ">=1.0.0 !=1.2.x", "1.3.0", true},
		{"npm", ">1.2.x", "1.2.7", false},
		{"npm", ">1.2.x", "1.3.0", true},
		{"npm", ">1.x", "1.9.0", false},
		{"npm", "<1.2.x", "1.2.0", false},
		{"npm", "<=1.2.x", "1.2.7", true},
		{"npm", "<=1.2.*", "1.2.7", true},
		{"npm", "<=1.2.x", "1.3.0", false},
		{"npm", "<=1.2.x", "1.2.7-beta.1", false},
		{"npm", ">=1.2.x", "1.2.0", true},
		{"npm", ">=1.2.x", "1.1.9", false},
		{"npm", "1.x", "1.9.0", true},
		{"npm", "1.2.*", "1.3.0", false},
		// A beta comes before its release, and is not clearly below it.
		{"npm", "<2.0.0", "2.0.0-beta.1", false},
		{"npm", ">=1.5.0", "2.0.0-beta.1", true},
		{"npm", ">=2.0.0", "2.0.0-beta.1", false},
		// Builds.
		{"pypi", "=2.0.0", "2.0.0+cu118", false},
		{"pypi", "==2.0.0+cpu", "2.0.0+cu118", false},
		{"pypi", "==2.0.0+cpu", "2.0.0+cpu", true},
		{"pypi", ">=1.5", "2.0.0+cpu", true},
		{"pypi", ">=1.0,!=2.0.0", "2.0.0+cpu", false},
		// Epochs, post and dev releases.
		{"pypi", "2.0rc1", "1!2.0rc1", false},
		{"pypi", "1.0a1", "1.0a1.dev1", false},
		{"pypi", "1.0.0.2", "1.0.post1", false},
		{"pypi", ">=1.0", "1.0.post1", false},
		{"pypi", "<1!1.0", "3.0", false},
		{"pypi", "1.0.post1", "1.0.post1", true},
		{"pypi", "1.0", "1.0.0", true},
		// Tags move.
		{"github", "v4.0.0", "v4", false},
		{"github", "v4.1", "4.1.0", false},
		{"github", ">=4", "v5", false},
		{"github", "v4", "v4", true},
		{"docker", "1.25", "1.25.0", false},
		{"oci", "1.25-alpine", "1.25.0-alpine", false},
		// System packages have an order of their own.
		{"apk", ">=1.36.1-r10", "1.36.1-r9", false},
		{"apk", "<1.36.1", "1.36.1-r0", false},
		{"rpm", ">=1.0.0-7.el8_10", "1.0.0-7.el8_4", false},
		{"deb", ">=1.2.3-10", "1.2.3-4ubuntu1", false},
		{"deb", "1.0-1", "1.0.0-1", false},
		{"deb", "1.0-1", "1.0-1", true},
		{"deb", "*", "1.0-1", true},
		// Maven and Composer releases with a word.
		{"maven", "<31.1", "31.1-jre", false},
		{"maven", "31.1", "31.1-jre", false},
		{"maven", "31.1-jre", "31.1-jre", true},
		{"maven", "[1.0,2.0)", "1.5.0", true},
		{"maven", "<2.0-beta", "1.5.0", false},
		{"composer", "<1.0.1", "1.0.0-p1", false},
		{"composer", "1.0.0", "v1.0.0", true},
		// Go: a pseudo version comes before the release it leads to.
		{"golang", "=1.2.3", "v1.2.3-0.20240101000000-abcdef123456", false},
		{"golang", ">=1.2.3", "v1.2.3-0.20240101000000-abcdef123456", false},
		{"golang", ">=1.2.0", "v1.2.3-0.20240101000000-abcdef123456", true},
		{"golang", ">=0", "v0.0.0-20240101000000-abcdef123456", true},
		{"golang", "1.2.3", "v1.2.3", true},
		{"golang", "2.0.0", "v2.0.0+incompatible", false},
		{"pub", "<=1.0.0", "1.0.0+1", false},
		// An ecosystem whose order is not known.
		{"conan", "<2", "1.0", false},
		{"", "<2", "1.0", false},
		{"", "1.0", "1.0", true},
	} {
		if _, ok := matchVersions(c.kind, []string{c.entry}, c.found); ok != c.want {
			t.Errorf("%s: %q reaches %q = %v, want %v", c.kind, c.entry, c.found, ok, c.want)
		}
	}
}

// What a statement's purl says beyond the package has to be true of the finding.
func TestQualifiersNarrowAStatement(t *testing.T) {
	for _, c := range []struct {
		product Product
		found   string
		version string
		want    bool
	}{
		{Product{Purl: "pkg:oci/app?repository_url=ghcr.io/a/app"}, "pkg:oci/app@1", "1", false},
		{Product{Purl: "pkg:oci/app?repository_url=ghcr.io/a/app"}, "pkg:oci/app@1?repository_url=ghcr.io/b/app", "1", false},
		{Product{Purl: "pkg:oci/app?repository_url=ghcr.io/a/app"}, "pkg:oci/app@1?repository_url=ghcr.io%2Fa%2Fapp&tag=x", "1", true},
		{Product{Purl: "pkg:rpm/redhat/a@1?epoch=1"}, "pkg:rpm/redhat/a@1?epoch=2", "1", false},
		{Product{Purl: "pkg:golang/example.com/a@v1.0.0#sub/pkg"}, "pkg:golang/example.com/a@v1.0.0", "v1.0.0", false},
		{Product{Purl: "pkg:golang/example.com/a@v1.0.0?type=module"}, "pkg:golang/example.com%2Fa@v1.0.0", "v1.0.0", true},
		{Product{Purl: "pkg:deb/debian/a@1"}, "pkg:deb/debian/a@1?arch=amd64", "1", true},
		{Product{Purl: "pkg:oci/x", Subcomponents: []string{"pkg:rpm/redhat/a@1?epoch=1"}}, "pkg:rpm/redhat/a@1", "1", false},
		// A version list counts also when neither purl has a version.
		{Product{Purl: "pkg:npm/a", Versions: []string{"<1.2.0"}}, "pkg:npm/a", "1.5.0", false},
		{Product{Purl: "pkg:npm/a", Versions: []string{"<1.2.0"}}, "pkg:npm/a", "1.1.0", true},
		{Product{Purl: "pkg:npm/%zz/foo"}, "pkg:npm/foo@1.0.0", "1.0.0", false},
	} {
		if basis, ok := matchOneProduct(c.product, Finding{VulnID: "CVE-1", Purl: c.found, Version: c.version}); ok != c.want {
			t.Errorf("%+v covers %s = %v (%s), want %v", c.product, c.found, ok, basis, c.want)
		}
	}
}
