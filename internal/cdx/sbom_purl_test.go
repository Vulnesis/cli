package cdx

import "testing"

// TestSBOMPurlIsCanonical pins the purls cdx writes against the package-url
// spec. The scoped npm and %2F cases are the UAT findings: vdb-cyclonedx's
// SBOMPurl wrote pkg:npm/babel/core (a different package) and
// pkg:golang/github.com%2Fgin-gonic%2Fgin.
func TestSBOMPurlIsCanonical(t *testing.T) {
	cases := []struct{ name, version, eco, want string }{
		{"@babel/core", "7.0.0", "npm", "pkg:npm/%40babel/core@7.0.0"},
		{"@angular/cli", "", "npm", "pkg:npm/%40angular/cli"},
		{"lodash", "4.17.21", "npm", "pkg:npm/lodash@4.17.21"},
		{"github.com/gin-gonic/gin", "1.6.0", "golang", "pkg:golang/github.com/gin-gonic/gin@1.6.0"},
		{"golang.org/x/net", "v0.1.0", "go", "pkg:golang/golang.org/x/net@v0.1.0"},
		{"stdlib", "1.22.0", "golang", "pkg:golang/stdlib@1.22.0"},
		{"monolog/monolog", "1.25.1", "composer", "pkg:composer/monolog/monolog@1.25.1"},
		{"github.com/apple/swift-nio", "2.40.0", "swift", "pkg:swift/github.com/apple/swift-nio@2.40.0"},
		{"org.apache.commons:commons-lang3", "3.12.0", "maven", "pkg:maven/org.apache.commons/commons-lang3@3.12.0"},
		{"requests", "2.31.0", "pypi", "pkg:pypi/requests@2.31.0"},
		{"x", "1+build", "npm", "pkg:npm/x@1+build"},
	}
	for _, c := range cases {
		if got := SBOMPurl(c.name, c.version, c.eco); got != c.want {
			t.Errorf("SBOMPurl(%q, %q, %q) = %q, want %q", c.name, c.version, c.eco, got, c.want)
		}
	}
}
