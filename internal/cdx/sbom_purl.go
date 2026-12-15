package cdx

import (
	"fmt"
	"net/url"
	"strings"

	cyclonedx "github.com/Vulnetix/vdb-cyclonedx"
)

// SBOMPurl is the purl `cdx` writes for a discovered package. It is
// cyclonedx.SBOMPurl with two spec violations of that function corrected,
// and every `cdx` call site goes through it so components, bom-refs and the
// dependency graph agree.
//
// Upstream bug (vdb-cyclonedx v0.17.0, sbom.go SBOMPurl):
//
//   - A scoped npm name loses its "@": @babel/core becomes pkg:npm/babel/core,
//     which is a different (unscoped) package to every other tool. The
//     package-url spec makes the scope the namespace and percent-encodes its
//     "@": pkg:npm/%40babel/core. buildLocalPurl (local.go) already does this.
//   - A name that holds its namespace (a Go module path, a Composer
//     vendor/package, a Swift host/owner/repo) is escaped whole with
//     url.PathEscape, so its slashes become %2F:
//     pkg:golang/github.com%2Fgin-gonic%2Fgin. The spec separates namespace
//     segments with a literal "/" and percent-encodes each segment, so the
//     canonical form is pkg:golang/github.com/gin-gonic/gin.
//
// Remove this wrapper once SBOMPurl upstream emits both forms itself.
func SBOMPurl(name, version, ecosystem string) string {
	p := cyclonedx.SBOMPurl(name, version, ecosystem)
	if p == "" {
		return ""
	}
	typ, _, _ := strings.Cut(strings.TrimPrefix(p, "pkg:"), "/")
	switch typ {
	case "npm":
		if strings.HasPrefix(name, "@") {
			if scope, base, ok := strings.Cut(name[1:], "/"); ok && scope != "" && base != "" {
				return withVersion(fmt.Sprintf("pkg:npm/%%40%s/%s", url.PathEscape(scope), url.PathEscape(base)), version)
			}
		}
	case "golang", "composer", "swift":
		if strings.Contains(name, "/") {
			segs := strings.Split(strings.Trim(name, "/"), "/")
			for i, s := range segs {
				segs[i] = url.PathEscape(s)
			}
			return withVersion("pkg:"+typ+"/"+strings.Join(segs, "/"), version)
		}
	}
	return p
}

func withVersion(p, version string) string {
	if version == "" {
		return p
	}
	return p + "@" + url.PathEscape(version)
}
